#!/usr/bin/env python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Zero-dependency local stdio MCP Server for Knowledge Compiler (Agent Plugins 1.0.0).

Exposes the exact same read-only OKF v0.3 tool contract (`kc_list_notes`,
`kc_query_vault`, `kc_read_note`, `kc_lint_vault`, `kc_get_graph_summary`) as
`deploy/cloudrun-mcp/mcp_server.py`, running 100% locally over stdin/stdout
with zero network calls and zero third-party dependencies.
"""

from __future__ import annotations

import contextlib
import io
import json
import logging
import os
from pathlib import Path, PurePosixPath
import sys
from typing import Any, Mapping, TextIO

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from okf import (  # noqa: E402
    configure_utf8_stdio,
    derive_trust_tier,
    parse_frontmatter,
    split_frontmatter,
)
from vault_graph import build_vault_graph  # noqa: E402
from vault_lint import run_vault_lint  # noqa: E402
from vault_query import search_vault  # noqa: E402

logger = logging.getLogger(__name__)

MCP_PROTOCOL_VERSION = "2025-06-18"
SERVER_NAME = "knowledge-compiler"
SERVER_VERSION = "1.4.7"
INDEX_RESOURCE_URI = "okf://vault/index.md"
MAX_NOTE_BYTES = 1_048_576
_ALLOWED_ROOT_FILES = frozenset({"index.md", "log.md", "purpose.md", "README.md"})
_FORBIDDEN_OVERRIDE_KEYS = frozenset(
    {"tenant", "tenant_id", "org_id", "client_id", "bucket", "vault_root"}
)


def resolve_local_vault_root(env: Mapping[str, str] | None = None) -> Path:
    """Resolve the local OKF vault root with safe fallback to examples/starter-vault."""
    src = env if env is not None else os.environ
    for key in ("KC_VAULT_PATH", "OBSIDIAN_VAULT_PATH"):
        raw = (src.get(key) or "").strip()
        if raw:
            candidate = Path(raw).expanduser().resolve()
            if candidate.is_dir():
                return candidate

    home_vault = (Path.home() / "ObsidianVault").resolve()
    if home_vault.is_dir() and (home_vault / "index.md").is_file():
        return home_vault

    starter = (REPO_ROOT / "examples" / "starter-vault").resolve()
    if starter.is_dir():
        return starter

    return home_vault


def _has_symlink_component(target: Path, stop_at: Path) -> bool:
    cur = target
    stop_resolved = stop_at.resolve()
    while True:
        if cur.is_symlink():
            return True
        if cur == stop_at or cur.resolve() == stop_resolved:
            return False
        parent = cur.parent
        if parent == cur:
            return False
        cur = parent


def _validate_rel_md_path(rel_path: str) -> str:
    raw = str(rel_path or "").strip()
    if not raw:
        raise ValueError("Path must not be empty")
    if "\x00" in raw or any(ord(ch) < 32 for ch in raw):
        raise ValueError("Path contains forbidden control characters")
    if "\\" in raw or raw.startswith("/"):
        raise ValueError("Path must be vault-relative with POSIX separators")

    posix = PurePosixPath(raw)
    parts = posix.parts
    if not parts:
        raise ValueError("Invalid empty path")
    for part in parts:
        if part in ("", ".", "..") or part.startswith("."):
            raise ValueError(f"Forbidden path segment: {part!r}")
    if not parts[-1].lower().endswith(".md"):
        raise ValueError("Only Markdown (.md) notes are accessible")

    normalized = posix.as_posix()
    if len(parts) == 1:
        if parts[0] not in _ALLOWED_ROOT_FILES:
            raise ValueError(f"Root file not accessible: {parts[0]!r}")
        return normalized
    if parts[0] not in ("wiki", "raw"):
        raise ValueError(f"Directory not accessible: {parts[0]!r}")
    return normalized


def _jsonrpc_ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_err(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, indent=2, ensure_ascii=False),
            }
        ],
        "structuredContent": payload,
    }
    if is_error:
        out["isError"] = True
    return out


class LocalStdioMcpServer:
    """Read-only local OKF v0.3 MCP JSON-RPC dispatcher."""

    def __init__(self, vault_root: Path | str) -> None:
        self.vault_root = Path(vault_root).expanduser().resolve()

    def list_tools(self) -> list[dict[str, Any]]:
        """Return the canonical read-only Knowledge Compiler MCP tool definitions."""
        return [
            {
                "name": "kc_list_notes",
                "description": "List Markdown notes in the local OKF knowledge vault.",
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "include_raw": {
                            "type": "boolean",
                            "description": "Include immutable raw/ source files (default false).",
                            "default": False,
                        },
                    },
                },
            },
            {
                "name": "kc_query_vault",
                "description": "Run multi-field Okapi BM25 search across the local OKF knowledge vault.",
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["query"],
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "Natural-language search query.",
                            "minLength": 1,
                        },
                        "limit": {
                            "type": "integer",
                            "description": "Maximum ranked notes to return (1-25).",
                            "minimum": 1,
                            "maximum": 25,
                            "default": 8,
                        },
                        "include_raw": {
                            "type": "boolean",
                            "description": "Include raw/ sources in search (default false).",
                            "default": False,
                        },
                        "expand_hops": {
                            "type": "integer",
                            "description": "Expand top BM25 hits across 1-hop typed OKF epistemic edges (0=off [default], 1=1-hop graph expansion).",
                            "minimum": 0,
                            "maximum": 1,
                            "default": 0,
                        },
                    },
                },
            },
            {
                "name": "kc_read_note",
                "description": "Read a specific OKF Markdown note by vault-relative path.",
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["path"],
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Vault-relative Markdown path (e.g. wiki/concepts/Architecture.md).",
                            "minLength": 1,
                        },
                    },
                },
            },
            {
                "name": "kc_lint_vault",
                "description": "Run OKF v0.3 conformance, link integrity, and orphan audits on the local vault.",
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {},
                },
            },
            {
                "name": "kc_get_graph_summary",
                "description": "Return node/edge topology, epistemic edge counts, and top PageRank hubs.",
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "top_k": {
                            "type": "integer",
                            "description": "Number of highest-PageRank hub notes to return (1-25).",
                            "minimum": 1,
                            "maximum": 25,
                            "default": 10,
                        },
                    },
                },
            },
        ]

    def list_resources(self) -> list[dict[str, Any]]:
        return [
            {
                "uri": INDEX_RESOURCE_URI,
                "name": "Local OKF Vault Index",
                "description": "Root index.md catalog for the configured local OKF vault.",
                "mimeType": "text/markdown",
            }
        ]

    def _safe_file(self, rel_path: str) -> Path:
        norm = _validate_rel_md_path(rel_path)
        target = self.vault_root / norm
        if _has_symlink_component(target, self.vault_root):
            raise ValueError("Symlinks are forbidden inside vaults")
        resolved = target.resolve()
        if not resolved.is_relative_to(self.vault_root):
            raise ValueError("Resolved path escapes vault root")
        return resolved

    def _call_tool(self, name: str, args: Mapping[str, Any]) -> dict[str, Any]:
        for key in args:
            if str(key).strip().lower() in _FORBIDDEN_OVERRIDE_KEYS:
                raise ValueError(f"Unsupported argument: {key!r}")

        if name == "kc_list_notes":
            include_raw = bool(args.get("include_raw", False))
            notes: list[dict[str, str]] = []
            if self.vault_root.is_dir():
                for cur_root, dirs, files in os.walk(
                    self.vault_root, topdown=True, followlinks=False
                ):
                    dirs[:] = sorted(
                        d
                        for d in dirs
                        if not d.startswith(".") and (include_raw or d != "raw")
                    )
                    cur_p = Path(cur_root)
                    for fname in sorted(files):
                        if not fname.lower().endswith(".md") or fname.startswith("."):
                            continue
                        fpath = cur_p / fname
                        if fpath.is_symlink() or not fpath.is_file():
                            continue
                        rel = fpath.relative_to(self.vault_root).as_posix()
                        if "/" not in rel and rel not in _ALLOWED_ROOT_FILES:
                            continue
                        if "/" in rel and rel.split("/", 1)[0] not in ("wiki", "raw"):
                            continue
                        notes.append({"path": rel, "plane": "local"})
            return _tool_result({"total_notes": len(notes), "notes": notes})

        if name == "kc_query_vault":
            query = str(args.get("query") or "").strip()
            if not query:
                raise ValueError("'query' must be a non-empty string")
            limit = max(1, min(25, int(args.get("limit", 8))))
            include_raw = bool(args.get("include_raw", False))
            expand_hops = max(0, min(1, int(args.get("expand_hops", 0))))
            if not self.vault_root.is_dir():
                return _tool_result({"query": query, "total_results": 0, "results": []})
            res = search_vault(
                self.vault_root,
                query,
                limit=limit,
                include_raw=include_raw,
                expand_hops=expand_hops,
            )
            payload_out: dict[str, Any] = {
                "query": query,
                "total_results": int(res.get("total_results", 0)),
                "results": res.get("results", []),
            }
            if expand_hops > 0:
                payload_out["expand_hops"] = expand_hops
                payload_out["epistemic_alerts"] = res.get("epistemic_alerts", [])
            return _tool_result(payload_out)

        if name == "kc_read_note":
            rel_path = str(args.get("path") or "").strip()
            fpath = self._safe_file(rel_path)
            if not fpath.is_file():
                return _tool_result(
                    {"error": "not_found", "detail": f"Note not found: {rel_path}"},
                    is_error=True,
                )
            raw_bytes = fpath.read_bytes()
            if len(raw_bytes) > MAX_NOTE_BYTES:
                return _tool_result(
                    {"error": "too_large", "detail": "Note exceeds 1 MiB limit"},
                    is_error=True,
                )
            text = raw_bytes.decode("utf-8")
            _, yaml_text, body = split_frontmatter(text)
            fm = parse_frontmatter(yaml_text, strict=False) if yaml_text else {}
            trust_tier = derive_trust_tier(fm) if isinstance(fm, dict) else "unverified"
            return _tool_result(
                {
                    "path": _validate_rel_md_path(rel_path),
                    "plane": "local",
                    "size_bytes": len(raw_bytes),
                    "trust_tier": trust_tier,
                    "frontmatter": fm if isinstance(fm, dict) else {},
                    "content": body,
                }
            )

        if name == "kc_lint_vault":
            if not self.vault_root.is_dir():
                return _tool_result({"is_healthy": True, "total_wiki_notes": 0})
            with contextlib.redirect_stdout(io.StringIO()):
                report = run_vault_lint(self.vault_root, auto_fix=False, as_json=True)
            return _tool_result(
                {
                    "is_healthy": bool(report.get("is_healthy", False)),
                    "total_wiki_notes": int(report.get("total_wiki_notes", 0)),
                    "broken_links_count": len(report.get("broken_links", [])),
                    "orphan_notes_count": len(report.get("orphan_notes", [])),
                    "missing_from_index_count": len(report.get("missing_from_index", [])),
                    "conformance_errors_count": len(report.get("conformance_errors", [])),
                    "trust_tier_counts": report.get("trust_tier_counts", {}),
                    "epistemic_edge_counts": report.get("epistemic_edge_counts", {}),
                }
            )

        if name == "kc_get_graph_summary":
            top_k = max(1, min(25, int(args.get("top_k", 10))))
            if not self.vault_root.is_dir():
                return _tool_result({"node_count": 0, "edge_count": 0, "top_hubs": []})
            with contextlib.redirect_stdout(io.StringIO()):
                graph_data = build_vault_graph(
                    self.vault_root,
                    self.vault_root / ".kc_no_shared_plane",
                    include_ace_brain=False,
                )
            nodes = graph_data.get("nodes", [])
            edges = graph_data.get("edges") or graph_data.get("links") or []
            stats = graph_data.get("stats", {})
            ranked = sorted(
                nodes,
                key=lambda n: (float(n.get("pagerank", 0.0)), int(n.get("val", 0))),
                reverse=True,
            )[:top_k]
            hubs = [
                {
                    "id": n.get("id"),
                    "title": n.get("label") or n.get("title") or n.get("id"),
                    "group": n.get("group"),
                    "pagerank": round(float(n.get("pagerank", 0.0)), 4),
                }
                for n in ranked
            ]
            return _tool_result(
                {
                    "node_count": len(nodes),
                    "edge_count": len(edges),
                    "edge_type_counts": stats.get("edgeTypeCounts", {}),
                    "stats": stats,
                    "top_hubs": hubs,
                }
            )

        raise KeyError(f"Unknown tool: {name}")

    def handle_message(self, payload: Mapping[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 MCP message."""
        if payload.get("jsonrpc") != "2.0" or "method" not in payload:
            return _jsonrpc_err(payload.get("id"), -32600, "Invalid JSON-RPC 2.0 request")

        req_id = payload.get("id")
        method = str(payload.get("method") or "")
        params = payload.get("params") or {}
        if not isinstance(params, Mapping):
            return _jsonrpc_err(req_id, -32602, "params must be an object")

        if method == "notifications/initialized":
            return None
        if method == "ping":
            return _jsonrpc_ok(req_id, {})
        if method == "initialize":
            return _jsonrpc_ok(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                },
            )
        if method == "tools/list":
            return _jsonrpc_ok(req_id, {"tools": self.list_tools()})
        if method == "tools/call":
            tool_name = str(params.get("name") or "").strip()
            tool_args = params.get("arguments") or {}
            if not isinstance(tool_args, Mapping):
                return _jsonrpc_err(req_id, -32602, "Tool arguments must be an object")
            try:
                return _jsonrpc_ok(req_id, self._call_tool(tool_name, tool_args))
            except KeyError as exc:
                return _jsonrpc_err(req_id, -32601, str(exc))
            except ValueError as exc:
                return _jsonrpc_err(req_id, -32602, str(exc))
        if method == "resources/list":
            return _jsonrpc_ok(req_id, {"resources": self.list_resources()})
        if method == "resources/read":
            uri = str(params.get("uri") or "").strip()
            if uri != INDEX_RESOURCE_URI:
                return _jsonrpc_err(req_id, -32002, f"Unknown resource URI: {uri}")
            idx = self._safe_file("index.md")
            if not idx.is_file():
                return _jsonrpc_err(req_id, -32002, "index.md not found in local vault")
            return _jsonrpc_ok(
                req_id,
                {
                    "contents": [
                        {
                            "uri": INDEX_RESOURCE_URI,
                            "mimeType": "text/markdown",
                            "text": idx.read_text(encoding="utf-8"),
                        }
                    ]
                },
            )
        return _jsonrpc_err(req_id, -32601, f"Method not found: {method}")

    def serve_stdio(self, stdin: TextIO, stdout: TextIO) -> int:
        """Serve newline-delimited JSON-RPC 2.0 MCP frames over stdio."""
        for raw_line in stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                err = _jsonrpc_err(None, -32700, "Parse error")
                stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
                stdout.flush()
                continue
            if not isinstance(payload, dict):
                err = _jsonrpc_err(None, -32600, "Request must be a JSON object")
                stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
                stdout.flush()
                continue
            response = self.handle_message(payload)
            if response is not None:
                stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
                stdout.flush()
        return 0


def main() -> int:
    configure_utf8_stdio()
    # Requests are UTF-8 as well, and configure_utf8_stdio() only covers the output streams.
    reconfigure = getattr(sys.stdin, "reconfigure", None)
    if callable(reconfigure):
        reconfigure(encoding="utf-8", errors="replace")
    logging.basicConfig(
        stream=sys.stderr,
        level=os.environ.get("LOG_LEVEL", "WARNING").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    server = LocalStdioMcpServer(resolve_local_vault_root())
    return server.serve_stdio(sys.stdin, sys.stdout)


if __name__ == "__main__":
    raise SystemExit(main())
