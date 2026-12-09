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
"""Multi-Tenant Knowledge Compiler MCP Server for Google Cloud Run.

Exposes a Streamable HTTP Model Context Protocol (`2025-06-18`) endpoint
(`POST /mcp`), a zero-egress interactive 2D/3D WebGL graph viewer (`GET /graph`
and MCP resource `ui://knowledge-compiler/graph-explorer`), and a liveness
probe (`GET /healthz`).

Security invariants:
  1. Fail-closed authentication (`oauth_jwt`, `iap`, or `iam_single_tenant`).
  2. Tenant scope is derived exclusively from verified authentication
     credentials — tool calls attempting to pass `tenant_id` or similar
     overrides are rejected with JSON-RPC `-32602`.
  3. Writes are disabled by default (`KC_MCP_ALLOW_WRITES=false`), strictly
     limited to `wiki/`, require OKF frontmatter, and enforce optimistic
     concurrency (`expected_generation` / GCS `if_generation_match`).
"""

from __future__ import annotations

import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import logging
import os
from pathlib import Path
import re
import sys
from typing import Any, Mapping
import urllib.parse

DEPLOY_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEPLOY_DIR.parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
for _p in (str(DEPLOY_DIR), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from okf import derive_trust_tier, parse_frontmatter, split_frontmatter  # noqa: E402
from storage_backend import (  # noqa: E402
    ConcurrencyConflictError,
    GcsTenantVaultStore,
    LocalTenantVaultStore,
    NoteNotFoundError,
    PathSecurityError,
    StorageError,
    TenantVaultStore,
)
from tenant_auth import AuthConfig, AuthContext, AuthError, TenantAuthenticator  # noqa: E402
from vault_graph import build_vault_graph, render_graph_html  # noqa: E402
from vault_lint import run_vault_lint  # noqa: E402
from vault_query import search_vault  # noqa: E402

logger = logging.getLogger(__name__)

MCP_PROTOCOL_VERSION = "2025-06-18"
SERVER_NAME = "knowledge-compiler-mcp"
SERVER_VERSION = "1.4.1"
MAX_REQUEST_BYTES = 1_048_576  # 1 MiB JSON-RPC body cap
GRAPH_RESOURCE_URI = "ui://knowledge-compiler/graph-explorer"
INDEX_RESOURCE_URI = "okf://tenant/index.md"
MCP_APP_MIME = "text/html;profile=mcp-app"

_FORBIDDEN_TENANT_ARG_KEYS = frozenset(
    {"tenant", "tenant_id", "org_id", "client_id", "bucket", "vault_root"}
)
_SAFE_ORIGIN_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")


def _canonicalize_origin(raw_origin: str | None) -> str | None:
    """Validate and canonicalize an HTTP(S) Origin into a CR/LF-free ASCII string."""
    if not raw_origin or "\r" in raw_origin or "\n" in raw_origin:
        return None
    cleaned = raw_origin.strip()
    if not cleaned or any(ord(ch) < 33 or ord(ch) > 126 for ch in cleaned):
        return None
    try:
        parsed = urllib.parse.urlparse(cleaned)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if (
        parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.params
        or parsed.query
        or parsed.fragment
    ):
        return None
    hostname = (parsed.hostname or "").lower()
    if not hostname or (hostname != "::1" and not _SAFE_ORIGIN_HOST_RE.fullmatch(hostname)):
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    host_out = f"[{hostname}]" if ":" in hostname else hostname
    if port is not None:
        return f"{scheme}://{host_out}:{port}"
    return f"{scheme}://{host_out}"


def _jsonrpc_ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_err(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_text_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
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


class KnowledgeCompilerMcpApp:
    """Stateless-friendly, tenant-isolated MCP JSON-RPC dispatcher."""

    def __init__(
        self,
        *,
        authenticator: TenantAuthenticator,
        store: TenantVaultStore,
        allow_writes: bool = False,
        enable_shared_patterns: bool = True,
        allowed_origins: frozenset[str] = frozenset(),
    ) -> None:
        self.authenticator = authenticator
        self.store = store
        self.allow_writes = allow_writes
        self.enable_shared_patterns = enable_shared_patterns
        canonical_origins: dict[str, str] = {}
        for item in allowed_origins:
            canon = _canonicalize_origin(item)
            if canon is not None:
                canonical_origins[canon] = canon
        self._allowed_origin_map = canonical_origins
        self.allowed_origins = frozenset(canonical_origins)

    def resolve_allowed_origin(self, raw_origin: str | None) -> str | None:
        """Return the server-configured canonical origin if allowed, else None."""
        canon = _canonicalize_origin(raw_origin)
        if canon is None:
            return None
        return self._allowed_origin_map.get(canon)

    def list_tools(self) -> list[dict[str, Any]]:
        """Return MCP tool definitions scoped to this server's configuration."""
        tools: list[dict[str, Any]] = [
            {
                "name": "kc_list_notes",
                "description": (
                    "List Markdown notes in the authenticated tenant's isolated OKF "
                    "knowledge vault (and optional read-only shared patterns plane)."
                ),
                "annotations": {"readOnlyHint": True},
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "include_raw": {
                            "type": "boolean",
                            "description": "Include immutable raw/ source files (default false).",
                            "default": False,
                        },
                        "include_shared": {
                            "type": "boolean",
                            "description": "Include read-only shared patterns plane (default false).",
                            "default": False,
                        },
                    },
                },
            },
            {
                "name": "kc_query_vault",
                "description": (
                    "Run multi-field Okapi BM25 search across the authenticated "
                    "tenant's isolated OKF knowledge vault."
                ),
                "annotations": {"readOnlyHint": True},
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
                        "include_shared": {
                            "type": "boolean",
                            "description": "Also search read-only shared patterns (default true).",
                            "default": True,
                        },
                    },
                },
            },
            {
                "name": "kc_read_note",
                "description": (
                    "Read a specific OKF Markdown note by vault-relative path inside "
                    "the authenticated tenant's vault (or read-only shared/ plane)."
                ),
                "annotations": {"readOnlyHint": True},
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
                "description": (
                    "Run OKF v0.3 conformance, link integrity, and orphan audits on "
                    "the authenticated tenant's isolated vault."
                ),
                "annotations": {"readOnlyHint": True},
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {},
                },
            },
            {
                "name": "kc_get_graph_summary",
                "description": (
                    "Return node/edge topology, epistemic edge counts, and top hubs "
                    "for the authenticated tenant's isolated OKF knowledge graph."
                ),
                "annotations": {"readOnlyHint": True},
                "_meta": {
                    "ui": {
                        "resourceUri": GRAPH_RESOURCE_URI,
                    }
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

        if self.allow_writes:
            tools.append(
                {
                    "name": "kc_write_note",
                    "description": (
                        "Create or update an OKF v0.3 Markdown note strictly under wiki/ "
                        "in the authenticated tenant's vault using optimistic concurrency."
                    ),
                    "annotations": {"readOnlyHint": False},
                    "inputSchema": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["path", "content"],
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": "Target path strictly under wiki/ (e.g. wiki/concepts/MyNote.md).",
                                "minLength": 6,
                            },
                            "content": {
                                "type": "string",
                                "description": "Full Markdown document with valid OKF YAML frontmatter.",
                                "minLength": 10,
                            },
                            "expected_generation": {
                                "type": "string",
                                "description": (
                                    "Optimistic concurrency generation token ('0' for create-only, "
                                    "or the current generation from kc_read_note)."
                                ),
                            },
                        },
                    },
                }
            )
        return tools

    def list_resources(self) -> list[dict[str, Any]]:
        """Return tenant-scoped MCP resources."""
        return [
            {
                "uri": INDEX_RESOURCE_URI,
                "name": "Tenant Vault Index",
                "description": "Root index.md catalog for the authenticated tenant's OKF vault.",
                "mimeType": "text/markdown",
            },
            {
                "uri": GRAPH_RESOURCE_URI,
                "name": "Interactive 2D/3D Knowledge Graph Explorer",
                "description": "Zero-CDN WebGL/2D OKF knowledge graph compiled for the authenticated tenant.",
                "mimeType": MCP_APP_MIME,
                "_meta": {
                    "ui": {
                        "csp": {"connectDomains": [], "resourceDomains": []},
                        "prefersBorder": True,
                    }
                },
            },
        ]

    def _build_tenant_graph(self, auth: AuthContext) -> dict[str, Any]:
        """Build the tenant-isolated graph without auto-loading host pattern directories."""
        tenant_dir, shared_dir = self.store.materialize_tenant_dir(
            auth.tenant_id, include_shared=self.enable_shared_patterns
        )
        if not tenant_dir.is_dir():
            return {"nodes": [], "edges": [], "stats": {}}
        effective_shared = (
            shared_dir
            if (shared_dir is not None and shared_dir.is_dir())
            else (tenant_dir / ".kc_no_shared_plane")
        )
        graph_data = build_vault_graph(
            tenant_dir,
            effective_shared,
            include_ace_brain=False,
        )
        graph_data["vaultName"] = auth.tenant_id
        graph_data["hasRemoteTier"] = False
        return graph_data

    def render_tenant_graph_html(self, auth: AuthContext) -> str:
        """Build standalone 2D/3D WebGL graph HTML strictly for `auth.tenant_id`."""
        graph_data = self._build_tenant_graph(auth)
        return render_graph_html(graph_data)

    def _reject_tenant_override_args(self, args: Mapping[str, Any]) -> None:
        for key in args:
            if str(key).strip().lower() in _FORBIDDEN_TENANT_ARG_KEYS:
                raise ValueError(
                    "Tenant scope is derived exclusively from verified authentication "
                    "credentials and cannot be overridden by tool arguments."
                )

    def _call_tool(
        self, auth: AuthContext, name: str, args: Mapping[str, Any]
    ) -> dict[str, Any]:
        self._reject_tenant_override_args(args)

        if name == "kc_list_notes":
            include_raw = bool(args.get("include_raw", False))
            include_shared = bool(args.get("include_shared", False)) and self.enable_shared_patterns
            notes = self.store.list_notes(
                auth.tenant_id,
                include_raw=include_raw,
                include_shared=include_shared,
            )
            return _tool_text_result(
                {
                    "tenant_id": auth.tenant_id,
                    "total_notes": len(notes),
                    "notes": notes,
                }
            )

        if name == "kc_query_vault":
            query = str(args.get("query") or "").strip()
            if not query:
                raise ValueError("'query' must be a non-empty string")
            limit = max(1, min(25, int(args.get("limit", 8))))
            include_raw = bool(args.get("include_raw", False))
            include_shared = bool(args.get("include_shared", True)) and self.enable_shared_patterns

            tenant_dir, shared_dir = self.store.materialize_tenant_dir(
                auth.tenant_id, include_shared=include_shared
            )
            results: list[dict[str, Any]] = []
            if tenant_dir.is_dir():
                res = search_vault(tenant_dir, query, limit=limit, include_raw=include_raw)
                for hit in res.get("results", []):
                    item = dict(hit)
                    item["plane"] = "tenant"
                    results.append(item)
            if include_shared and shared_dir is not None and shared_dir.is_dir():
                s_res = search_vault(shared_dir, query, limit=limit, include_raw=False)
                for hit in s_res.get("results", []):
                    item = dict(hit)
                    item["plane"] = "shared"
                    if "path" in item and not str(item["path"]).startswith("shared/"):
                        item["path"] = f"shared/{item['path']}"
                    results.append(item)

            results.sort(key=lambda r: float(r.get("score", 0.0)), reverse=True)
            results = results[:limit]
            return _tool_text_result(
                {
                    "tenant_id": auth.tenant_id,
                    "query": query,
                    "total_results": len(results),
                    "results": results,
                }
            )

        if name == "kc_read_note":
            rel_path = str(args.get("path") or "").strip()
            if not rel_path:
                raise ValueError("'path' must be a non-empty string")
            rec = self.store.read_note(
                auth.tenant_id, rel_path, allow_shared=self.enable_shared_patterns
            )
            _, yaml_text, body = split_frontmatter(rec.content)
            fm = parse_frontmatter(yaml_text, strict=False) if yaml_text else {}
            trust_tier = derive_trust_tier(fm) if isinstance(fm, dict) else "unverified"
            return _tool_text_result(
                {
                    "tenant_id": auth.tenant_id,
                    "path": rec.rel_path,
                    "plane": rec.plane,
                    "generation": rec.generation,
                    "size_bytes": rec.size_bytes,
                    "trust_tier": trust_tier,
                    "frontmatter": fm if isinstance(fm, dict) else {},
                    "content": body,
                }
            )

        if name == "kc_lint_vault":
            tenant_dir, _ = self.store.materialize_tenant_dir(
                auth.tenant_id, include_shared=False
            )
            if not tenant_dir.is_dir():
                return _tool_text_result(
                    {
                        "tenant_id": auth.tenant_id,
                        "is_healthy": True,
                        "total_wiki_notes": 0,
                        "broken_links": [],
                        "orphan_notes": [],
                        "missing_from_index": [],
                        "conformance_errors": [],
                    }
                )
            with contextlib.redirect_stdout(io.StringIO()):
                report = run_vault_lint(tenant_dir, auto_fix=False, as_json=True)
            return _tool_text_result(
                {
                    "tenant_id": auth.tenant_id,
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
            graph_data = self._build_tenant_graph(auth)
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
            return _tool_text_result(
                {
                    "tenant_id": auth.tenant_id,
                    "node_count": len(nodes),
                    "edge_count": len(edges),
                    "edge_type_counts": stats.get("edgeTypeCounts", {}),
                    "stats": stats,
                    "top_hubs": hubs,
                }
            )

        if name == "kc_write_note":
            if not self.allow_writes:
                raise PermissionError("Write tools are disabled on this server")
            rel_path = str(args.get("path") or "").strip()
            content = str(args.get("content") or "")
            expected_gen = args.get("expected_generation")
            _, yaml_text, _ = split_frontmatter(content)
            fm = parse_frontmatter(yaml_text, strict=True) if yaml_text else {}
            if not isinstance(fm, dict) or not fm.get("title") or not fm.get("type"):
                raise ValueError(
                    "OKF frontmatter with at least 'title' and 'type' is required for kc_write_note"
                )
            rec = self.store.write_note(
                auth.tenant_id,
                rel_path,
                content,
                expected_generation=str(expected_gen) if expected_gen is not None else None,
            )
            return _tool_text_result(
                {
                    "tenant_id": auth.tenant_id,
                    "path": rec.rel_path,
                    "generation": rec.generation,
                    "size_bytes": rec.size_bytes,
                    "status": "written",
                }
            )

        raise KeyError(f"Unknown tool: {name}")

    def _read_resource(self, auth: AuthContext, uri: str) -> dict[str, Any]:
        if uri == INDEX_RESOURCE_URI:
            rec = self.store.read_note(auth.tenant_id, "index.md", allow_shared=False)
            return {
                "contents": [
                    {
                        "uri": INDEX_RESOURCE_URI,
                        "mimeType": "text/markdown",
                        "text": rec.content,
                    }
                ]
            }
        if uri == GRAPH_RESOURCE_URI:
            html_doc = self.render_tenant_graph_html(auth)
            return {
                "contents": [
                    {
                        "uri": GRAPH_RESOURCE_URI,
                        "mimeType": MCP_APP_MIME,
                        "text": html_doc,
                        "_meta": {
                            "ui": {
                                "csp": {"connectDomains": [], "resourceDomains": []},
                                "prefersBorder": True,
                            }
                        },
                    }
                ]
            }
        raise KeyError(f"Unknown resource URI: {uri}")

    def handle_jsonrpc(
        self, auth: AuthContext, payload: Mapping[str, Any]
    ) -> dict[str, Any] | None:
        """Process a single authenticated JSON-RPC 2.0 MCP message."""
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
                result = self._call_tool(auth, tool_name, tool_args)
                return _jsonrpc_ok(req_id, result)
            except KeyError as exc:
                return _jsonrpc_err(req_id, -32601, str(exc))
            except (ValueError, PathSecurityError) as exc:
                return _jsonrpc_err(req_id, -32602, str(exc))
            except PermissionError as exc:
                return _jsonrpc_err(req_id, -32003, str(exc))
            except ConcurrencyConflictError as exc:
                return _jsonrpc_ok(
                    req_id,
                    _tool_text_result({"error": "conflict", "detail": str(exc)}, is_error=True),
                )
            except NoteNotFoundError as exc:
                return _jsonrpc_ok(
                    req_id,
                    _tool_text_result({"error": "not_found", "detail": str(exc)}, is_error=True),
                )
            except StorageError as exc:
                return _jsonrpc_ok(
                    req_id,
                    _tool_text_result({"error": "storage_error", "detail": str(exc)}, is_error=True),
                )

        if method == "resources/list":
            return _jsonrpc_ok(req_id, {"resources": self.list_resources()})

        if method == "resources/read":
            uri = str(params.get("uri") or "").strip()
            try:
                return _jsonrpc_ok(req_id, self._read_resource(auth, uri))
            except KeyError as exc:
                return _jsonrpc_err(req_id, -32002, str(exc))
            except NoteNotFoundError as exc:
                return _jsonrpc_err(req_id, -32002, str(exc))

        return _jsonrpc_err(req_id, -32601, f"Method not found: {method}")


def create_http_handler(app: KnowledgeCompilerMcpApp) -> type[BaseHTTPRequestHandler]:
    """Build a BaseHTTPRequestHandler bound to `app`."""

    class McpHttpHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            logger.info("%s - %s", self.address_string(), format % args)

        def _write_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            allowed_origin = app.resolve_allowed_origin(self.headers.get("Origin"))
            if (
                allowed_origin is not None
                and "\r" not in allowed_origin
                and "\n" not in allowed_origin
            ):
                self.send_header("Access-Control-Allow-Origin", allowed_origin)
                self.send_header("Vary", "Origin")
                self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
                self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")

        def _send_json(
            self,
            status: int,
            body: dict[str, Any],
            *,
            extra_headers: Mapping[str, str] | None = None,
            close_connection: bool = False,
        ) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            if close_connection:
                self.close_connection = True
            self.send_response(status)
            self._write_security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if close_connection:
                self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, status: int, html_text: str) -> None:
            raw = html_text.encode("utf-8")
            self.send_response(status)
            self._write_security_headers()
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none';",
            )
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _authenticate(self, *, close_on_error: bool = False) -> AuthContext | None:
            try:
                return app.authenticator.authenticate(dict(self.headers.items()))
            except AuthError as exc:
                extra = (
                    {"WWW-Authenticate": 'Bearer realm="knowledge-compiler-mcp"'}
                    if exc.status_code == 401
                    else None
                )
                self._send_json(
                    exc.status_code,
                    {"error": "unauthorized" if exc.status_code == 401 else "forbidden", "detail": str(exc)},
                    extra_headers=extra,
                    close_connection=close_on_error,
                )
                return None

        def do_OPTIONS(self) -> None:  # noqa: N802
            if app.resolve_allowed_origin(self.headers.get("Origin")) is None:
                self.send_response(403)
                self._write_security_headers()
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(204)
            self._write_security_headers()
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in ("/healthz", "/health"):
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": SERVER_NAME,
                        "version": SERVER_VERSION,
                        "auth_mode": app.authenticator.config.auth_mode,
                        "writes_enabled": app.allow_writes,
                    },
                )
                return

            if path == "/graph":
                auth = self._authenticate()
                if auth is None:
                    return
                try:
                    html_doc = app.render_tenant_graph_html(auth)
                    self._send_html(200, html_doc)
                except Exception as exc:
                    logger.exception("Failed rendering graph for tenant %s", auth.tenant_id)
                    self._send_json(500, {"error": "graph_render_failed", "detail": type(exc).__name__})
                return

            if path == "/mcp":
                self._send_json(
                    405,
                    {"error": "method_not_allowed", "detail": "Use POST /mcp for Streamable HTTP JSON-RPC."},
                    extra_headers={"Allow": "POST, OPTIONS"},
                )
                return

            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path != "/mcp":
                self._send_json(404, {"error": "not_found"}, close_connection=True)
                return

            auth = self._authenticate(close_on_error=True)
            if auth is None:
                return

            try:
                content_length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                self._send_json(
                    400,
                    _jsonrpc_err(None, -32700, "Invalid Content-Length"),
                    close_connection=True,
                )
                return

            if content_length <= 0 or content_length > MAX_REQUEST_BYTES:
                self._send_json(
                    413,
                    _jsonrpc_err(None, -32600, "Request body size out of bounds"),
                    close_connection=True,
                )
                return

            raw = self.rfile.read(content_length)
            try:
                payload = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json(400, _jsonrpc_err(None, -32700, "Parse error"))
                return

            if not isinstance(payload, dict):
                self._send_json(400, _jsonrpc_err(None, -32600, "JSON-RPC batching not supported"))
                return

            response = app.handle_jsonrpc(auth, payload)
            if response is None:
                self.send_response(202)
                self._write_security_headers()
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._send_json(200, response)

    return McpHttpHandler


def build_app_from_env(env: Mapping[str, str] | None = None) -> KnowledgeCompilerMcpApp:
    """Construct a fully configured KnowledgeCompilerMcpApp from environment variables."""
    src = env if env is not None else os.environ
    auth_config = AuthConfig.from_env(src)
    authenticator = TenantAuthenticator(auth_config)

    enable_shared = (src.get("KC_MCP_ENABLE_SHARED_PATTERNS") or "true").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    allow_writes = (src.get("KC_MCP_ALLOW_WRITES") or "false").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    allowed_origins = frozenset(
        o.strip() for o in (src.get("KC_MCP_ALLOWED_ORIGINS") or "").split(",") if o.strip()
    )

    bucket = (src.get("KC_MCP_GCS_BUCKET") or "").strip()
    if bucket:
        store: TenantVaultStore = GcsTenantVaultStore(
            bucket_name=bucket,
            project_id=(src.get("GOOGLE_CLOUD_PROJECT") or "").strip() or None,
            enable_shared=enable_shared,
            cache_ttl_seconds=float(src.get("KC_MCP_CACHE_TTL_SEC") or "15"),
        )
    else:
        local_root = (src.get("KC_MCP_LOCAL_ROOT") or "").strip()
        if not local_root:
            raise ValueError(
                "Either KC_MCP_GCS_BUCKET or KC_MCP_LOCAL_ROOT must be configured"
            )
        store = LocalTenantVaultStore(local_root, enable_shared=enable_shared)

    return KnowledgeCompilerMcpApp(
        authenticator=authenticator,
        store=store,
        allow_writes=allow_writes,
        enable_shared_patterns=enable_shared,
        allowed_origins=allowed_origins,
    )


def main() -> int:
    """Run the Cloud Run MCP HTTP server."""
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    app = build_app_from_env()
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer((host, port), create_http_handler(app))
    logger.info(
        "Starting %s on http://%s:%d (auth_mode=%s, writes=%s)",
        SERVER_NAME,
        host,
        port,
        app.authenticator.config.auth_mode,
        app.allow_writes,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
