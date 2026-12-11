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
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import logging
import os
from pathlib import Path
import posixpath
import re
import secrets
import sys
from typing import Any, Mapping, Protocol
import urllib.error
import urllib.parse
import urllib.request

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
    build_raw_capture_path,
    validate_raw_capture_path,
    validate_writable_rel_path,
)
from tenant_auth import AuthConfig, AuthContext, AuthError, TenantAuthenticator  # noqa: E402
from vault_graph import build_vault_graph, render_graph_html  # noqa: E402
from vault_lint import run_vault_lint  # noqa: E402
from vault_query import check_duplicate, search_vault  # noqa: E402

logger = logging.getLogger(__name__)

MCP_PROTOCOL_VERSION = "2025-06-18"
SERVER_NAME = "knowledge-compiler-mcp"
SERVER_VERSION = "1.4.3"
MAX_REQUEST_BYTES = 1_048_576  # 1 MiB JSON-RPC body cap
GRAPH_RESOURCE_URI = "ui://knowledge-compiler/graph-explorer"
INDEX_RESOURCE_URI = "okf://tenant/index.md"
MCP_APP_MIME = "text/html;profile=mcp-app"

_FORBIDDEN_TENANT_ARG_KEYS = frozenset(
    {"tenant", "tenant_id", "org_id", "client_id", "bucket", "vault_root"}
)
_SAFE_ORIGIN_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")
_SAFE_JOB_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}$")
_SAFE_SOURCE_SYSTEM_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,39}$")
_VALID_CAPTURE_SOURCE_TYPES = frozenset(
    {"email", "document", "meeting-notes", "ticket", "web", "chat"}
)
_CLOUD_RUN_JOB_NAME_RE = re.compile(
    r"^projects/[a-z0-9][a-z0-9-]{4,61}/locations/[a-z0-9-]+/jobs/[a-z0-9][a-z0-9-]{0,62}$"
)
_UNTRUSTED_SNIPPET_RE = re.compile(
    r'^<untrusted-snippet\s+source="[^"]*">\s*([\s\S]*?)\s*</untrusted-snippet>$'
)
_UNTRUSTED_CLOSE_RE = re.compile(r"</\s*untrusted-source", re.IGNORECASE)
_MD_LINK_RE = re.compile(r"(?<!!)\[([^\[\]\n]{1,300})\]\(([^()\n]{1,512})\)")
_FENCE_TOGGLE_RE = re.compile(r"^\s*(?:```|~~~)")

_READ_ONLY_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}
_MUTATING_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "idempotentHint": False,
    "openWorldHint": False,
}


def _escape_xml_attr(val: str) -> str:
    return (
        str(val)
        .replace("&", "&amp;")
        .replace('"', "&quot;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _fence_untrusted_source(rel_path: str, content: str) -> str:
    """Wrap untrusted `raw/` content in explicit prompt-injection boundary tags."""
    safe_path = _escape_xml_attr(rel_path)
    safe_body = _UNTRUSTED_CLOSE_RE.sub("&lt;/untrusted-source", str(content or ""))
    return f'<untrusted-source path="{safe_path}">\n{safe_body}\n</untrusted-source>'


def _sanitize_caller_label(auth: AuthContext) -> str:
    """Derive a clean, single-line verified caller identifier for audit logs."""
    raw = (auth.email or auth.subject or auth.tenant_id or "verified-user").strip()
    cleaned = re.sub(r"[\r\n|`<>]+", " ", raw).strip()
    return cleaned[:120] or auth.tenant_id


def _validate_https_uri(raw_uri: str) -> str:
    """Validate an optional external provenance URI strictly as single-line https://."""
    cleaned = str(raw_uri or "").strip()
    if not cleaned:
        return ""
    if any(ch in cleaned for ch in ("\r", "\n", " ", "\t", "\x00")) or len(cleaned) > 1024:
        raise ValueError("source_uri must be a valid single-line https:// URL")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError("source_uri must use https:// with a valid host")
    return cleaned


def _encode_rel_md_href(rel_path: str) -> str:
    """Encode a vault-relative POSIX path into an RFC 3986 Markdown link href."""
    return "/".join(urllib.parse.quote(seg, safe="-._~") for seg in rel_path.split("/"))


def _clean_table_cell(text: str, *, max_len: int = 160) -> str:
    cleaned = re.sub(r"[\r\n]+", " ", str(text or "")).replace("|", "/").strip()
    if len(cleaned) <= max_len:
        return cleaned
    cut = cleaned[: max(1, max_len - 1)].rsplit(" ", 1)[0].rstrip(" ,;:-")
    return (cut or cleaned[: max(1, max_len - 1)]) + "…"


def _resolve_vault_link_path(note_rel_path: str, raw_href: str) -> str | None:
    """Resolve a vault-relative Markdown link target against `note_rel_path`."""
    href = str(raw_href or "").strip()
    if not href or href.startswith("#"):
        return None
    low = href.lower()
    if low.startswith(("http://", "https://", "mailto:", "tel:", "data:", "javascript:")):
        return None
    target_part = href.split("#", 1)[0].strip()
    if not target_part.lower().endswith(".md"):
        return None
    unquoted = urllib.parse.unquote(target_part).replace("\\ ", " ")
    if unquoted.startswith("/"):
        joined = unquoted.lstrip("/")
    else:
        base_dir = posixpath.dirname(note_rel_path)
        joined = posixpath.join(base_dir, unquoted) if base_dir else unquoted
    normalized = posixpath.normpath(joined)
    if normalized in ("", ".") or normalized.startswith("../") or normalized == "..":
        return None
    return normalized


def _rewrite_vault_links_for_chat(
    note_rel_path: str, body: str, *, rewrite_links: bool = True
) -> tuple[str, list[dict[str, str]]]:
    """Extract resolved internal vault links and optionally render them chat-safe.

    Prevents chat frontends from rewriting vault-relative Markdown paths like
    `[BigQuery](../entities/BigQuery.md)` into broken external redirect URLs
    while preserving external `https://` links and fenced code blocks verbatim.
    """
    related: list[dict[str, str]] = []
    seen_paths: set[str] = set()
    out_lines: list[str] = []
    in_fence = False

    for line in str(body or "").splitlines(keepends=True):
        if _FENCE_TOGGLE_RE.match(line):
            in_fence = not in_fence
            out_lines.append(line)
            continue
        if in_fence:
            out_lines.append(line)
            continue

        def _replace(match: re.Match[str]) -> str:
            label = match.group(1)
            href = match.group(2)
            resolved = _resolve_vault_link_path(note_rel_path, href)
            if resolved is None:
                return match.group(0)
            if resolved not in seen_paths:
                seen_paths.add(resolved)
                related.append({"label": label, "path": resolved})
            if not rewrite_links:
                return match.group(0)
            return f"**{label}** (`{resolved}`)"

        out_lines.append(_MD_LINK_RE.sub(_replace, line))

    return "".join(out_lines), related


def _upsert_index_entry(
    index_text: str,
    *,
    rel_path: str,
    title: str,
    note_type: str,
    domain: str,
    summary: str,
) -> tuple[str, bool]:
    """Deterministically ensure `rel_path` is indexed in root `index.md`."""
    encoded_href = _encode_rel_md_href(rel_path)
    decoded_lower = urllib.parse.unquote(index_text).lower()
    if (
        rel_path.lower() in decoded_lower
        or encoded_href.lower() in index_text.lower()
    ):
        return index_text, False

    parts = rel_path.split("/")
    subdir = parts[1] if len(parts) >= 3 and parts[0] == "wiki" else "concepts"
    section_marker = f"wiki/{subdir}/"
    row_line = (
        f"| [{_clean_table_cell(title, max_len=120)}]({encoded_href}) "
        f"| {_clean_table_cell(domain or note_type or 'General', max_len=48)} "
        f"| {_clean_table_cell(summary or title, max_len=160)} |"
    )

    lines = index_text.splitlines()
    target_heading_idx: int | None = None
    for idx, line in enumerate(lines):
        if line.startswith("## ") and section_marker in line.lower():
            target_heading_idx = idx
            break

    if target_heading_idx is not None:
        sec_end = len(lines)
        for idx in range(target_heading_idx + 1, len(lines)):
            if lines[idx].startswith("## ") or lines[idx].strip() == "---":
                sec_end = idx
                break
        last_table_idx: int | None = None
        for idx in range(target_heading_idx + 1, sec_end):
            if lines[idx].lstrip().startswith("|"):
                last_table_idx = idx
        if last_table_idx is not None:
            lines.insert(last_table_idx + 1, row_line)
        else:
            insert_at = sec_end
            lines[insert_at:insert_at] = [
                "",
                "| Note | Domain | Summary |",
                "| :--- | :--- | :--- |",
                row_line,
                "",
            ]
        return "\n".join(lines).rstrip("\n") + "\n", True

    section_titles = {
        "sources": "Source Summaries (`wiki/sources/`)",
        "entities": "Entities (`wiki/entities/`)",
        "concepts": "Core Concepts (`wiki/concepts/`)",
        "patterns": "Architectural Patterns (`wiki/patterns/`)",
        "synthesis": "Synthesis (`wiki/synthesis/`)",
    }
    heading_label = section_titles.get(subdir, f"{subdir.title()} (`wiki/{subdir}/`)")
    base = index_text.rstrip("\n")
    if not base:
        base = (
            "---\n"
            'okf_version: "0.3"\n'
            'title: "Knowledge Vault Index"\n'
            'description: "Master index of compiled OKF notes."\n'
            "---\n\n"
            "# Knowledge Vault Index"
        )
    addition = (
        f"\n\n## {heading_label}\n\n"
        f"| Note | Domain | Summary |\n"
        f"| :--- | :--- | :--- |\n"
        f"{row_line}\n"
    )
    return base + addition, True


def _prepend_log_entry(
    log_text: str,
    *,
    action: str,
    title: str,
    rel_path: str,
    caller: str,
    day_str: str | None = None,
) -> str:
    """Prepend a newest-first OKF v0.3 §9 entry into frontmatter-free `log.md`."""
    today = day_str or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    encoded_href = _encode_rel_md_href(rel_path)
    bullet = (
        f"- **{action}** | {_clean_table_cell(title, max_len=220)} "
        f"([{rel_path}]({encoded_href}), by {caller})"
    )

    raw = log_text.strip()
    if not raw:
        return (
            "# Vault Activity Log\n\n"
            "Chronological audit log of vault operations.\n\n"
            f"## {today}\n"
            f"{bullet}\n"
        )

    lines = log_text.splitlines()
    today_heading = f"## {today}"
    for idx, line in enumerate(lines):
        if line.strip() == today_heading:
            lines.insert(idx + 1, bullet)
            return "\n".join(lines).rstrip("\n") + "\n"

    for idx, line in enumerate(lines):
        if line.startswith("## "):
            lines[idx:idx] = [today_heading, bullet, ""]
            return "\n".join(lines).rstrip("\n") + "\n"

    return log_text.rstrip("\n") + f"\n\n{today_heading}\n{bullet}\n"


class CompilerJobRunner(Protocol):
    """Interface for triggering and polling tenant-scoped async compiler jobs."""

    def start_job(
        self,
        *,
        tenant_id: str,
        job_id: str,
        triggered_by: str,
    ) -> str: ...

    def get_execution_status(self, execution_name: str) -> dict[str, Any]: ...


class CloudRunJobCompilerRunner:
    """Triggers and polls a Cloud Run v2 Job via ADC + REST API (zero extra SDKs)."""

    def __init__(self, job_name: str, *, timeout: float = 15.0) -> None:
        cleaned = str(job_name or "").strip()
        if not _CLOUD_RUN_JOB_NAME_RE.fullmatch(cleaned):
            raise ValueError(
                "KC_MCP_COMPILER_JOB_NAME must match "
                "projects/<project>/locations/<region>/jobs/<job>"
            )
        self.job_name = cleaned
        self.timeout = timeout

    def _get_bearer_token(self) -> str:
        import google.auth  # type: ignore[import-not-found]
        from google.auth.transport.requests import Request  # type: ignore[import-not-found]

        creds, _ = google.auth.default(
            scopes=["https://www.googleapis.com/auth/cloud-platform"]
        )
        if not creds.valid:
            creds.refresh(Request())
        token = getattr(creds, "token", None)
        if not token:
            raise StorageError("Failed to obtain Google Cloud ADC token for compiler job")
        return str(token)

    def _api_request(
        self, method: str, url: str, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        token = self._get_bearer_token()
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "User-Agent": f"{SERVER_NAME}/{SERVER_VERSION}",
        }
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", errors="replace")[:300]
            except Exception:
                pass
            raise StorageError(
                f"Cloud Run Jobs API HTTP {exc.code}: {detail or exc.reason}"
            ) from exc
        except urllib.error.URLError as exc:
            raise StorageError(f"Cloud Run Jobs API request failed: {exc.reason}") from exc

    def start_job(
        self,
        *,
        tenant_id: str,
        job_id: str,
        triggered_by: str,
    ) -> str:
        url = f"https://run.googleapis.com/v2/{self.job_name}:run"
        payload = {
            "overrides": {
                "taskCount": 1,
                "containerOverrides": [
                    {
                        "env": [
                            {"name": "KC_TENANT_ID", "value": tenant_id},
                            {"name": "KC_COMPILE_JOB_ID", "value": job_id},
                            {"name": "KC_TRIGGERED_BY", "value": triggered_by},
                        ]
                    }
                ],
            }
        }
        op = self._api_request("POST", url, payload)
        meta = op.get("metadata") if isinstance(op.get("metadata"), dict) else {}
        exec_name = str(meta.get("name") or op.get("name") or "").strip()
        if not exec_name:
            raise StorageError("Cloud Run Jobs API did not return an execution name")
        return exec_name

    def get_execution_status(self, execution_name: str) -> dict[str, Any]:
        cleaned = str(execution_name or "").strip()
        if not cleaned.startswith(f"{self.job_name}/executions/"):
            return {"status": "unknown"}
        url = f"https://run.googleapis.com/v2/{cleaned}"
        data = self._api_request("GET", url)
        succeeded = int(data.get("succeededCount") or 0)
        failed = int(data.get("failedCount") or 0)
        running = int(data.get("runningCount") or 0)
        completion = str(data.get("completionTime") or "").strip()
        if failed > 0:
            return {"status": "failed", "execution": data}
        if succeeded > 0 or (completion and running == 0):
            return {"status": "completed", "execution": data}
        return {"status": "running", "execution": data}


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
        compiler_runner: CompilerJobRunner | None = None,
    ) -> None:
        self.authenticator = authenticator
        self.store = store
        self.allow_writes = allow_writes
        self.enable_shared_patterns = enable_shared_patterns
        self.compiler_runner = compiler_runner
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
                "annotations": dict(_READ_ONLY_ANNOTATIONS),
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
                "annotations": dict(_READ_ONLY_ANNOTATIONS),
                "_meta": {
                    "ui": {
                        "visibility": ["model", "app"],
                    }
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
                        "include_shared": {
                            "type": "boolean",
                            "description": "Also search read-only shared patterns (default true).",
                            "default": True,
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
                "description": (
                    "Read a specific OKF Markdown note by vault-relative path inside "
                    "the authenticated tenant's vault (or read-only shared/ plane). "
                    "By default, internal vault-relative .md links are rendered as "
                    "plain note references (**Title** (`wiki/...`)) with a structured "
                    "`related_notes` list so chat UIs never turn them into broken web URLs; "
                    "pass raw_markdown=true when retrieving verbatim Markdown before editing "
                    "with kc_write_note or rendering inside the interactive graph viewer."
                ),
                "annotations": dict(_READ_ONLY_ANNOTATIONS),
                "_meta": {
                    "ui": {
                        "visibility": ["model", "app"],
                    }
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
                        "raw_markdown": {
                            "type": "boolean",
                            "description": (
                                "Return verbatim relative Markdown links without chat-safe "
                                "reformatting (default false; set true before kc_write_note edits)."
                            ),
                            "default": False,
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
                "annotations": dict(_READ_ONLY_ANNOTATIONS),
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
                "annotations": dict(_READ_ONLY_ANNOTATIONS),
                "_meta": {
                    "ui": {
                        "resourceUri": GRAPH_RESOURCE_URI,
                        "visibility": ["model", "app"],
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
                        "in the authenticated tenant's vault with duplicate checking, "
                        "deterministic index.md/log.md bookkeeping, and optimistic concurrency. "
                        "Encode spaces inside relative Markdown links with %20 (never backslashes), "
                        "and call kc_read_note with raw_markdown=true before updating an existing note."
                    ),
                    "annotations": dict(_MUTATING_ANNOTATIONS),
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
                            "check_duplicates": {
                                "type": "boolean",
                                "description": (
                                    "Run BM25 near-duplicate detection before creating a new note "
                                    "(default true)."
                                ),
                                "default": True,
                            },
                            "force_create": {
                                "type": "boolean",
                                "description": (
                                    "Bypass near-duplicate warnings when creating a new note "
                                    "(default false)."
                                ),
                                "default": False,
                            },
                            "update_index": {
                                "type": "boolean",
                                "description": (
                                    "Deterministically update root index.md and prepend caller "
                                    "provenance to log.md (default true)."
                                ),
                                "default": True,
                            },
                        },
                    },
                }
            )
            tools.append(
                {
                    "name": "kc_capture_raw",
                    "description": (
                        "Create a new immutable raw/ source capture in the authenticated "
                        "tenant's vault (create-only; ideal for persisting emails, meeting "
                        "notes, or documents retrieved from sibling host connectors)."
                    ),
                    "annotations": dict(_MUTATING_ANNOTATIONS),
                    "inputSchema": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["title", "content"],
                        "properties": {
                            "title": {
                                "type": "string",
                                "description": "Human-readable title for the captured raw source.",
                                "minLength": 2,
                                "maxLength": 200,
                            },
                            "content": {
                                "type": "string",
                                "description": "Raw Markdown or plain-text source content to persist.",
                                "minLength": 1,
                            },
                            "source_type": {
                                "type": "string",
                                "enum": sorted(_VALID_CAPTURE_SOURCE_TYPES),
                                "description": "Category of captured source (default 'document').",
                                "default": "document",
                            },
                            "source_uri": {
                                "type": "string",
                                "description": "Optional canonical https:// provenance link (e.g. email or doc URL).",
                            },
                            "source_system": {
                                "type": "string",
                                "description": "Optional originating system slug (e.g. outlook, sharepoint, drive, jira).",
                            },
                            "filename": {
                                "type": "string",
                                "description": "Optional explicit filename under raw/<name>.md (defaults to raw/YYYY-MM-DD-<slug>.md).",
                            },
                        },
                    },
                }
            )
            if self.compiler_runner is not None:
                tools.append(
                    {
                        "name": "kc_start_compile",
                        "description": (
                            "Start an asynchronous, tenant-scoped headless compilation job "
                            "that compiles raw/ sources into interlinked OKF v0.3 wiki notes "
                            "guided by the tenant's purpose.md."
                        ),
                        "annotations": dict(_MUTATING_ANNOTATIONS),
                        "inputSchema": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {},
                        },
                    }
                )
                tools.append(
                    {
                        "name": "kc_get_compile_status",
                        "description": (
                            "Check the status and lint summary of an asynchronous vault "
                            "compilation job belonging to the authenticated tenant."
                        ),
                        "annotations": dict(_READ_ONLY_ANNOTATIONS),
                        "inputSchema": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["job_id"],
                            "properties": {
                                "job_id": {
                                    "type": "string",
                                    "description": "Job identifier returned by kc_start_compile.",
                                    "minLength": 3,
                                    "maxLength": 96,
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

    def _build_tenant_graph(
        self, auth: AuthContext, *, mcp_app_mode: bool = False
    ) -> dict[str, Any]:
        """Build the tenant-isolated graph without auto-loading host pattern directories."""
        tenant_dir, shared_dir = self.store.materialize_tenant_dir(
            auth.tenant_id, include_shared=self.enable_shared_patterns
        )
        if not tenant_dir.is_dir():
            return {
                "nodes": [],
                "edges": [],
                "stats": {},
                "vaultName": auth.tenant_id,
                "hasRemoteTier": False,
                "mcpAppMode": bool(mcp_app_mode),
            }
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
        graph_data["mcpAppMode"] = bool(mcp_app_mode)
        if mcp_app_mode and isinstance(graph_data.get("nodes"), list):
            slim_nodes: list[dict[str, Any]] = []
            for nd in graph_data["nodes"]:
                item = dict(nd)
                raw_md = str(item.get("markdown") or "")
                if not item.get("summary") and raw_md:
                    _, _, body_only = split_frontmatter(raw_md)
                    first_line = next(
                        (ln.strip() for ln in body_only.splitlines() if ln.strip()),
                        "",
                    )
                    item["summary"] = first_line[:240]
                item["markdown"] = ""
                item["lazyMarkdown"] = True
                slim_nodes.append(item)
            graph_data["nodes"] = slim_nodes
        return graph_data

    def render_tenant_graph_html(
        self, auth: AuthContext, *, mcp_app_mode: bool = False
    ) -> str:
        """Build standalone 2D/3D WebGL graph HTML strictly for `auth.tenant_id`."""
        graph_data = self._build_tenant_graph(auth, mcp_app_mode=mcp_app_mode)
        return render_graph_html(graph_data)

    def _bookkeep_index_and_log(
        self,
        auth: AuthContext,
        *,
        rel_path: str,
        title: str,
        note_type: str,
        domain: str,
        summary: str,
        action: str = "write",
        update_index: bool = True,
    ) -> dict[str, bool]:
        """Update root `index.md` and `log.md` with single-retry CAS optimistic locking."""
        caller = _sanitize_caller_label(auth)
        index_updated = False
        log_updated = False

        if update_index and rel_path.startswith("wiki/"):
            for _attempt in range(2):
                try:
                    cur = self.store.read_note(auth.tenant_id, "index.md", allow_shared=False)
                    cur_text, cur_gen = cur.content, cur.generation
                except NoteNotFoundError:
                    cur_text, cur_gen = "", "0"
                new_text, changed = _upsert_index_entry(
                    cur_text,
                    rel_path=rel_path,
                    title=title,
                    note_type=note_type,
                    domain=domain,
                    summary=summary,
                )
                if not changed:
                    break
                try:
                    self.store.write_root_bookkeeping(
                        auth.tenant_id, "index.md", new_text, expected_generation=cur_gen
                    )
                    index_updated = True
                    break
                except ConcurrencyConflictError:
                    continue

        for _attempt in range(2):
            try:
                cur_log = self.store.read_note(auth.tenant_id, "log.md", allow_shared=False)
                log_text, log_gen = cur_log.content, cur_log.generation
            except NoteNotFoundError:
                log_text, log_gen = "", "0"
            new_log = _prepend_log_entry(
                log_text,
                action=action,
                title=title,
                rel_path=rel_path,
                caller=caller,
            )
            try:
                self.store.write_root_bookkeeping(
                    auth.tenant_id, "log.md", new_log, expected_generation=log_gen
                )
                log_updated = True
                break
            except ConcurrencyConflictError:
                continue

        return {"index_updated": index_updated, "log_updated": log_updated}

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
            expand_hops = max(0, min(1, int(args.get("expand_hops", 0))))

            tenant_dir, shared_dir = self.store.materialize_tenant_dir(
                auth.tenant_id, include_shared=include_shared
            )
            results: list[dict[str, Any]] = []
            epistemic_alerts: list[dict[str, Any]] = []
            if tenant_dir.is_dir():
                res = search_vault(
                    tenant_dir,
                    query,
                    limit=limit,
                    include_raw=include_raw,
                    expand_hops=expand_hops,
                )
                if expand_hops > 0:
                    epistemic_alerts.extend(res.get("epistemic_alerts", []))
                for hit in res.get("results", []):
                    item = dict(hit)
                    item["plane"] = "tenant"
                    hit_path = str(item.get("rel_path") or item.get("id") or "")
                    is_untrusted = bool(item.get("untrusted")) or hit_path.startswith("raw/")
                    item["untrusted_source"] = is_untrusted
                    if is_untrusted:
                        raw_excerpt = str(item.get("excerpt") or "")
                        m = _UNTRUSTED_SNIPPET_RE.match(raw_excerpt.strip())
                        inner_excerpt = m.group(1) if m else raw_excerpt
                        item["excerpt"] = _fence_untrusted_source(hit_path, inner_excerpt)
                    results.append(item)
            if include_shared and shared_dir is not None and shared_dir.is_dir():
                s_res = search_vault(
                    shared_dir,
                    query,
                    limit=limit,
                    include_raw=False,
                    expand_hops=expand_hops,
                )
                for hit in s_res.get("results", []):
                    item = dict(hit)
                    item["plane"] = "shared"
                    item["untrusted_source"] = False
                    if "path" in item and not str(item["path"]).startswith("shared/"):
                        item["path"] = f"shared/{item['path']}"
                    results.append(item)

            results.sort(key=lambda r: float(r.get("score", 0.0)), reverse=True)
            results = results[:limit]
            out_payload: dict[str, Any] = {
                "tenant_id": auth.tenant_id,
                "query": query,
                "total_results": len(results),
                "results": results,
            }
            if expand_hops > 0:
                out_payload["expand_hops"] = expand_hops
                out_payload["epistemic_alerts"] = epistemic_alerts
            return _tool_text_result(out_payload)

        if name == "kc_read_note":
            rel_path = str(args.get("path") or "").strip()
            if not rel_path:
                raise ValueError("'path' must be a non-empty string")
            raw_markdown = bool(args.get("raw_markdown", False))
            rec = self.store.read_note(
                auth.tenant_id, rel_path, allow_shared=self.enable_shared_patterns
            )
            _, yaml_text, body = split_frontmatter(rec.content)
            fm = parse_frontmatter(yaml_text, strict=False) if yaml_text else {}
            trust_tier = derive_trust_tier(fm) if isinstance(fm, dict) else "unverified"
            is_untrusted = rec.plane == "tenant" and rec.rel_path.startswith("raw/")
            if is_untrusted:
                rendered_body = _fence_untrusted_source(rec.rel_path, body)
                related_notes: list[dict[str, str]] = []
            else:
                rendered_body, related_notes = _rewrite_vault_links_for_chat(
                    rec.rel_path, body, rewrite_links=(not raw_markdown)
                )
            return _tool_text_result(
                {
                    "tenant_id": auth.tenant_id,
                    "path": rec.rel_path,
                    "plane": rec.plane,
                    "generation": rec.generation,
                    "size_bytes": rec.size_bytes,
                    "trust_tier": trust_tier,
                    "untrusted_source": is_untrusted,
                    "related_notes": related_notes,
                    "frontmatter": fm if isinstance(fm, dict) else {},
                    "content": rendered_body,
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
            rel_path = validate_writable_rel_path(str(args.get("path") or "").strip())
            content = str(args.get("content") or "")
            expected_gen = args.get("expected_generation")
            check_dups = bool(args.get("check_duplicates", True))
            force_create = bool(args.get("force_create", False))
            update_index = bool(args.get("update_index", True))
            _, yaml_text, _ = split_frontmatter(content)
            fm = parse_frontmatter(yaml_text, strict=True) if yaml_text else {}
            if not isinstance(fm, dict) or not fm.get("title") or not fm.get("type"):
                raise ValueError(
                    "OKF frontmatter with at least 'title' and 'type' is required for kc_write_note"
                )

            note_title = str(fm.get("title") or "").strip()
            note_type = str(fm.get("type") or "concept").strip()
            file_exists = False
            try:
                self.store.read_note(auth.tenant_id, rel_path, allow_shared=False)
                file_exists = True
            except NoteNotFoundError:
                file_exists = False

            if not file_exists and check_dups and not force_create:
                tenant_dir, _ = self.store.materialize_tenant_dir(
                    auth.tenant_id, include_shared=False
                )
                if tenant_dir.is_dir():
                    dup_report = check_duplicate(tenant_dir, note_title, limit=5)
                    matches = [
                        m
                        for m in dup_report.get("matches", [])
                        if str(m.get("id") or "").startswith("wiki/")
                        and str(m.get("id") or "") != rel_path
                    ]
                    if dup_report.get("create_safety") in ("exists", "probable") and matches:
                        return _tool_text_result(
                            {
                                "tenant_id": auth.tenant_id,
                                "path": rel_path,
                                "status": "duplicate_warning",
                                "create_safety": dup_report.get("create_safety"),
                                "matches": matches,
                                "hint": (
                                    "A similar note already exists in this vault. Read and update "
                                    "the existing note via kc_read_note + kc_write_note, or re-call "
                                    "kc_write_note with force_create=true to create a new file."
                                ),
                            }
                        )

            rec = self.store.write_note(
                auth.tenant_id,
                rel_path,
                content,
                expected_generation=str(expected_gen) if expected_gen is not None else None,
            )

            tags_raw = fm.get("tags")
            domain = (
                str(tags_raw[0])
                if isinstance(tags_raw, list) and tags_raw
                else note_type
            )
            summary = str(fm.get("description") or note_title).strip()
            bookkeeping = self._bookkeep_index_and_log(
                auth,
                rel_path=rec.rel_path,
                title=note_title,
                note_type=note_type,
                domain=domain,
                summary=summary,
                action="write",
                update_index=update_index,
            )
            return _tool_text_result(
                {
                    "tenant_id": auth.tenant_id,
                    "path": rec.rel_path,
                    "generation": rec.generation,
                    "size_bytes": rec.size_bytes,
                    "status": "written",
                    "caller": _sanitize_caller_label(auth),
                    "index_updated": bookkeeping["index_updated"],
                    "log_updated": bookkeeping["log_updated"],
                }
            )

        if name == "kc_capture_raw":
            if not self.allow_writes:
                raise PermissionError("Write tools are disabled on this server")
            title = str(args.get("title") or "").strip()
            raw_content = str(args.get("content") or "")
            if len(title) < 2 or len(title) > 200:
                raise ValueError("'title' must be between 2 and 200 characters")
            if not raw_content.strip():
                raise ValueError("'content' must be non-empty")

            source_type = str(args.get("source_type") or "document").strip().lower()
            if source_type not in _VALID_CAPTURE_SOURCE_TYPES:
                raise ValueError(
                    f"source_type must be one of {sorted(_VALID_CAPTURE_SOURCE_TYPES)}"
                )
            source_uri = _validate_https_uri(str(args.get("source_uri") or ""))
            raw_system = str(args.get("source_system") or "").strip().lower()
            if raw_system and not _SAFE_SOURCE_SYSTEM_RE.fullmatch(raw_system):
                raise ValueError(
                    "source_system must match ^[a-z0-9][a-z0-9._-]{0,39}$"
                )

            explicit_fname = str(args.get("filename") or "").strip()
            rel_path = (
                validate_raw_capture_path(explicit_fname)
                if explicit_fname
                else build_raw_capture_path(title)
            )
            content_sha256 = hashlib.sha256(raw_content.encode("utf-8")).hexdigest()
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            caller = _sanitize_caller_label(auth)
            source_slug = Path(rel_path).stem
            safe_title_yaml = title.replace("\\", "\\\\").replace('"', "'").replace("\n", " ")
            safe_caller_yaml = caller.replace("\\", "\\\\").replace('"', "'")
            source_resource = source_uri or f"/{rel_path}"

            frontmatter_lines = [
                "---",
                f'title: "{safe_title_yaml}"',
                "type: raw-source",
                f"source_type: {source_type}",
            ]
            if raw_system:
                frontmatter_lines.append(f"source_system: {raw_system}")
            if source_uri:
                frontmatter_lines.append(f'source_uri: "{source_uri}"')
            frontmatter_lines.extend(
                [
                    f'captured_by: "{safe_caller_yaml}"',
                    f'captured_at: "{now_iso}"',
                    f'source_sha256: "{content_sha256}"',
                    "sources:",
                    f"  - id: {source_slug}",
                    f'    resource: "{source_resource}"',
                    "---",
                    "",
                    f"# {title}",
                    "",
                    raw_content.rstrip("\n"),
                    "",
                ]
            )
            md_payload = "\n".join(frontmatter_lines)

            rec = self.store.capture_raw_drop(auth.tenant_id, rel_path, md_payload)
            self._bookkeep_index_and_log(
                auth,
                rel_path=rec.rel_path,
                title=title,
                note_type="raw-source",
                domain=raw_system or source_type,
                summary=title,
                action="capture",
                update_index=False,
            )
            return _tool_text_result(
                {
                    "tenant_id": auth.tenant_id,
                    "path": rec.rel_path,
                    "generation": rec.generation,
                    "size_bytes": rec.size_bytes,
                    "source_sha256": content_sha256,
                    "source_type": source_type,
                    "source_system": raw_system or None,
                    "source_uri": source_uri or None,
                    "captured_by": caller,
                    "status": "captured",
                }
            )

        if name == "kc_start_compile":
            if not self.allow_writes or self.compiler_runner is None:
                raise PermissionError("Async compiler worker is not enabled on this server")
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            ts_slug = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            job_id = f"compile-{ts_slug}-{secrets.token_hex(4)}"
            caller = _sanitize_caller_label(auth)
            receipt_path = f".kc_compile_jobs/{job_id}.json"
            initial_receipt: dict[str, Any] = {
                "tenant_id": auth.tenant_id,
                "job_id": job_id,
                "status": "running",
                "triggered_by": caller,
                "started_at": now_iso,
                "execution_name": "",
            }
            gen = self.store.write_internal_json(
                auth.tenant_id, receipt_path, initial_receipt, expected_generation="0"
            )
            try:
                exec_name = self.compiler_runner.start_job(
                    tenant_id=auth.tenant_id,
                    job_id=job_id,
                    triggered_by=caller,
                )
            except Exception as exc:
                initial_receipt["status"] = "failed"
                initial_receipt["error"] = str(exc)[:300]
                self.store.write_internal_json(
                    auth.tenant_id, receipt_path, initial_receipt, expected_generation=gen
                )
                raise StorageError(f"Failed to start compile job: {exc}") from exc

            initial_receipt["execution_name"] = exec_name
            self.store.write_internal_json(
                auth.tenant_id, receipt_path, initial_receipt, expected_generation=gen
            )
            return _tool_text_result(
                {
                    "tenant_id": auth.tenant_id,
                    "job_id": job_id,
                    "execution_name": exec_name,
                    "status": "running",
                    "triggered_by": caller,
                    "started_at": now_iso,
                }
            )

        if name == "kc_get_compile_status":
            if not self.allow_writes or self.compiler_runner is None:
                raise PermissionError("Async compiler worker is not enabled on this server")
            job_id = str(args.get("job_id") or "").strip()
            if not _SAFE_JOB_ID_RE.fullmatch(job_id):
                raise ValueError("Invalid job_id format")
            receipt_path = f".kc_compile_jobs/{job_id}.json"
            found = self.store.read_internal_json(auth.tenant_id, receipt_path)
            if found is None:
                raise NoteNotFoundError(f"Compile job not found: {job_id}")
            receipt, _gen = found
            if receipt.get("tenant_id") != auth.tenant_id:
                raise NoteNotFoundError(f"Compile job not found: {job_id}")

            status = str(receipt.get("status") or "running")
            exec_name = str(receipt.get("execution_name") or "")
            if status == "running" and exec_name:
                try:
                    polled = self.compiler_runner.get_execution_status(exec_name)
                    polled_status = str(polled.get("status") or "running")
                    if polled_status in ("completed", "failed"):
                        refreshed = self.store.read_internal_json(auth.tenant_id, receipt_path)
                        if refreshed is not None:
                            receipt = refreshed[0]
                            status = str(receipt.get("status") or polled_status)
                        else:
                            status = polled_status
                        if status == "running":
                            status = polled_status
                except Exception as exc:
                    logger.warning("Failed polling compile execution %s: %s", exec_name, exc)

            if status == "completed":
                self.store.invalidate_tenant_cache(auth.tenant_id)

            elapsed_sec = receipt.get("elapsed_sec")
            if elapsed_sec is None and receipt.get("started_at"):
                try:
                    started_dt = datetime.fromisoformat(
                        str(receipt["started_at"]).replace("Z", "+00:00")
                    )
                    elapsed_sec = round(
                        max(0.0, (datetime.now(timezone.utc) - started_dt).total_seconds()),
                        2,
                    )
                except ValueError:
                    elapsed_sec = None

            return _tool_text_result(
                {
                    "tenant_id": auth.tenant_id,
                    "job_id": job_id,
                    "execution_name": exec_name,
                    "status": status,
                    "wiki_notes": receipt.get("wiki_notes"),
                    "is_healthy": receipt.get("is_healthy"),
                    "strict_passed": receipt.get("strict_passed"),
                    "uploaded_count": receipt.get("uploaded_count"),
                    "elapsed_sec": elapsed_sec,
                    "error": receipt.get("error"),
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
            html_doc = self.render_tenant_graph_html(auth, mcp_app_mode=True)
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
                        "compiler_enabled": bool(
                            app.allow_writes and app.compiler_runner is not None
                        ),
                    },
                )
                return

            if path == "/graph":
                auth = self._authenticate()
                if auth is None:
                    return
                try:
                    html_doc = app.render_tenant_graph_html(auth, mcp_app_mode=False)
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

    compiler_job_name = (src.get("KC_MCP_COMPILER_JOB_NAME") or "").strip()
    compiler_runner: CompilerJobRunner | None = (
        CloudRunJobCompilerRunner(compiler_job_name)
        if (allow_writes and compiler_job_name)
        else None
    )

    return KnowledgeCompilerMcpApp(
        authenticator=authenticator,
        store=store,
        allow_writes=allow_writes,
        enable_shared_patterns=enable_shared,
        allowed_origins=allowed_origins,
        compiler_runner=compiler_runner,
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
