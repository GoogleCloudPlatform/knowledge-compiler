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
"""Tenant-isolated vault storage backends (GCS and local filesystem).

Enforces strict prefix containment (`tenants/<verified_tenant_id>/`), an
optional read-only `shared/` plane, symlink/path-traversal guards, immutable
`raw/` protection, and optimistic concurrency writes (`if_generation_match`).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import tempfile
import threading
import time
from typing import Any, Mapping, Protocol

from tenant_auth import validate_tenant_id

MAX_NOTE_BYTES = 1_048_576  # 1 MiB per Markdown note
_ALLOWED_READ_ROOT_FILES = frozenset({"index.md", "log.md", "purpose.md", "README.md"})
_ALLOWED_BOOKKEEPING_ROOT_FILES = frozenset({"index.md", "log.md"})
_ALLOWED_READ_DIRS = frozenset({"wiki", "raw", "shared"})
_SAFE_RAW_FILENAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,120}\.md$")
_SAFE_INTERNAL_JSON_RE = re.compile(
    r"^(?:\.kc_compile_lock\.json|\.kc_compile_jobs/[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}\.json)$"
)


class StorageError(Exception):
    """Base error for vault storage operations."""


class PathSecurityError(StorageError):
    """Raised when a requested path violates tenant containment or safety rules."""


class NoteNotFoundError(StorageError):
    """Raised when a requested note does not exist in the tenant vault."""


class ConcurrencyConflictError(StorageError):
    """Raised when an optimistic-locking write fails its generation precondition."""


@dataclass(frozen=True)
class NoteRecord:
    """A single Markdown note retrieved from a tenant or shared vault plane."""

    rel_path: str
    plane: str
    content: str
    generation: str
    size_bytes: int


def validate_vault_rel_path(
    rel_path: str,
    *,
    allow_shared_prefix: bool = False,
) -> tuple[str, str]:
    """Validate a vault-relative Markdown path and return `(plane, normalized_rel)`.

    Rejects empty paths, leading slashes, backslashes, null/control chars,
    parent traversal (`..`), hidden path segments, and non-Markdown files.
    """
    raw = str(rel_path or "").strip()
    if not raw:
        raise PathSecurityError("Path must not be empty")
    if "\x00" in raw or any(ord(ch) < 32 for ch in raw):
        raise PathSecurityError("Path contains forbidden control characters")
    if "\\" in raw or raw.startswith("/"):
        raise PathSecurityError("Path must be vault-relative with POSIX separators")

    posix = PurePosixPath(raw)
    parts = posix.parts
    if not parts:
        raise PathSecurityError("Invalid empty path")

    for part in parts:
        if part in ("", ".", "..") or part.startswith("."):
            raise PathSecurityError(f"Forbidden path segment: {part!r}")

    if not parts[-1].lower().endswith(".md"):
        raise PathSecurityError("Only Markdown (.md) notes are accessible")

    normalized = posix.as_posix()
    if parts[0] == "shared":
        if not allow_shared_prefix:
            raise PathSecurityError("Shared patterns plane is disabled")
        if len(parts) < 2:
            raise PathSecurityError("Invalid shared note path")
        inner = PurePosixPath(*parts[1:]).as_posix()
        return "shared", inner

    if len(parts) == 1:
        if parts[0] not in _ALLOWED_READ_ROOT_FILES:
            raise PathSecurityError(f"Root file not accessible: {parts[0]!r}")
        return "tenant", normalized

    if parts[0] not in ("wiki", "raw"):
        raise PathSecurityError(f"Directory not accessible: {parts[0]!r}")
    return "tenant", normalized


def validate_writable_rel_path(rel_path: str) -> str:
    """Validate that a write target stays strictly inside `wiki/` (never `raw/`, `shared/`, or reserved OKF files)."""
    plane, normalized = validate_vault_rel_path(rel_path, allow_shared_prefix=False)
    if plane != "tenant":
        raise PathSecurityError("Shared patterns plane is strictly read-only")
    if not normalized.startswith("wiki/"):
        raise PathSecurityError(
            "Writes are permitted only under wiki/ (raw/ is immutable and root files are protected)"
        )
    if PurePosixPath(normalized).name.lower() in _ALLOWED_BOOKKEEPING_ROOT_FILES:
        raise PathSecurityError(
            "Reserved OKF bundle metadata files (index.md, log.md) cannot be written as concept notes"
        )
    return normalized


def validate_raw_capture_path(filename: str) -> str:
    """Validate and normalize a create-only capture target strictly under `raw/<name>.md`."""
    raw = str(filename or "").strip()
    if not raw or "\x00" in raw or any(ord(ch) < 32 for ch in raw):
        raise PathSecurityError("Capture filename contains forbidden characters")
    if "\\" in raw or raw.startswith("/"):
        raise PathSecurityError("Capture filename must be relative POSIX")
    posix = PurePosixPath(raw)
    parts = posix.parts
    if len(parts) == 2 and parts[0] == "raw":
        leaf = parts[1]
    elif len(parts) == 1:
        leaf = parts[0]
    else:
        raise PathSecurityError("Raw capture path must be directly under raw/<filename>.md")
    if leaf in ("", ".", "..") or leaf.startswith(".") or not _SAFE_RAW_FILENAME_RE.fullmatch(leaf):
        raise PathSecurityError(f"Unsafe raw capture filename: {leaf!r}")
    return f"raw/{leaf}"


def build_raw_capture_path(title: str, *, date_str: str | None = None) -> str:
    """Build a deterministic, collision-safe `raw/YYYY-MM-DD-<slug>.md` path from a title."""
    day = (date_str or datetime.now(timezone.utc).strftime("%Y-%m-%d")).strip()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    slug = re.sub(r"[^a-z0-9]+", "-", str(title or "").lower()).strip("-")[:72]
    if not slug:
        slug = "capture"
    return validate_raw_capture_path(f"raw/{day}-{slug}.md")


def validate_root_bookkeeping_path(rel_path: str) -> str:
    """Validate an internal server-side bookkeeping path (`index.md` or `log.md` only)."""
    cleaned = str(rel_path or "").strip()
    if cleaned not in _ALLOWED_BOOKKEEPING_ROOT_FILES:
        raise PathSecurityError(
            f"Root bookkeeping is strictly limited to index.md and log.md (got {cleaned!r})"
        )
    return cleaned


def validate_internal_json_path(rel_path: str) -> str:
    """Validate an internal tenant-scoped metadata JSON path (compile locks/jobs only)."""
    cleaned = str(rel_path or "").strip()
    if not _SAFE_INTERNAL_JSON_RE.fullmatch(cleaned):
        raise PathSecurityError(f"Forbidden internal metadata path: {cleaned!r}")
    return cleaned


def _has_symlink_component(target: Path, stop_at: Path) -> bool:
    """Return True if target or any ancestor up to stop_at is a symlink."""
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


def _sha256_generation(data: bytes) -> str:
    """Deterministic content-based generation token for local filesystem stores."""
    return hashlib.sha256(data).hexdigest()[:16]


class TenantVaultStore(Protocol):
    """Protocol implemented by both Local and GCS tenant-isolated vault stores."""

    def list_notes(
        self,
        tenant_id: str,
        *,
        include_raw: bool = False,
        include_shared: bool = False,
    ) -> list[dict[str, str]]: ...

    def read_note(
        self,
        tenant_id: str,
        rel_path: str,
        *,
        allow_shared: bool = True,
    ) -> NoteRecord: ...

    def write_note(
        self,
        tenant_id: str,
        rel_path: str,
        content: str,
        *,
        expected_generation: str | None = None,
    ) -> NoteRecord: ...

    def capture_raw_drop(
        self,
        tenant_id: str,
        rel_path: str,
        content: str,
    ) -> NoteRecord: ...

    def write_root_bookkeeping(
        self,
        tenant_id: str,
        rel_path: str,
        content: str,
        *,
        expected_generation: str | None = None,
    ) -> NoteRecord: ...

    def read_internal_json(
        self,
        tenant_id: str,
        rel_path: str,
    ) -> tuple[dict[str, Any], str] | None: ...

    def write_internal_json(
        self,
        tenant_id: str,
        rel_path: str,
        data: Mapping[str, Any],
        *,
        expected_generation: str | None = None,
    ) -> str: ...

    def materialize_tenant_dir(
        self,
        tenant_id: str,
        *,
        include_shared: bool = False,
    ) -> tuple[Path, Path | None]: ...

    def invalidate_tenant_cache(self, tenant_id: str) -> None: ...


class LocalTenantVaultStore:
    """Local filesystem multi-tenant vault store for development and hermetic tests.

    Layout:
      <root>/tenants/<tenant_id>/...   (isolated per verified tenant)
      <root>/shared/...                (optional read-only sanitized patterns)
    """

    def __init__(self, root_dir: Path | str, *, enable_shared: bool = True) -> None:
        self.root_dir = Path(root_dir).expanduser().resolve()
        self.enable_shared = enable_shared
        self._lock = threading.RLock()

    def _tenant_root(self, tenant_id: str) -> Path:
        tid = validate_tenant_id(tenant_id)
        t_dir = (self.root_dir / "tenants" / tid).resolve()
        if not t_dir.is_relative_to(self.root_dir / "tenants"):
            raise PathSecurityError("Tenant directory escapes tenants root")
        return t_dir

    def _shared_root(self) -> Path:
        s_dir = (self.root_dir / "shared").resolve()
        if not s_dir.is_relative_to(self.root_dir):
            raise PathSecurityError("Shared directory escapes root")
        return s_dir

    def _resolve_safe_file(self, base_dir: Path, rel_path: str) -> Path:
        target = base_dir / rel_path
        if _has_symlink_component(target, base_dir):
            raise PathSecurityError("Symlinks are forbidden inside tenant vaults")
        resolved = target.resolve()
        if not resolved.is_relative_to(base_dir.resolve()):
            raise PathSecurityError("Resolved path escapes tenant root")
        return resolved

    def _collect_md_entries(
        self,
        base_dir: Path,
        *,
        plane: str,
        include_raw: bool,
    ) -> list[dict[str, str]]:
        if not base_dir.is_dir():
            return []
        entries: list[dict[str, str]] = []
        for cur_root, dirs, files in os.walk(base_dir, topdown=True, followlinks=False):
            dirs[:] = sorted(
                d for d in dirs if not d.startswith(".") and (include_raw or d != "raw")
            )
            cur_p = Path(cur_root)
            for fname in sorted(files):
                if not fname.lower().endswith(".md") or fname.startswith("."):
                    continue
                fpath = cur_p / fname
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                rel = fpath.relative_to(base_dir).as_posix()
                if plane == "shared":
                    display = f"shared/{rel}"
                else:
                    if "/" not in rel and rel not in _ALLOWED_READ_ROOT_FILES:
                        continue
                    if "/" in rel and rel.split("/", 1)[0] not in ("wiki", "raw"):
                        continue
                    display = rel
                entries.append({"path": display, "plane": plane})
        return entries

    def list_notes(
        self,
        tenant_id: str,
        *,
        include_raw: bool = False,
        include_shared: bool = False,
    ) -> list[dict[str, str]]:
        t_root = self._tenant_root(tenant_id)
        out = self._collect_md_entries(t_root, plane="tenant", include_raw=include_raw)
        if include_shared and self.enable_shared:
            out.extend(
                self._collect_md_entries(
                    self._shared_root(), plane="shared", include_raw=False
                )
            )
        return out

    def read_note(
        self,
        tenant_id: str,
        rel_path: str,
        *,
        allow_shared: bool = True,
    ) -> NoteRecord:
        plane, inner_rel = validate_vault_rel_path(
            rel_path, allow_shared_prefix=(allow_shared and self.enable_shared)
        )
        base_dir = self._shared_root() if plane == "shared" else self._tenant_root(tenant_id)
        if not base_dir.is_dir():
            raise NoteNotFoundError(f"Vault plane not initialized for {plane}")
        fpath = self._resolve_safe_file(base_dir, inner_rel)
        if not fpath.is_file():
            raise NoteNotFoundError(f"Note not found: {rel_path}")
        raw_bytes = fpath.read_bytes()
        if len(raw_bytes) > MAX_NOTE_BYTES:
            raise StorageError("Note exceeds maximum size limit")
        return NoteRecord(
            rel_path=f"shared/{inner_rel}" if plane == "shared" else inner_rel,
            plane=plane,
            content=raw_bytes.decode("utf-8"),
            generation=_sha256_generation(raw_bytes),
            size_bytes=len(raw_bytes),
        )

    def _write_validated_local_file(
        self,
        tenant_id: str,
        inner_rel: str,
        content: str,
        *,
        expected_generation: str | None = None,
    ) -> NoteRecord:
        payload = content.encode("utf-8")
        if len(payload) > MAX_NOTE_BYTES:
            raise StorageError("Note exceeds 1 MiB size limit")

        with self._lock:
            t_root = self._tenant_root(tenant_id)
            t_root.mkdir(parents=True, exist_ok=True)
            fpath = self._resolve_safe_file(t_root, inner_rel)
            exists = fpath.is_file()
            current_gen = _sha256_generation(fpath.read_bytes()) if exists else "0"

            if expected_generation is not None:
                exp = str(expected_generation).strip()
                if exp != current_gen:
                    raise ConcurrencyConflictError(
                        f"Generation mismatch for {inner_rel}: expected {exp!r}, current {current_gen!r}"
                    )

            fpath.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".kc_tmp_", dir=str(fpath.parent))
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(payload)
                os.replace(tmp_name, fpath)
            except Exception:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
                raise

            return NoteRecord(
                rel_path=inner_rel,
                plane="tenant",
                content=content,
                generation=_sha256_generation(payload),
                size_bytes=len(payload),
            )

    def write_note(
        self,
        tenant_id: str,
        rel_path: str,
        content: str,
        *,
        expected_generation: str | None = None,
    ) -> NoteRecord:
        inner_rel = validate_writable_rel_path(rel_path)
        return self._write_validated_local_file(
            tenant_id, inner_rel, content, expected_generation=expected_generation
        )

    def capture_raw_drop(
        self,
        tenant_id: str,
        rel_path: str,
        content: str,
    ) -> NoteRecord:
        inner_rel = validate_raw_capture_path(rel_path)
        return self._write_validated_local_file(
            tenant_id, inner_rel, content, expected_generation="0"
        )

    def write_root_bookkeeping(
        self,
        tenant_id: str,
        rel_path: str,
        content: str,
        *,
        expected_generation: str | None = None,
    ) -> NoteRecord:
        inner_rel = validate_root_bookkeeping_path(rel_path)
        return self._write_validated_local_file(
            tenant_id, inner_rel, content, expected_generation=expected_generation
        )

    def read_internal_json(
        self,
        tenant_id: str,
        rel_path: str,
    ) -> tuple[dict[str, Any], str] | None:
        inner_rel = validate_internal_json_path(rel_path)
        with self._lock:
            t_root = self._tenant_root(tenant_id)
            if not t_root.is_dir():
                return None
            fpath = self._resolve_safe_file(t_root, inner_rel)
            if not fpath.is_file():
                return None
            raw_bytes = fpath.read_bytes()
            data = json.loads(raw_bytes.decode("utf-8"))
            if not isinstance(data, dict):
                return None
            return data, _sha256_generation(raw_bytes)

    def write_internal_json(
        self,
        tenant_id: str,
        rel_path: str,
        data: Mapping[str, Any],
        *,
        expected_generation: str | None = None,
    ) -> str:
        inner_rel = validate_internal_json_path(rel_path)
        text = json.dumps(dict(data), indent=2, ensure_ascii=False) + "\n"
        rec = self._write_validated_local_file(
            tenant_id, inner_rel, text, expected_generation=expected_generation
        )
        return rec.generation

    def materialize_tenant_dir(
        self,
        tenant_id: str,
        *,
        include_shared: bool = False,
    ) -> tuple[Path, Path | None]:
        t_root = self._tenant_root(tenant_id)
        shared_dir = (
            self._shared_root()
            if (include_shared and self.enable_shared and self._shared_root().is_dir())
            else None
        )
        return t_root, shared_dir

    def invalidate_tenant_cache(self, tenant_id: str) -> None:
        validate_tenant_id(tenant_id)


class GcsTenantVaultStore:
    """Google Cloud Storage tenant-isolated vault backend with local read cache.

    Objects are strictly scoped under:
      gs://<bucket>/tenants/<verified_tenant_id>/...
      gs://<bucket>/shared/...  (optional read-only plane)
    """

    def __init__(
        self,
        bucket_name: str,
        *,
        project_id: str | None = None,
        enable_shared: bool = True,
        cache_dir: Path | str | None = None,
        cache_ttl_seconds: float = 15.0,
        storage_client: object | None = None,
    ) -> None:
        if not bucket_name or not bucket_name.strip():
            raise ValueError("GCS bucket_name is required")
        self.bucket_name = bucket_name.strip()
        self.project_id = (project_id or "").strip() or None
        self.enable_shared = enable_shared
        self.cache_ttl_seconds = max(0.0, float(cache_ttl_seconds))
        self._client = storage_client
        self._lock = threading.RLock()
        self._cache_timestamps: dict[str, float] = {}
        if cache_dir is not None:
            self._cache_root = Path(cache_dir).expanduser().resolve()
        else:
            self._cache_root = Path(tempfile.mkdtemp(prefix="kc_mcp_cache_")).resolve()
        self._cache_root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self._cache_root, 0o700)
        except OSError:
            pass

    def _get_bucket(self):  # type: ignore[no-untyped-def]
        if self._client is None:
            from google.cloud import storage  # type: ignore[import-not-found]

            self._client = storage.Client(project=self.project_id)
        return self._client.bucket(self.bucket_name)

    def _tenant_prefix(self, tenant_id: str) -> str:
        tid = validate_tenant_id(tenant_id)
        return f"tenants/{tid}/"

    def _object_name(self, tenant_id: str, plane: str, inner_rel: str) -> str:
        if plane == "shared":
            return f"shared/{inner_rel}"
        return f"{self._tenant_prefix(tenant_id)}{inner_rel}"

    def _invalidate_cache(self, cache_key: str) -> None:
        with self._lock:
            self._cache_timestamps.pop(cache_key, None)

    def list_notes(
        self,
        tenant_id: str,
        *,
        include_raw: bool = False,
        include_shared: bool = False,
    ) -> list[dict[str, str]]:
        bucket = self._get_bucket()
        prefix = self._tenant_prefix(tenant_id)
        entries: list[dict[str, str]] = []

        for blob in bucket.list_blobs(prefix=prefix):
            name = str(blob.name)
            if name.endswith("/") or not name.lower().endswith(".md"):
                continue
            rel = name[len(prefix) :]
            try:
                _, norm = validate_vault_rel_path(rel, allow_shared_prefix=False)
            except PathSecurityError:
                continue
            if not include_raw and norm.startswith("raw/"):
                continue
            entries.append({"path": norm, "plane": "tenant"})

        if include_shared and self.enable_shared:
            for blob in bucket.list_blobs(prefix="shared/"):
                name = str(blob.name)
                if name.endswith("/") or not name.lower().endswith(".md"):
                    continue
                try:
                    _, inner = validate_vault_rel_path(name, allow_shared_prefix=True)
                except PathSecurityError:
                    continue
                entries.append({"path": f"shared/{inner}", "plane": "shared"})

        entries.sort(key=lambda item: (item["plane"], item["path"]))
        return entries

    def read_note(
        self,
        tenant_id: str,
        rel_path: str,
        *,
        allow_shared: bool = True,
    ) -> NoteRecord:
        plane, inner_rel = validate_vault_rel_path(
            rel_path, allow_shared_prefix=(allow_shared and self.enable_shared)
        )
        bucket = self._get_bucket()
        blob = bucket.blob(self._object_name(tenant_id, plane, inner_rel))
        if not blob.exists():
            raise NoteNotFoundError(f"Note not found: {rel_path}")
        blob.reload()
        raw_bytes = blob.download_as_bytes()
        if len(raw_bytes) > MAX_NOTE_BYTES:
            raise StorageError("Note exceeds 1 MiB size limit")
        return NoteRecord(
            rel_path=f"shared/{inner_rel}" if plane == "shared" else inner_rel,
            plane=plane,
            content=raw_bytes.decode("utf-8"),
            generation=str(blob.generation or "0"),
            size_bytes=len(raw_bytes),
        )

    def _upload_validated_gcs_blob(
        self,
        tenant_id: str,
        inner_rel: str,
        content: str,
        *,
        expected_generation: str | None = None,
        content_type: str = "text/markdown; charset=utf-8",
        invalidate_cache: bool = True,
    ) -> NoteRecord:
        payload = content.encode("utf-8")
        if len(payload) > MAX_NOTE_BYTES:
            raise StorageError("Note exceeds 1 MiB size limit")

        bucket = self._get_bucket()
        blob = bucket.blob(self._object_name(tenant_id, "tenant", inner_rel))
        kwargs: dict[str, object] = {"content_type": content_type}
        if expected_generation is not None:
            try:
                kwargs["if_generation_match"] = int(str(expected_generation).strip())
            except ValueError as exc:
                raise ConcurrencyConflictError(
                    "GCS expected_generation must be an integer generation string"
                ) from exc

        try:
            blob.upload_from_string(payload, **kwargs)
        except Exception as exc:
            if type(exc).__name__ == "PreconditionFailed" or "412" in str(exc):
                raise ConcurrencyConflictError(
                    f"GCS precondition failed for {inner_rel}"
                ) from exc
            raise

        if invalidate_cache:
            self._invalidate_cache(f"tenant:{validate_tenant_id(tenant_id)}")
        return NoteRecord(
            rel_path=inner_rel,
            plane="tenant",
            content=content,
            generation=str(blob.generation or "0"),
            size_bytes=len(payload),
        )

    def write_note(
        self,
        tenant_id: str,
        rel_path: str,
        content: str,
        *,
        expected_generation: str | None = None,
    ) -> NoteRecord:
        inner_rel = validate_writable_rel_path(rel_path)
        return self._upload_validated_gcs_blob(
            tenant_id, inner_rel, content, expected_generation=expected_generation
        )

    def capture_raw_drop(
        self,
        tenant_id: str,
        rel_path: str,
        content: str,
    ) -> NoteRecord:
        inner_rel = validate_raw_capture_path(rel_path)
        return self._upload_validated_gcs_blob(
            tenant_id, inner_rel, content, expected_generation="0"
        )

    def write_root_bookkeeping(
        self,
        tenant_id: str,
        rel_path: str,
        content: str,
        *,
        expected_generation: str | None = None,
    ) -> NoteRecord:
        inner_rel = validate_root_bookkeeping_path(rel_path)
        return self._upload_validated_gcs_blob(
            tenant_id, inner_rel, content, expected_generation=expected_generation
        )

    def read_internal_json(
        self,
        tenant_id: str,
        rel_path: str,
    ) -> tuple[dict[str, Any], str] | None:
        inner_rel = validate_internal_json_path(rel_path)
        bucket = self._get_bucket()
        blob = bucket.blob(self._object_name(tenant_id, "tenant", inner_rel))
        if not blob.exists():
            return None
        blob.reload()
        raw_bytes = blob.download_as_bytes()
        if len(raw_bytes) > MAX_NOTE_BYTES:
            raise StorageError("Metadata JSON exceeds 1 MiB size limit")
        data = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(data, dict):
            return None
        return data, str(blob.generation or "0")

    def write_internal_json(
        self,
        tenant_id: str,
        rel_path: str,
        data: Mapping[str, Any],
        *,
        expected_generation: str | None = None,
    ) -> str:
        inner_rel = validate_internal_json_path(rel_path)
        text = json.dumps(dict(data), indent=2, ensure_ascii=False) + "\n"
        rec = self._upload_validated_gcs_blob(
            tenant_id,
            inner_rel,
            text,
            expected_generation=expected_generation,
            content_type="application/json; charset=utf-8",
            invalidate_cache=False,
        )
        return rec.generation

    def _sync_prefix_to_cache(self, cache_key: str, prefix: str, target_dir: Path) -> Path:
        now = time.monotonic()
        with self._lock:
            last_sync = self._cache_timestamps.get(cache_key)
            if (
                last_sync is not None
                and (now - last_sync) < self.cache_ttl_seconds
                and target_dir.is_dir()
            ):
                return target_dir

            staging = target_dir.parent / f"{target_dir.name}.staging"
            if staging.exists():
                shutil.rmtree(staging)
            staging.mkdir(parents=True, exist_ok=True)

            bucket = self._get_bucket()
            for blob in bucket.list_blobs(prefix=prefix):
                name = str(blob.name)
                if name.endswith("/") or not name.lower().endswith(".md"):
                    continue
                rel = name[len(prefix) :]
                try:
                    validate_vault_rel_path(rel, allow_shared_prefix=False)
                except PathSecurityError:
                    continue
                data = blob.download_as_bytes()
                if len(data) > MAX_NOTE_BYTES:
                    continue
                out_file = (staging / rel).resolve()
                if not out_file.is_relative_to(staging.resolve()):
                    continue
                out_file.parent.mkdir(parents=True, exist_ok=True)
                out_file.write_bytes(data)

            if target_dir.exists():
                shutil.rmtree(target_dir)
            staging.rename(target_dir)
            self._cache_timestamps[cache_key] = now
            return target_dir

    def materialize_tenant_dir(
        self,
        tenant_id: str,
        *,
        include_shared: bool = False,
    ) -> tuple[Path, Path | None]:
        tid = validate_tenant_id(tenant_id)
        digest = hashlib.sha256(tid.encode("utf-8")).hexdigest()[:24]
        t_dir = self._cache_root / f"t_{digest}"
        self._sync_prefix_to_cache(f"tenant:{tid}", self._tenant_prefix(tid), t_dir)

        s_dir: Path | None = None
        if include_shared and self.enable_shared:
            s_target = self._cache_root / "shared_plane"
            self._sync_prefix_to_cache("shared", "shared/", s_target)
            if any(s_target.rglob("*.md")):
                s_dir = s_target
        return t_dir, s_dir

    def invalidate_tenant_cache(self, tenant_id: str) -> None:
        self._invalidate_cache(f"tenant:{validate_tenant_id(tenant_id)}")
