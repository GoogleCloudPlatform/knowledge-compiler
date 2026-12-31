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
"""Stateless Pure-Stdlib Multi-Field Okapi BM25 Vault Search & Duplicate Checker.

Implements an in-memory, single-pass Okapi BM25 (`k1=1.5`, `b=0.75`) search and
pre-ingest duplicate detection engine for Open Knowledge Format (OKF v0.2)
Markdown vaults:
- Zero index files, zero `.sqlite` databases, and zero mutations inside `$VAULT/`.
- Linear `O(N)` identifier-aware tokenizer splitting `CamelCase`, `ACRONYMBoundary`,
  and `-`/`_`/`/`/`.`, while stripping stray boolean operators and punctuation.
- Multi-field weighted BM25 scoring across `title` (3.0x), `aliases` (2.5x),
  `tags` (2.0x), `headings` (1.5x), and `body` (1.0x), with folder/type boosts
  (`1.2x` for `wiki/concepts/` and `wiki/patterns/`) and lifecycle demotion
  (`0.4x` for `deprecated`, `archived`, or `superseded` notes).
- Excludes `raw/` by default; when `--include-raw` is passed, applies a `0.7x`
  weight and fences every `raw/` excerpt inside `<untrusted-snippet source="...">`.
- Rejects traversal, absolute/drive paths, ignored dirs, and symlinks below the
  resolved vault root in both BM25 scans and 1-hop graph expansion.
"""

from __future__ import annotations

import argparse
from collections import Counter
import contextlib
import functools
import html
import io
import json
import math
import os
from pathlib import Path, PureWindowsPath
import re
import sys
from typing import Any
import unicodedata

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import okf  # noqa: E402
from vault_lint import IGNORED_DIR_NAMES, find_vault_root  # noqa: E402

BM25_K1: float = 1.5
BM25_B: float = 0.75

FIELD_WEIGHT_TITLE: float = 3.0
FIELD_WEIGHT_ALIASES: float = 2.5
FIELD_WEIGHT_TAGS: float = 2.0
FIELD_WEIGHT_HEADINGS: float = 1.5
FIELD_WEIGHT_BODY: float = 1.0

CONCEPT_OR_PATTERN_BOOST: float = 1.2
DEPRECATED_OR_ARCHIVED_DEMOTION: float = 0.4
RAW_NOTE_WEIGHT: float = 0.7

# 1-hop typed epistemic graph expansion weights (used only when expand_hops >= 1)
_GRAPH_EDGE_WEIGHTS: dict[str, float] = {
    "SUPERSEDES": 0.85,
    "CONTRADICTS": 0.48,
    "CORROBORATES": 0.42,
    "EXTENDS": 0.38,
    "COMPLEMENTS": 0.28,
    "LINKS_TO": 0.10,
}
_ALERT_EDGE_TYPES: frozenset[str] = frozenset({"SUPERSEDES", "CONTRADICTS"})
_ANCHOR_FILENAMES: frozenset[str] = frozenset(
    {"index.md", "log.md", "purpose.md", "gemini.md", "agents.md", "claude.md", "readme.md"}
)

_STOP_OPERATORS: frozenset[str] = frozenset({"and", "or", "not", "near"})
_DEMOTED_STATUSES: frozenset[str] = frozenset(
    {"deprecated", "archived", "superseded"}
)
_BOOSTED_TYPES: frozenset[str] = frozenset({"concept", "pattern"})

_INVISIBLE_FORMAT_RE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]"
)
_ALNUM_WORD_RE = re.compile(r"[^\W_]+")
_HEADING_LINE_RE = re.compile(r"^[ \t]{0,3}#{1,6}[ \t]+(.+)$")
_WIKILINK_ALIASED_RE = re.compile(
    r"\[\[([^\[\]|\n]{1,512})\\?\|([^\[\]\n]{1,512})\]\]"
)
_WIKILINK_PLAIN_RE = re.compile(r"\[\[([^\[\]\n]{1,512})\]\]")
_MD_LINK_LABEL_RE = re.compile(r"(?<!!)\[([^\[\]\n]{1,512})\]\([^()\n]{1,512}\)")
_BLOCKQUOTE_LINE_RE = re.compile(r"(?m)^[ \t]*>+[ \t]*")
_MD_SYNTAX_CHARS_RE = re.compile(r"[*_`|#~]+")
_WHITESPACE_RUN_RE = re.compile(r"\s+")

_PROTECTED_QUERY_TECH_WORDS: frozenset[str] = frozenset(
    {
        "cloud",
        "google",
        "aws",
        "azure",
        "gcp",
        "spanner",
        "cloud spanner",
        "alloydb",
        "alloydb for postgresql",
        "bigquery",
        "cloud sql",
        "cloud run",
        "cloud storage",
        "cloud kms",
        "cloud workstations",
        "cloud pub/sub",
        "pub/sub",
        "vertex",
        "vertex ai",
        "gemini",
        "apigee",
        "apigee api management",
        "memorystore",
        "kubernetes",
        "google kubernetes engine",
        "database migration service",
        "migration center",
        "security command center",
        "model armor",
        "gke",
        "gce",
        "gcs",
        "adk",
        "mcp",
        "a2a",
        "okf",
        "kafka",
        "spark",
        "redis",
        "postgres",
        "postgresql",
        "mysql",
        "oracle",
        "sap",
        "enterprise",
        "global",
        "national",
        "regional",
        "general",
        "united",
        "american",
        "northern",
        "southern",
        "eastern",
        "western",
        "central",
        "federal",
        "public",
        "private",
        "digital",
        "modern",
        "open",
        "core",
        "bank",
        "banking",
        "financial",
        "finance",
        "insurance",
        "retail",
        "health",
        "healthcare",
        "energy",
        "utility",
        "telecom",
        "media",
        "group",
        "corp",
        "corporation",
        "inc",
        "llc",
        "ltd",
        "company",
        "industries",
        "holdings",
        "partners",
        "solutions",
        "technologies",
        "system",
        "systems",
        "service",
        "services",
        "platform",
        "data",
        "security",
        "network",
        "server",
        "database",
        "storage",
        "compute",
        "agent",
        "agents",
        "model",
        "armor",
        "migration",
        "center",
        "workstations",
    }
)


def _strip_invisible_and_normalize(text: str) -> str:
    """Strip invisible format/bidi/tag characters and NFKC-normalize in O(N) time."""
    if not text:
        return ""
    if text.isascii():
        return text
    cleaned = _INVISIBLE_FORMAT_RE.sub("", text)
    return unicodedata.normalize("NFKC", cleaned)


def _fold_diacritics(word: str) -> str:
    """Fold combining diacritical marks on Latin characters while preserving non-combining scripts (CJK, Cyrillic)."""
    if word.isascii():
        return word
    decomposed = unicodedata.normalize("NFKD", word)
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return unicodedata.normalize("NFKC", stripped)


def _is_valid_bm25_token(tok: str) -> bool:
    if not tok or tok in _STOP_OPERATORS:
        return False
    if len(tok) >= 2 or tok.isdigit():
        return True
    return not tok.isascii()


def _is_cjk_char(ch: str) -> bool:
    cp = ord(ch)
    return cp >= 0x2E80


def _append_token_with_folded(
    tokens: list[str], low_tok: str, *, emit_bigrams: bool = True
) -> None:
    if _is_valid_bm25_token(low_tok):
        tokens.append(low_tok)
    if not low_tok.isascii():
        folded = _fold_diacritics(low_tok).lower()
        if folded != low_tok and _is_valid_bm25_token(folded):
            tokens.append(folded)
        # A standalone pair is already indexed as the whole token.
        if emit_bigrams and len(low_tok) > 2:
            for i in range(1, len(low_tok)):
                if _is_cjk_char(low_tok[i - 1]) and _is_cjk_char(low_tok[i]):
                    tokens.append(low_tok[i - 1 : i + 1])


def _split_camel_and_acronym(word: str) -> list[str]:
    """Split an alphanumeric identifier on CamelCase and ACRONYMBoundary in O(N) time.

    Examples:
      - "BigQueryTable" -> ["Big", "Query", "Table"]
      - "HTTPServerV2" -> ["HTTP", "Server", "V2"]
      - "bm25" -> ["bm25"]
    """
    n = len(word)
    if n <= 1 or word.islower() or word.isdigit() or word.isupper():
        return [word]
    parts: list[str] = []
    start = 0
    for i in range(1, n):
        prev_c = word[i - 1]
        curr_c = word[i]
        if (
            (prev_c.islower() and curr_c.isupper())
            or (prev_c.isdigit() and curr_c.isupper())
            or (
                prev_c.isupper()
                and curr_c.isupper()
                and i + 1 < n
                and word[i + 1].islower()
            )
        ):
            parts.append(word[start:i])
            start = i
    parts.append(word[start:])
    return parts


def tokenize_for_bm25(text: str) -> list[str]:
    """Tokenize text or query into lowercase BM25 terms in linear O(N) time.

    - Safely ignores boolean operators (`AND`, `OR`, `NOT`, `NEAR`) and punctuation
      (`*`, `"`, `(`, `)`, `:`, `^`, `~`, `\\`, `[`, `]`, null bytes).
    - Splits compound identifiers on `-`, `_`, `/`, `.` as well as `CamelCase`
      and `ACRONYMBoundary`, preserving compound CamelCase tokens alongside their
      sub-parts (`BigQueryTable` -> `["bigquerytable", "big", "query", "table"]`,
      `HTTPServerV2` -> `["httpserverv2", "http", "server", "v2"]`).
    """
    if not text:
        return []
    norm = _strip_invisible_and_normalize(text)
    tokens: list[str] = []
    for raw_word in _ALNUM_WORD_RE.findall(norm):
        low_word = raw_word.lower()
        if low_word in _STOP_OPERATORS:
            continue
        if raw_word.islower() or raw_word.isdigit() or raw_word.isupper():
            _append_token_with_folded(tokens, low_word)
            continue
        sub_parts = _split_camel_and_acronym(raw_word)
        if len(sub_parts) <= 1:
            _append_token_with_folded(tokens, low_word)
            continue
        # The parts below already emit each CJK bigram in the identifier.
        _append_token_with_folded(tokens, low_word, emit_bigrams=False)
        for part in sub_parts:
            low_part = part.lower()
            if low_part in _STOP_OPERATORS:
                continue
            _append_token_with_folded(tokens, low_part)
    return tokens


def _tokenize_atomic_leaves(text: str) -> list[str]:
    """Tokenize text into atomic leaf tokens (without compound CamelCase wrapper tokens)."""
    if not text:
        return []
    norm = _strip_invisible_and_normalize(text)
    leaves: list[str] = []
    for raw_word in _ALNUM_WORD_RE.findall(norm):
        low_word = raw_word.lower()
        if low_word in _STOP_OPERATORS:
            continue
        sub_parts = _split_camel_and_acronym(raw_word)
        for part in sub_parts:
            low_part = part.lower()
            if low_part in _STOP_OPERATORS:
                continue
            _append_token_with_folded(leaves, low_part)
    return leaves


def expand_customer_anonymization_variants(
    anonymizations: dict[str, str],
) -> dict[str, str]:
    """Expand customer entity names with hyphen, underscore, concatenated, and distinctive-brand variants."""
    expanded: dict[str, str] = {}
    for cust_name, archetype in list(anonymizations.items()):
        if cust_name.strip().lower() in _PROTECTED_QUERY_TECH_WORDS:
            continue
        expanded[cust_name] = archetype

    for cust_name, archetype in list(expanded.items()):
        words = _ALNUM_WORD_RE.findall(cust_name)
        parts = (
            _split_camel_and_acronym(words[0])
            if len(words) == 1
            else words
        )
        if len(parts) >= 2:
            for joined in (
                "-".join(parts),
                "_".join(parts),
                "".join(parts),
                " ".join(parts),
            ):
                if (
                    len(joined) >= 2
                    and joined.lower() not in _PROTECTED_QUERY_TECH_WORDS
                    and joined not in expanded
                ):
                    expanded[joined] = archetype
            first_part = parts[0]
            if (
                len(first_part) >= 4
                and first_part.lower() not in _PROTECTED_QUERY_TECH_WORDS
                and first_part not in expanded
            ):
                expanded[first_part] = archetype
    return expanded


def normalize_query_for_dlp(query: str) -> str:
    """Normalize invisible characters, fullwidth NFKC characters, and Latin diacritics for query DLP matching."""
    norm = _strip_invisible_and_normalize(query)
    if norm.isascii():
        return norm
    out_chars: list[str] = []
    for ch in norm:
        if ord(ch) < 0x0250:
            folded = _fold_diacritics(ch)
            out_chars.append(folded if folded else ch)
        else:
            out_chars.append(ch)
    return "".join(out_chars)


def compute_bm25_idf(n_docs: int, df: int) -> float:
    """Compute standard positive Okapi BM25 IDF: ln(1 + (N - df + 0.5) / (df + 0.5))."""
    if n_docs <= 0 or df <= 0:
        return 0.0
    capped_df = min(df, n_docs)
    return math.log(1.0 + (n_docs - capped_df + 0.5) / (capped_df + 0.5))


def format_untrusted_raw_snippet(rel_path: str, snippet_text: str) -> str:
    """Wrap an excerpt from `raw/` inside `<untrusted-snippet source=\"raw/...\">...</untrusted-snippet>`.

    Escapes all `<` and `>` characters inside `snippet_text` and `rel_path` so
    malicious raw content containing literal `</untrusted-snippet>` can never
    break out of the tag fence.
    """
    clean_chars = [
        ch if (ord(ch) >= 32 or ch in ("\t", "\n")) else " "
        for ch in snippet_text
    ]
    collapsed = _WHITESPACE_RUN_RE.sub(" ", "".join(clean_chars)).strip()
    safe_source = html.escape(rel_path, quote=True)
    safe_body = html.escape(collapsed, quote=False)
    return f'<untrusted-snippet source="{safe_source}">{safe_body}</untrusted-snippet>'


def _coerce_string_list(val: Any) -> list[str]:
    if isinstance(val, list):
        return [
            str(item).strip()
            for item in val
            if item is not None and str(item).strip()
        ]
    if isinstance(val, str) and val.strip():
        return [val.strip()]
    return []


def _build_plain_excerpt(text: str, max_chars: int = 240) -> str:
    """Convert markdown body prose into a clean single-line excerpt in O(1) bounded time."""
    sample = text[:8192]
    if "<!--" in sample:
        sample = okf._strip_html_comments_linear(sample)
    if "```" in sample or "~~~" in sample:
        sample = okf._strip_fenced_code_linear(sample)
    sample = sample[:4096]
    unwrapped = _WIKILINK_ALIASED_RE.sub(r"\2", sample)
    unwrapped = _WIKILINK_PLAIN_RE.sub(r"\1", unwrapped)
    unwrapped = _MD_LINK_LABEL_RE.sub(r"\1", unwrapped)
    unwrapped = _BLOCKQUOTE_LINE_RE.sub(" ", unwrapped)
    cleaned = _MD_SYNTAX_CHARS_RE.sub(" ", unwrapped)
    collapsed = _WHITESPACE_RUN_RE.sub(" ", cleaned).strip()
    if len(collapsed) <= max_chars:
        return collapsed
    return collapsed[:max_chars] + "..."


def extract_note_fields(
    content_or_path: str | Path,
    stem: str = "",
) -> dict[str, Any]:
    """Parse an OKF Markdown note into separate fields for multi-field BM25 indexing."""
    if isinstance(content_or_path, Path):
        try:
            content = content_or_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            content = ""
        note_stem = content_or_path.stem
    else:
        content = content_or_path
        if "/" in stem or stem.endswith(".md"):
            note_stem = Path(stem).stem
        else:
            note_stem = stem or "Untitled"

    _fm_prefix, yaml_text, body = okf.split_frontmatter(content)
    if len(body) > 262_144:
        body = body[:262_144]
    fm: dict[str, Any] = {}
    yaml_within_cap = (
        yaml_text is not None
        and len(yaml_text) <= okf.MAX_FRONTMATTER_BYTES
        and not okf._DEEP_BRACKET_RE.search(yaml_text)
    )
    if yaml_text and yaml_within_cap:
        try:
            parsed_fm = okf.parse_frontmatter(
                yaml_text, strict=False, use_pyyaml=False
            )
            if isinstance(parsed_fm, dict):
                fm = parsed_fm
        except Exception:
            fm = {}

    raw_title = fm.get("title")
    fm_title = (
        str(raw_title).strip()
        if raw_title is not None and str(raw_title).strip()
        else ""
    )
    title = fm_title or note_stem
    if fm_title and fm_title.lower() != note_stem.lower():
        title_index_text = f"{fm_title} {note_stem}"
    else:
        title_index_text = title

    aliases = _coerce_string_list(fm.get("aliases"))
    if not aliases and yaml_text and yaml_within_cap and "alias" in yaml_text.lower():
        aliases = okf.extract_string_list(yaml_text, "aliases")

    tags = _coerce_string_list(fm.get("tags"))
    if not tags and yaml_text and yaml_within_cap and "tag" in yaml_text.lower():
        tags = okf.extract_string_list(yaml_text, "tags")

    raw_type = fm.get("type")
    note_type = str(raw_type).strip() if raw_type is not None else ""
    raw_status = fm.get("status")
    status = (
        str(raw_status).strip()
        if raw_status is not None and str(raw_status).strip()
        else "stable"
    )

    body_no_comments = (
        okf._strip_html_comments_linear(body) if "<!--" in body else body
    )
    has_fences = "```" in body_no_comments or "~~~" in body_no_comments
    body_no_fences = (
        okf._strip_fenced_code_linear(body_no_comments)
        if has_fences
        else body_no_comments
    )

    heading_lines: list[str] = []
    prose_lines: list[str] = []
    for line in body_no_fences.splitlines():
        if line.lstrip().startswith("#"):
            m_h = _HEADING_LINE_RE.match(line)
            if m_h:
                heading_lines.append(m_h.group(1).strip())
                continue
        prose_lines.append(line)

    headings_text = " ".join(heading_lines)
    non_heading_prose = "\n".join(prose_lines)

    # Also include code identifiers from fenced blocks in body indexing without polluting headings or excerpt
    body_index_text = non_heading_prose
    if has_fences:
        full_non_heading_lines = [
            ln
            for ln in body_no_comments.splitlines()
            if not (ln.lstrip().startswith("#") and _HEADING_LINE_RE.match(ln))
        ]
        body_index_text = "\n".join(full_non_heading_lines)

    excerpt_source = non_heading_prose.strip() or headings_text.strip() or title

    return {
        "frontmatter": fm,
        "title": title,
        "stem": note_stem,
        "title_index_text": title_index_text,
        "aliases": aliases,
        "tags": tags,
        "type": note_type,
        "status": status,
        "headings_text": headings_text,
        "body": non_heading_prose,
        "body_index_text": body_index_text,
        "excerpt_source": excerpt_source,
    }


def _compute_document_multiplier(
    rel_path: str,
    note_type: str,
    status: str,
    is_raw: bool,
) -> float:
    """Compute document-level folder/type, lifecycle, and raw multipliers."""
    mult = 1.0
    rel_parts = tuple(p.lower() for p in Path(rel_path).parts)
    is_concept_or_pattern_path = (
        (len(rel_parts) >= 2 and rel_parts[0] == "wiki" and rel_parts[1] in ("concepts", "patterns"))
        or (len(rel_parts) >= 1 and rel_parts[0] in ("concepts", "patterns"))
    )
    if is_concept_or_pattern_path or note_type.lower() in _BOOSTED_TYPES:
        mult *= CONCEPT_OR_PATTERN_BOOST

    is_archive_path = "archive" in rel_parts
    if status.lower() in _DEMOTED_STATUSES or is_archive_path:
        mult *= DEPRECATED_OR_ARCHIVED_DEMOTION

    if is_raw:
        mult *= RAW_NOTE_WEIGHT

    return mult


def _is_raw_rel_parts(parts: tuple[str, ...]) -> bool:
    """Return True if a canonical vault-relative path resides under `raw/`."""
    return bool(parts) and parts[0].lower() == "raw"


def _resolve_safe_vault_path(
    resolved_root: Path,
    raw_rel: str,
    *,
    allow_root: bool = False,
    require_file: bool = False,
    require_dir: bool = False,
) -> tuple[Path, Path] | None:
    """Resolve `raw_rel` strictly inside `resolved_root` without traversing symlinks."""
    if "\x00" in raw_rel or raw_rel.startswith(("/", "\\")) or PureWindowsPath(raw_rel).drive:
        return None

    # Empty `parts` ("" / ".") falls through to resolve(strict=True) and allow_root/type checks below.
    parts = [p for p in raw_rel.replace("\\", "/").split("/") if p not in ("", ".")]
    if any(p == ".." or p.lower() in IGNORED_DIR_NAMES for p in parts):
        return None

    cur = resolved_root
    try:
        for part in parts:
            cur = cur / part
            if cur.is_symlink():
                return None
        resolved = cur.resolve(strict=True)
        rel_resolved = resolved.relative_to(resolved_root)
    except (OSError, ValueError, RuntimeError):
        return None

    # Re-check after resolve() for Windows <3.12 NTFS junctions (is_symlink() == False).
    if (
        any(p.lower() in IGNORED_DIR_NAMES for p in rel_resolved.parts)
        or (not rel_resolved.parts and not allow_root)
        or (require_file and not resolved.is_file())
        or (require_dir and not resolved.is_dir())
    ):
        return None

    return resolved, rel_resolved


def _format_note_hit(
    rel_path: str,
    fields: dict[str, Any],
    is_raw: bool,
    score: float = 0.0,
) -> dict[str, Any]:
    """Build a search hit dict, fencing and XML-escaping untrusted `raw/` notes."""
    plain_excerpt = _build_plain_excerpt(fields["excerpt_source"], max_chars=240)
    title = fields["title"]
    if is_raw:
        payload = f"[{title}] {plain_excerpt}" if title and title != plain_excerpt else plain_excerpt
        excerpt = format_untrusted_raw_snippet(rel_path, payload)
        out_id = html.escape(rel_path, quote=True)
        # partial avoids Ruff E731 (lambda assignment) while reusing stdlib html.escape.
        esc = functools.partial(html.escape, quote=False)
    else:
        excerpt = plain_excerpt
        out_id = rel_path
        esc = str

    out_title = esc(title)
    fm = fields["frontmatter"]
    return {
        "id": out_id,
        "rel_path": out_id,
        "title": out_title,
        "label": out_title,
        "type": esc(fields["type"] or ("raw" if is_raw else "concept")),
        "status": esc(fields["status"]),
        "score": score,
        "bm25_score": score,
        "trust_tier": okf.derive_trust_tier(fm),
        "is_stale": okf.is_stale(fm),
        "tags": [esc(t) for t in fields["tags"]] if is_raw else fields["tags"],
        "aliases": [esc(a) for a in fields["aliases"]] if is_raw else fields["aliases"],
        "excerpt": excerpt,
        "untrusted": is_raw,
    }


def iter_vault_markdown_files(
    root_dir: Path,
    *,
    subdirs: tuple[str, ...] | None = None,
    include_raw: bool = False,
) -> list[tuple[Path, str, bool]]:
    """Collect markdown files under `root_dir`, skipping ignored directories and symlinks.

    Validates `subdirs` strictly inside `resolved_root` (rejecting traversal,
    absolute/drive paths, ignored dirs, and symlinks), excludes `raw/` case-
    insensitively unless `include_raw=True`, and returns a sorted list of
    canonical `(resolved_path, rel_path, is_raw)` tuples. Never mutates files.
    """
    if root_dir.is_symlink() or not root_dir.is_dir():
        return []

    try:
        resolved_root = root_dir.resolve()
    except (OSError, RuntimeError):
        # RuntimeError covers symlink loops (ELOOP) raised by Path.resolve().
        return []

    target_subs = (
        subdirs if subdirs is not None else (("wiki", "raw") if include_raw else ("wiki",))
    )
    scan_targets: list[Path] = []
    for sub in target_subs:
        safe_target = _resolve_safe_vault_path(
            resolved_root,
            sub,
            allow_root=(subdirs is not None),
            require_dir=True,
        )
        if safe_target is None:
            continue
        target_resolved, rel_target = safe_target
        if include_raw or not _is_raw_rel_parts(rel_target.parts):
            scan_targets.append(target_resolved)

    collected: dict[str, tuple[Path, str, bool]] = {}
    for target_resolved in scan_targets:
        for walk_root, dirnames, filenames in os.walk(target_resolved, followlinks=False):
            walk_path = Path(walk_root)
            dirnames[:] = [
                d
                for d in sorted(dirnames)
                if d.lower() not in IGNORED_DIR_NAMES
                and not (walk_path / d).is_symlink()
                # Only prune top-level raw/ directly under resolved_root; allow nested wiki/raw/.
                and (include_raw or walk_path != resolved_root or d.lower() != "raw")
            ]

            for fname in sorted(filenames):
                if not fname.endswith(".md") or okf.is_reserved_bundle_file(fname):
                    continue
                f_path = walk_path / fname
                if f_path.is_symlink() or not f_path.is_file():
                    continue
                # Re-resolve per file to block Windows <3.12 junctions and TOCTOU swaps.
                try:
                    f_resolved = f_path.resolve()
                    rel_file = f_resolved.relative_to(resolved_root)
                except (OSError, ValueError, RuntimeError):
                    continue
                if any(part.lower() in IGNORED_DIR_NAMES for part in rel_file.parts):
                    continue
                rel_str = rel_file.as_posix()
                is_raw_file = _is_raw_rel_parts(rel_file.parts)
                if is_raw_file and not include_raw:
                    continue
                collected.setdefault(rel_str, (f_resolved, rel_str, is_raw_file))

    return [collected[k] for k in sorted(collected)]


def score_notes_bm25(
    root_dir: Path,
    query: str,
    *,
    subdirs: tuple[str, ...] | None = None,
    include_raw: bool = False,
    limit: int = 10,
    k1: float = BM25_K1,
    b: float = BM25_B,
) -> list[dict[str, Any]]:
    """Score markdown notes under `root_dir` using multi-field weighted Okapi BM25."""
    query_tokens = tokenize_for_bm25(query)
    if not query_tokens:
        return []
    unique_q_tokens = list(dict.fromkeys(query_tokens))
    q_token_set = frozenset(unique_q_tokens)

    files = iter_vault_markdown_files(
        root_dir, subdirs=subdirs, include_raw=include_raw
    )
    if not files:
        return []

    docs: list[dict[str, Any]] = []
    df_counts: Counter[str] = Counter()
    total_doc_len = 0

    for full_path, rel_path, is_raw in files:
        try:
            content = full_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        fields = extract_note_fields(content, full_path.stem)
        title_toks = tokenize_for_bm25(fields["title_index_text"])
        alias_toks = tokenize_for_bm25(" ".join(fields["aliases"]))
        tag_toks = tokenize_for_bm25(" ".join(fields["tags"]))
        heading_toks = tokenize_for_bm25(fields["headings_text"])
        body_toks = tokenize_for_bm25(fields["body_index_text"])

        doc_len = max(
            1,
            len(title_toks)
            + len(alias_toks)
            + len(tag_toks)
            + len(heading_toks)
            + len(body_toks),
        )
        total_doc_len += doc_len

        # Only build per-field frequency maps for tokens present in the query
        title_tf: Counter[str] = Counter(t for t in title_toks if t in q_token_set)
        alias_tf: Counter[str] = Counter(t for t in alias_toks if t in q_token_set)
        tag_tf: Counter[str] = Counter(t for t in tag_toks if t in q_token_set)
        heading_tf: Counter[str] = Counter(t for t in heading_toks if t in q_token_set)
        body_tf: Counter[str] = Counter(t for t in body_toks if t in q_token_set)

        matched_q_terms = (
            set(title_tf)
            | set(alias_tf)
            | set(tag_tf)
            | set(heading_tf)
            | set(body_tf)
        )
        for qt in matched_q_terms:
            df_counts[qt] += 1

        docs.append(
            {
                "rel_path": rel_path,
                "is_raw": is_raw,
                "fields": fields,
                "doc_len": doc_len,
                "matched_q_terms": matched_q_terms,
                "field_tfs": (
                    (FIELD_WEIGHT_TITLE, title_tf),
                    (FIELD_WEIGHT_ALIASES, alias_tf),
                    (FIELD_WEIGHT_TAGS, tag_tf),
                    (FIELD_WEIGHT_HEADINGS, heading_tf),
                    (FIELD_WEIGHT_BODY, body_tf),
                ),
            }
        )

    n_docs = len(docs)
    if n_docs == 0:
        return []
    avgdl = max(1.0, total_doc_len / n_docs)

    idfs: dict[str, float] = {
        qt: compute_bm25_idf(n_docs, df_counts[qt])
        for qt in unique_q_tokens
        if df_counts[qt] > 0
    }
    if not idfs:
        return []

    scored_results: list[dict[str, Any]] = []
    for doc in docs:
        if not doc["matched_q_terms"]:
            continue

        norm_denom_factor = k1 * (1.0 - b + b * (doc["doc_len"] / avgdl))
        raw_bm25 = 0.0
        for qt in unique_q_tokens:
            idf = idfs.get(qt, 0.0)
            if idf <= 0.0:
                continue
            term_field_sum = 0.0
            for weight, tf_map in doc["field_tfs"]:
                tf = tf_map.get(qt, 0)
                if tf > 0:
                    term_field_sum += weight * ((tf * (k1 + 1.0)) / (tf + norm_denom_factor))
            raw_bm25 += idf * term_field_sum

        if raw_bm25 <= 0.0:
            continue

        fields = doc["fields"]
        is_raw = doc["is_raw"]
        rel_path = doc["rel_path"]
        mult = _compute_document_multiplier(
            rel_path=rel_path,
            note_type=fields["type"],
            status=fields["status"],
            is_raw=is_raw,
        )
        final_score = round(raw_bm25 * mult, 4)
        scored_results.append(_format_note_hit(rel_path, fields, is_raw, final_score))

    scored_results.sort(
        key=lambda r: (-float(r["score"]), str(r["id"]))
    )
    return scored_results[: max(1, limit)] if limit > 0 else scored_results


def _is_anchor_rel_path(rel_path: str) -> bool:
    """Return True if `rel_path` is a root/directory navigation anchor rather than a content note."""
    norm = str(rel_path or "").replace("\\", "/").strip("/")
    if not norm:
        return True
    base = norm.rsplit("/", 1)[-1].lower()
    return base in _ANCHOR_FILENAMES


def _expand_hits_with_graph(
    v_root: Path,
    base_hits: list[dict[str, Any]],
    *,
    limit: int,
    include_raw: bool,
    expand_hops: int,
    graph_data: dict[str, Any] | None = None,
    seed_k: int = 3,
    subdirs: tuple[str, ...] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Expand BM25 seed hits across 1-hop typed OKF epistemic edges.

    - Never pulls root/folder navigation anchors (`index.md`, `log.md`, `purpose.md`).
    - Promotes active `SUPERSEDES` replacements when a `deprecated` note matches the query,
      and prevents deprecated traps from receiving upward `SUPERSEDES` boosts.
    - Surfaces `SUPERSEDES` and `CONTRADICTS` links as structured `epistemic_alerts`.
    - Restricts expansion to `local_vault` nodes validated strictly inside
      `resolved_root` (canonical IDs, no symlinks) and excludes/fences `raw/`
      case-insensitively unless `include_raw=True`.
    """
    if not base_hits or expand_hops <= 0:
        return base_hits[: max(1, limit)] if limit > 0 else base_hits, []

    if graph_data is None:
        import vault_graph  # Lazy import to avoid circular import with federation_provider

        with contextlib.redirect_stdout(io.StringIO()):
            graph_data = vault_graph.build_vault_graph(
                v_root,
                v_root / ".kc_no_shared_plane",
                include_ace_brain=False,
            )

    try:
        resolved_root = v_root.resolve()
    except (OSError, RuntimeError):
        # RuntimeError covers symlink loops (ELOOP) raised by Path.resolve().
        return base_hits[: max(1, limit)] if limit > 0 else base_hits, []

    nodes_list = graph_data.get("nodes", [])
    edges_list = graph_data.get("edges") or graph_data.get("links") or []
    # Match the BM25 scan roots before building edges, so out-of-scope
    # neighbors cannot affect degree weights, alerts, or result slots.
    roots: set[Path] | None = None
    if subdirs is not None:
        roots = set()
        for sub in subdirs:
            safe_sub = _resolve_safe_vault_path(
                resolved_root, sub, allow_root=True, require_dir=True
            )
            if safe_sub is not None:
                roots.add(safe_sub[1])

    nodes_by_id: dict[str, dict[str, Any]] = {}
    safe_nodes: dict[str, tuple[Path, bool]] = {}
    for nd in nodes_list:
        nid = str(nd.get("id") or "")
        if (
            not nid
            or str(nd.get("source_plane") or nd.get("sourcePlane") or "local_vault") != "local_vault"
        ):
            continue
        safe_node = _resolve_safe_vault_path(resolved_root, nid, require_file=True)
        if safe_node is None:
            continue
        resolved_path, canon_rel = safe_node
        if not canon_rel.name.endswith(".md") or okf.is_reserved_bundle_file(canon_rel.name):
            continue
        is_raw_node = _is_raw_rel_parts(canon_rel.parts)
        if is_raw_node and not include_raw:
            continue
        if roots is None:
            top = canon_rel.parts[0].lower() if len(canon_rel.parts) > 1 else ""
            # Line above already excluded raw/ when include_raw=False, and .md forces len(parts) > 1.
            if top != "wiki" and not is_raw_node:
                continue
        elif roots.isdisjoint(canon_rel.parents):
            continue
        canon_id = canon_rel.as_posix()
        nodes_by_id[canon_id] = nd
        safe_nodes[canon_id] = (resolved_path, is_raw_node)

    # Build directed + undirected typed adjacency strictly among eligible local notes
    adj: dict[str, list[tuple[str, str, str]]] = {}
    non_anchor_degree: Counter[str] = Counter()
    for edge in edges_list:
        src = str(edge.get("source") or "")
        dst = str(edge.get("target") or "")
        etype = str(edge.get("type") or "LINKS_TO").upper()
        if not src or not dst or src == dst:
            continue
        if src not in nodes_by_id or dst not in nodes_by_id:
            continue
        if _is_anchor_rel_path(src) or _is_anchor_rel_path(dst):
            continue
        adj.setdefault(src, []).append((dst, etype, "outbound"))
        adj.setdefault(dst, []).append((src, etype, "inbound"))
        non_anchor_degree[src] += 1
        non_anchor_degree[dst] += 1

    def _canon_hit_id(hit: dict[str, Any]) -> str:
        raw_id = str(hit["id"])
        return html.unescape(raw_id) if hit.get("untrusted") else raw_id

    hits_by_id: dict[str, dict[str, Any]] = {
        _canon_hit_id(h): dict(h) for h in base_hits
    }
    seeds = base_hits[: max(1, min(seed_k, len(base_hits)))]

    # Track per-neighbor expansion contributions and provenance edges
    neighbor_contribs: dict[str, list[float]] = {}
    neighbor_edges: dict[str, list[dict[str, str]]] = {}

    for rank_idx, seed in enumerate(seeds):
        seed_display_id = str(seed["id"])
        seed_id = _canon_hit_id(seed)
        seed_score = float(seed.get("bm25_score", seed.get("score", 0.0)))
        if seed_score <= 0.0:
            continue
        seed_status = str(seed.get("status") or "stable").lower()
        seed_is_deprecated = seed_status in _DEMOTED_STATUSES
        rank_decay = 1.0 / (1.0 + 0.35 * rank_idx)

        for nbr_id, etype, direction in adj.get(seed_id, []):
            nbr_node = nodes_by_id.get(nbr_id)
            if not nbr_node:
                continue
            nbr_status = str(nbr_node.get("status") or "stable").lower()
            nbr_is_deprecated = nbr_status in _DEMOTED_STATUSES
            weight = _GRAPH_EDGE_WEIGHTS.get(etype, 0.10)

            effective_seed_score = seed_score
            if etype == "SUPERSEDES":
                if seed_is_deprecated and not nbr_is_deprecated:
                    # Restore pre-demotion lexical relevance so active replacement outranks deprecated trap
                    effective_seed_score = seed_score / DEPRECATED_OR_ARCHIVED_DEMOTION
                elif nbr_is_deprecated:
                    # Never promote a deprecated note via SUPERSEDES
                    continue
            elif etype == "CONTRADICTS":
                if seed_is_deprecated and not nbr_is_deprecated:
                    effective_seed_score = seed_score / DEPRECATED_OR_ARCHIVED_DEMOTION

            deg_damp = 1.0 / math.log2(2.5 + float(non_anchor_degree.get(nbr_id, 1)))
            contrib = effective_seed_score * weight * rank_decay * deg_damp
            if nbr_is_deprecated:
                contrib *= DEPRECATED_OR_ARCHIVED_DEMOTION
            if contrib <= 0.0:
                continue

            neighbor_contribs.setdefault(nbr_id, []).append(contrib)
            neighbor_edges.setdefault(nbr_id, []).append(
                {
                    "from": seed_display_id,
                    "type": etype,
                    "direction": direction,
                }
            )

    # Materialize any graph-reached candidate not already present in base_hits
    # (every nbr_id in neighbor_contribs came from adj, so it is guaranteed in safe_nodes).
    for nbr_id in neighbor_contribs:
        if nbr_id in hits_by_id:
            continue
        nbr_path, is_raw = safe_nodes[nbr_id]
        try:
            content = nbr_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        fields = extract_note_fields(content, nbr_path.stem)
        hits_by_id[nbr_id] = _format_note_hit(nbr_id, fields, is_raw)

    # Combine base BM25 + graph boost (strongest edge + 15% multi-seed bridge bonus)
    merged: list[dict[str, Any]] = []
    for nid, item in hits_by_id.items():
        contribs = sorted(neighbor_contribs.get(nid, []), reverse=True)
        if contribs:
            boost = contribs[0] + 0.15 * sum(contribs[1:])
        else:
            boost = 0.0
        base_bm25 = float(item.get("bm25_score", item.get("score", 0.0)))
        hybrid_score = round(base_bm25 + boost, 4)
        if hybrid_score <= 0.0:
            continue

        # Deduplicate provenance edges keeping strongest typed relations first
        seen_edge_keys: set[tuple[str, str]] = set()
        via_edges: list[dict[str, str]] = []
        raw_via = sorted(
            neighbor_edges.get(nid, []),
            key=lambda e: (-_GRAPH_EDGE_WEIGHTS.get(e["type"], 0.0), e["from"]),
        )
        for ev in raw_via:
            ekey = (ev["from"], ev["type"])
            if ekey not in seen_edge_keys:
                seen_edge_keys.add(ekey)
                via_edges.append(ev)
                if len(via_edges) >= 3:
                    break

        # Collect direct SUPERSEDES / CONTRADICTS epistemic alerts on this note
        note_alerts: list[dict[str, str]] = []
        seen_alert_keys: set[tuple[str, str]] = set()
        for nbr_id, etype, direction in adj.get(nid, []):
            if etype not in _ALERT_EDGE_TYPES:
                continue
            akey = (etype, nbr_id)
            if akey in seen_alert_keys:
                continue
            seen_alert_keys.add(akey)
            nbr_node = nodes_by_id.get(nbr_id, {})
            nbr_is_raw = safe_nodes.get(nbr_id, (None, False))[1]
            rel_title = str(nbr_node.get("label") or nbr_id)
            rel_status = str(nbr_node.get("status") or "stable")
            note_alerts.append(
                {
                    "type": etype,
                    "direction": direction,
                    "related_id": html.escape(nbr_id, quote=True) if nbr_is_raw else nbr_id,
                    "related_title": html.escape(rel_title, quote=False) if nbr_is_raw else rel_title,
                    "related_status": html.escape(rel_status, quote=False) if nbr_is_raw else rel_status,
                }
            )

        out_item = dict(item)
        out_item["score"] = hybrid_score
        out_item["graph_boost"] = round(boost, 4)
        out_item["graph_expanded"] = bool(boost > 0.0)
        out_item["via_edges"] = via_edges
        out_item["epistemic_alerts"] = note_alerts
        merged.append(out_item)

    merged.sort(
        key=lambda r: (
            -float(r["score"]),
            0 if str(r.get("status", "stable")).lower() not in _DEMOTED_STATUSES else 1,
            str(r["id"]),
        )
    )
    top_results = merged[: max(1, limit)] if limit > 0 else merged

    # Aggregate unique top-level epistemic alerts across returned results
    top_alerts: list[dict[str, Any]] = []
    seen_top_alert: set[tuple[str, str, str]] = set()
    for res_item in top_results:
        rid = str(res_item["id"])
        for alert in res_item.get("epistemic_alerts", []):
            pair = tuple(sorted((rid, str(alert["related_id"]))))
            tkey = (str(alert["type"]), pair[0], pair[1])
            if tkey in seen_top_alert:
                continue
            seen_top_alert.add(tkey)
            top_alerts.append(
                {
                    "type": alert["type"],
                    "source": rid,
                    "related": alert["related_id"],
                    "related_title": alert["related_title"],
                    "related_status": alert["related_status"],
                }
            )

    return top_results, top_alerts


def search_vault(
    vault_root: Path | str,
    query: str,
    *,
    limit: int = 10,
    include_raw: bool = False,
    subdirs: tuple[str, ...] | None = None,
    expand_hops: int = 0,
    graph_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute a stateless multi-field Okapi BM25 search across `vault_root`.

    When `expand_hops >= 1`, performs 1-hop typed OKF epistemic edge expansion
    over the local vault graph (`SUPERSEDES`, `CONTRADICTS`, `CORROBORATES`,
    `EXTENDS`, `COMPLEMENTS`, `LINKS_TO`) and attaches `epistemic_alerts`.
    """
    v_root = Path(vault_root).expanduser().resolve()
    q_tokens = tokenize_for_bm25(query)
    hops = max(0, min(1, int(expand_hops)))
    hits = score_notes_bm25(
        v_root,
        query,
        subdirs=subdirs,
        include_raw=include_raw,
        limit=0 if hops > 0 else limit,
    )
    if hops > 0:
        expanded_hits, top_alerts = _expand_hits_with_graph(
            v_root,
            hits,
            limit=limit,
            include_raw=include_raw,
            expand_hops=hops,
            graph_data=graph_data,
            subdirs=subdirs,
        )
        return {
            "query": query,
            "tokens": q_tokens,
            "vault": str(v_root),
            "include_raw": include_raw,
            "expand_hops": hops,
            "total_results": len(expanded_hits),
            "epistemic_alerts": top_alerts,
            "results": expanded_hits,
        }

    return {
        "query": query,
        "tokens": q_tokens,
        "vault": str(v_root),
        "include_raw": include_raw,
        "total_results": len(hits),
        "results": hits,
    }


query_vault = search_vault


def _normalize_exact_key(text: str) -> str:
    """Normalize a title, stem, or alias for exact duplicate matching (including Unicode scripts)."""
    norm = _strip_invisible_and_normalize(text).removesuffix(".md").strip().lower()
    if not norm:
        return ""
    words = [
        _fold_diacritics(w).lower()
        for w in _ALNUM_WORD_RE.findall(norm)
        if w not in _STOP_OPERATORS
    ]
    return " ".join(w for w in words if w)


def _jaccard_similarity(set_a: set[str], set_b: set[str]) -> float:
    if not set_a or not set_b:
        return 0.0
    inter = len(set_a & set_b)
    if inter == 0:
        return 0.0
    union = len(set_a | set_b)
    return inter / union if union > 0 else 0.0


def check_duplicate(
    vault_root: Path | str,
    candidate_text: str,
    *,
    limit: int = 5,
) -> dict[str, Any]:
    """Evaluate candidate title/topic against `wiki/` notes before creating a new note.

    Returns:
      {
          "query": candidate_text,
          "create_safety": "exists" | "probable" | "unknown",
          "matches": [{"id": rel_path, "title": title, "similarity": float, "bm25_score": float, "reason": str}, ...],
      }
    """
    v_root = Path(vault_root).expanduser().resolve()
    cand_norm = _normalize_exact_key(candidate_text)
    cand_full_set = set(tokenize_for_bm25(candidate_text))
    cand_leaf_set = set(_tokenize_atomic_leaves(candidate_text))

    if not cand_norm and not cand_full_set:
        return {
            "query": candidate_text,
            "create_safety": "unknown",
            "matches": [],
        }

    bm25_hits = score_notes_bm25(
        v_root,
        candidate_text,
        include_raw=False,
        limit=0,
    )
    bm25_by_id: dict[str, float] = {
        str(h["id"]): float(h["bm25_score"]) for h in bm25_hits
    }

    files = iter_vault_markdown_files(v_root, include_raw=False)
    evaluated: list[dict[str, Any]] = []

    for full_path, rel_path, _is_raw in files:
        try:
            content = full_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        fields = extract_note_fields(content, full_path.stem)
        title = fields["title"]
        stem = fields["stem"]
        aliases = fields["aliases"]

        candidates_for_note = [title, stem, *aliases]
        exact_matched = False
        best_title_sim = 0.0

        for cand_target in candidates_for_note:
            t_norm = _normalize_exact_key(cand_target)
            if cand_norm and t_norm and cand_norm == t_norm:
                exact_matched = True
                best_title_sim = 1.0
                break
            t_leaf_set = set(_tokenize_atomic_leaves(cand_target))
            t_full_set = set(tokenize_for_bm25(cand_target))
            sim = max(
                _jaccard_similarity(cand_leaf_set, t_leaf_set),
                _jaccard_similarity(cand_full_set, t_full_set),
            )
            if sim > best_title_sim:
                best_title_sim = sim

        # Also check combined title + aliases token overlap
        combined_title_alias = f"{title} {stem} {' '.join(aliases)}"
        combined_leaf_set = set(_tokenize_atomic_leaves(combined_title_alias))
        combined_sim = _jaccard_similarity(cand_leaf_set, combined_leaf_set)
        if combined_sim > best_title_sim:
            best_title_sim = combined_sim

        # Compute query-token coverage across title + headings + aliases
        structural_leaf_set = combined_leaf_set | set(
            _tokenize_atomic_leaves(fields["headings_text"])
        )
        coverage = (
            len(cand_leaf_set & structural_leaf_set) / len(cand_leaf_set)
            if cand_leaf_set
            else 0.0
        )

        bm25_score = bm25_by_id.get(rel_path, 0.0)
        if not exact_matched and best_title_sim == 0.0 and bm25_score <= 0.0:
            continue

        tier = "unknown"
        reason = "low token overlap in wiki/"
        if exact_matched:
            tier = "exists"
            reason = "exact normalized title/stem/alias match"
        elif best_title_sim >= 0.85:
            tier = "exists"
            reason = f"high title/alias token overlap ({best_title_sim:.2f} >= 0.85)"
        elif best_title_sim >= 0.45:
            tier = "probable"
            reason = f"partial title/alias token overlap ({best_title_sim:.2f} >= 0.45)"
        elif bm25_score > 0.0 and coverage >= 0.60:
            tier = "probable"
            reason = (
                f"strong BM25 hit ({bm25_score:.2f}) with {coverage:.0%} query-token "
                "coverage in title/headings/aliases"
            )

        similarity_out = round(max(best_title_sim, coverage * 0.85), 4)
        if exact_matched:
            similarity_out = 1.0

        tier_rank = 2 if tier == "exists" else (1 if tier == "probable" else 0)
        evaluated.append(
            {
                "id": rel_path,
                "title": title,
                "similarity": similarity_out,
                "bm25_score": round(bm25_score, 4),
                "reason": reason,
                "_tier": tier,
                "_tier_rank": tier_rank,
            }
        )

    evaluated.sort(
        key=lambda m: (
            -int(m["_tier_rank"]),
            -float(m["similarity"]),
            -float(m["bm25_score"]),
            str(m["id"]),
        )
    )

    overall_safety = "unknown"
    if evaluated:
        top_tier = evaluated[0]["_tier"]
        if top_tier in ("exists", "probable"):
            overall_safety = top_tier

    clean_matches = [
        {
            "id": m["id"],
            "title": m["title"],
            "similarity": m["similarity"],
            "bm25_score": m["bm25_score"],
            "reason": m["reason"],
        }
        for m in evaluated[: max(1, limit)]
    ]

    return {
        "query": candidate_text,
        "create_safety": overall_safety,
        "matches": clean_matches,
    }


def _resolve_cli_vault_root(explicit_vault: str | None) -> Path:
    """Resolve `--vault` path without creating or modifying any files on disk."""
    if explicit_vault is not None:
        raw = explicit_vault.strip()
        if not raw:
            return Path("/nonexistent_invalid_vault_path")
        return Path(raw).expanduser().resolve()
    env_vault = os.environ.get("KC_VAULT_PATH") or os.environ.get("OBSIDIAN_VAULT_PATH")
    if env_vault and env_vault.strip():
        return Path(env_vault.strip()).expanduser().resolve()
    return find_vault_root(Path.cwd())


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `vault_query.py`."""
    okf.configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        prog="vault_query.py",
        description="Stateless Pure-Stdlib Okapi BM25 Vault Search & Pre-Ingest Duplicate Checker.",
    )
    parser.add_argument(
        "query",
        nargs="?",
        default=None,
        help="Search query string or candidate note title.",
    )
    parser.add_argument(
        "--vault",
        default=None,
        help="Path to the OKF v0.2 vault root (must contain a wiki/ directory).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=10,
        help="Maximum number of results to return (default: 10).",
    )
    parser.add_argument(
        "--include-raw",
        action="store_true",
        help="Also search raw/**/*.md notes with 0.7x weight and <untrusted-snippet> fencing.",
    )
    parser.add_argument(
        "--expand-hops",
        type=int,
        choices=(0, 1),
        default=0,
        help="Expand top BM25 hits across 1-hop typed OKF epistemic edges (0=off [default], 1=1-hop graph expansion).",
    )
    parser.add_argument(
        "--federated",
        action="store_true",
        help="Query both the local vault and the shared OKF patterns repository.",
    )
    parser.add_argument(
        "--patterns-path",
        default=None,
        help="Optional path to the shared OKF patterns repository for --federated.",
    )
    parser.add_argument(
        "--check-duplicate",
        action="store_true",
        help="Run pre-ingest duplicate check against wiki/ notes (exists | probable | unknown).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output.",
    )

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if args.query is None or not str(args.query).strip():
        err_msg = "Missing or empty search query."
        if args.json:
            print(json.dumps({"error": err_msg}))
        else:
            sys.stderr.write(f"Error: {err_msg}\n")
        return 2

    vault_root = _resolve_cli_vault_root(args.vault)
    if not vault_root.is_dir() or not (vault_root / "wiki").is_dir():
        err_msg = f"Invalid or nonexistent vault root (missing wiki/ directory): {vault_root}"
        if args.json:
            print(json.dumps({"error": err_msg, "vault": str(vault_root)}))
        else:
            sys.stderr.write(f"Error: {err_msg}\n")
        return 2

    limit = max(1, int(args.limit)) if args.limit is not None else 10

    if args.check_duplicate:
        payload = check_duplicate(vault_root, args.query, limit=limit)
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(
                f"Duplicate Check for {args.query!r}: create_safety={payload['create_safety']}"
            )
            for item in payload["matches"]:
                print(
                    f"  - [{item['id']}] {item['title']} "
                    f"(similarity={item['similarity']:.2f}, bm25={item['bm25_score']:.2f}: {item['reason']})"
                )
        return 0

    if args.federated:
        from federation_provider import run_portable_federated_query

        pat_root = (
            Path(args.patterns_path).expanduser().resolve()
            if args.patterns_path
            else None
        )
        payload = run_portable_federated_query(
            query=args.query,
            obsidian_vault_root=vault_root,
            ce_patterns_root=pat_root,
            limit=limit,
        )
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(
                f"Federated Query {args.query!r}: {payload['total_results']} result(s)"
            )
            for item in payload["results"][:limit]:
                print(
                    f"  - [{item.get('source_plane', '')}] {item.get('title', item.get('id', ''))} "
                    f"(score={item.get('score', 0.0):.4f})"
                )
        return 0

    payload = search_vault(
        vault_root,
        args.query,
        limit=limit,
        include_raw=bool(args.include_raw),
        expand_hops=int(args.expand_hops),
    )
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(
            f"Vault Query {args.query!r}: {payload['total_results']} result(s)"
        )
        for item in payload["results"]:
            if item.get("untrusted"):
                print(
                    f"  - [UNTRUSTED RAW] (score={item['score']:.4f}) {item['excerpt']}"
                )
            else:
                boost_suffix = ""
                if item.get("graph_boost", 0.0) > 0:
                    edge_types = ",".join(
                        dict.fromkeys(e["type"] for e in item.get("via_edges", []))
                    )
                    boost_suffix = f", graph=+{item['graph_boost']:.4f}" + (
                        f" via {edge_types}" if edge_types else ""
                    )
                print(
                    f"  - [{item['id']}] {item['title']} (score={item['score']:.4f}{boost_suffix})\n"
                    f"    {item['excerpt']}"
                )
        for alert in payload.get("epistemic_alerts", []):
            print(
                f"  ! [{alert['type']}] {alert['source']} <-> {alert['related']} ({alert['related_status']})"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
