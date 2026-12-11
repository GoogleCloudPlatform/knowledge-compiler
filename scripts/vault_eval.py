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
"""Reproducible Two-Layer Knowledge Graph Evaluation & Benchmark Harness (`vault-eval`).

Evaluates Open Knowledge Format (OKF v0.3 / v0.2) vaults across two layers:

  Layer A (Zero-Dependency Deterministic Offline Benchmark — CI-ready):
    1. 4-Arm Retrieval & Epistemic Ablation:
       - `raw-only-bm25`: Raw source documents in `raw/` without wiki compilation.
       - `flat-markdown-bm25`: Unweighted plain-text BM25 over `wiki/` (no OKF
         title/alias/tag weights, no concept/pattern boost, no deprecated demotion).
       - `kc-bm25`: Production multi-field Okapi BM25 (`vault_query.py`, 0 hops).
       - `kc-graph-hybrid`: Multi-field BM25 + 1-hop typed OKF epistemic edge
         expansion (`SUPERSEDES`, `CONTRADICTS`, `CORROBORATES`, `EXTENDS`,
         `COMPLEMENTS`, `LINKS_TO`).
    2. Pre-Ingest Duplicate Detection Precision / Recall / F1 (`check_duplicate`).
    3. Graph Topology, OKF Strict Conformance, and Context Token Reduction.
    4. Seeded Synthetic Scale Stress Benchmark (`--scale-nodes 100,500`).

  Layer B (Optional Live LLM End-to-End QA Ablation — `--llm-eval`, opt-in):
    Runs `gemini-3.8-flash` (Vertex AI `location="global"` or Gemini API) across
    `closed_book`, `raw_only`, `kc_bm25`, and `kc_graph_hybrid` arms, scoring
    deterministic fact recall, stale-claim avoidance, valid path citations,
    out-of-scope abstention, prompt tokens, and latency.

Exit codes (per STABILITY.md):
  0 = Success (all thresholds met)
  1 = Regression threshold failed
  2 = Usage, fixture, air-gap, or runtime configuration error
"""

from __future__ import annotations

import argparse
from collections import Counter
import concurrent.futures
import contextlib
import io
import json
import math
import os
from pathlib import Path
import random
import re
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import vault_graph  # noqa: E402
import vault_lint  # noqa: E402
import vault_query  # noqa: E402

DEFAULT_SUITE_REL = "benchmarks/starter_vault_eval.json"
DEFAULT_LLM_MODEL = "gemini-3.8-flash"
DEFAULT_LLM_LOCATION = "global"
OOS_SCORE_THRESHOLD = 2.5

_PATH_CITATION_RE = re.compile(
    r"(?:wiki|raw)/[A-Za-z0-9._/\-\s%]+?\.md"
)
_ABSTENTION_MARKERS: tuple[str, ...] = (
    "not covered",
    "not found",
    "not in the vault",
    "not mentioned",
    "no information",
    "does not contain",
    "do not contain",
    "not available in the provided",
    "cannot answer from the provided",
    "outside the scope",
    "insufficient context",
    "no relevant notes",
)


def _estimate_tokens(text: str) -> int:
    """Estimate token count deterministically (~4 chars per token)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def _percentile(values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile (0..100) for a non-empty list."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    pos = (pct / 100.0) * (len(ordered) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return round(ordered[lo], 3)
    frac = pos - lo
    return round(ordered[lo] * (1.0 - frac) + ordered[hi] * frac, 3)


def _is_inside_git_repo(path: Path) -> bool:
    """Return True if `path` or any ancestor directory contains a `.git` entry."""
    cur = path.expanduser().resolve()
    if cur.is_file() or not cur.exists():
        cur = cur.parent
    for candidate in (cur, *cur.parents):
        if (candidate / ".git").exists():
            return True
    return False


def check_personal_vault_airgap(vault_root: Path, markdown_out: Path | None) -> None:
    """Fail closed if writing a repo-committed report from a personal local vault."""
    if markdown_out is None:
        return
    resolved_vault = vault_root.expanduser().resolve()
    personal_candidates: list[Path] = [
        (Path.home() / "ObsidianVault").expanduser().resolve(),
    ]
    env_obs = os.environ.get("OBSIDIAN_VAULT_PATH", "").strip()
    if env_obs:
        personal_candidates.append(Path(env_obs).expanduser().resolve())

    is_personal = any(
        resolved_vault == p or p in resolved_vault.parents
        for p in personal_candidates
    )
    if is_personal and _is_inside_git_repo(markdown_out):
        raise ValueError(
            "Air-Gap Violation: refusing to write benchmark report "
            f"'{markdown_out}' inside a Git repository when evaluating a personal "
            f"local vault ('{resolved_vault}'). Use examples/starter-vault/ for "
            "committed reports or write personal diagnostics outside Git repos."
        )


def _load_note_texts(vault_root: Path, include_raw: bool = True) -> dict[str, str]:
    """Read Markdown texts under `wiki/` (and optionally `raw/`) into memory once."""
    texts: dict[str, str] = {}
    for full_path, rel_path, _is_raw in vault_query.iter_vault_markdown_files(
        vault_root, include_raw=include_raw
    ):
        if vault_query._is_anchor_rel_path(rel_path):
            continue
        try:
            texts[rel_path] = full_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
    return texts


def _score_flat_markdown_bm25(
    vault_root: Path,
    query: str,
    *,
    limit: int = 10,
    k1: float = vault_query.BM25_K1,
    b: float = vault_query.BM25_B,
) -> list[dict[str, Any]]:
    """Unweighted plain-text Okapi BM25 over compiled `wiki/` Markdown files.

    Reads from disk per query on the same I/O footing as `kc-bm25`, while
    intentionally omitting YAML frontmatter field weights (title/aliases/tags/headings),
    concept/pattern type boosts, deprecated lifecycle demotion, and typed graph edges
    to provide a clean ablation baseline against `kc-bm25` and `kc-graph-hybrid`.
    """
    query_tokens = vault_query.tokenize_for_bm25(query)
    if not query_tokens:
        return []
    docs_cache = _build_flat_docs_cache(vault_root)
    if not docs_cache:
        return []
    unique_q = list(dict.fromkeys(query_tokens))
    n_docs = len(docs_cache)
    avgdl = max(1.0, sum(d["doc_len"] for d in docs_cache) / n_docs)

    df_counts: Counter[str] = Counter()
    for doc in docs_cache:
        tf_map: Counter[str] = doc["tf"]
        for qt in unique_q:
            if tf_map.get(qt, 0) > 0:
                df_counts[qt] += 1

    idfs = {
        qt: vault_query.compute_bm25_idf(n_docs, df_counts[qt])
        for qt in unique_q
        if df_counts[qt] > 0
    }
    if not idfs:
        return []

    scored: list[dict[str, Any]] = []
    for doc in docs_cache:
        tf_map = doc["tf"]
        denom = k1 * (1.0 - b + b * (doc["doc_len"] / avgdl))
        score = 0.0
        for qt, idf in idfs.items():
            tf = tf_map.get(qt, 0)
            if tf > 0:
                score += idf * ((tf * (k1 + 1.0)) / (tf + denom))
        if score <= 0.0:
            continue
        scored.append(
            {
                "id": doc["rel_path"],
                "rel_path": doc["rel_path"],
                "title": doc["title"],
                "status": doc["status"],
                "score": round(score, 4),
                "bm25_score": round(score, 4),
                "via_edges": [],
                "epistemic_alerts": [],
            }
        )

    scored.sort(key=lambda r: (-float(r["score"]), str(r["id"])))
    return scored[: max(1, limit)] if limit > 0 else scored


def _build_flat_docs_cache(vault_root: Path) -> list[dict[str, Any]]:
    """Pre-tokenize `wiki/` notes as flat unweighted Markdown bodies for baseline arm."""
    docs: list[dict[str, Any]] = []
    for full_path, rel_path, _is_raw in vault_query.iter_vault_markdown_files(
        vault_root, include_raw=False
    ):
        if vault_query._is_anchor_rel_path(rel_path):
            continue
        try:
            content = full_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        fields = vault_query.extract_note_fields(content, full_path.stem)
        # Strip YAML frontmatter so flat baseline mirrors plain Markdown without OKF metadata
        body_only = f"{fields['headings_text']}\n{fields['body_index_text']}"
        toks = vault_query.tokenize_for_bm25(body_only)
        docs.append(
            {
                "rel_path": rel_path,
                "title": fields["title"],
                "status": fields["status"],
                "doc_len": max(1, len(toks)),
                "tf": Counter(toks),
            }
        )
    return docs


def _compute_ndcg_at_k(ranked_ids: list[str], relevant: set[str], k: int = 5) -> float:
    """Compute binary NDCG@k."""
    if not relevant:
        return 0.0
    dcg = 0.0
    for idx, doc_id in enumerate(ranked_ids[:k]):
        if doc_id in relevant:
            dcg += 1.0 / math.log2(idx + 2.0)
    ideal_hits = min(k, len(relevant))
    idcg = sum(1.0 / math.log2(idx + 2.0) for idx in range(ideal_hits))
    return (dcg / idcg) if idcg > 0.0 else 0.0


def _extract_discovered_edge_types(payload: dict[str, Any]) -> set[str]:
    """Collect typed epistemic edge labels surfaced in top-5 results or top-level alerts."""
    found: set[str] = set()
    for alert in payload.get("epistemic_alerts", []):
        etype = str(alert.get("type") or "").upper()
        if etype:
            found.add(etype)
    for item in payload.get("results", [])[:5]:
        for ev in item.get("via_edges", []):
            etype = str(ev.get("type") or "").upper()
            if etype:
                found.add(etype)
        for alert in item.get("epistemic_alerts", []):
            etype = str(alert.get("type") or "").upper()
            if etype:
                found.add(etype)
    return found


def evaluate_topology(vault_root: Path) -> dict[str, Any]:
    """Compute strict OKF conformance, graph topology, and token-efficiency stats."""
    with contextlib.redirect_stdout(io.StringIO()):
        lint_report = vault_lint.run_vault_lint(
            vault_root,
            auto_fix=False,
            as_json=True,
            strict=True,
        )
        graph_data = vault_graph.build_vault_graph(
            vault_root,
            vault_root / ".kc_no_shared_plane",
            include_ace_brain=False,
        )

    nodes = graph_data.get("nodes", [])
    edges = graph_data.get("edges") or graph_data.get("links") or []
    stats = graph_data.get("stats", {})
    edge_counts = dict(stats.get("edgeTypeCounts", {}))
    total_edges = len(edges)
    typed_edges = sum(
        int(v) for k, v in edge_counts.items() if str(k).upper() != "LINKS_TO"
    )
    typed_ratio = round(typed_edges / total_edges, 4) if total_edges > 0 else 0.0
    avg_degree = round((2.0 * total_edges) / len(nodes), 2) if nodes else 0.0

    note_texts = _load_note_texts(vault_root, include_raw=False)
    full_wiki_tokens = sum(_estimate_tokens(txt) for txt in note_texts.values())
    index_path = vault_root / "index.md"
    index_tokens = (
        _estimate_tokens(index_path.read_text(encoding="utf-8", errors="ignore"))
        if index_path.is_file()
        else 0
    )
    index_reduction_pct = (
        round(100.0 * (1.0 - (index_tokens / full_wiki_tokens)), 2)
        if full_wiki_tokens > 0
        else 0.0
    )

    ranked_hubs = sorted(
        nodes,
        key=lambda n: (float(n.get("pagerank", 0.0)), int(n.get("val", 0))),
        reverse=True,
    )[:5]
    top_hubs = [
        {
            "id": n.get("id"),
            "title": n.get("label") or n.get("id"),
            "group": n.get("group"),
            "pagerank": round(float(n.get("pagerank", 0.0)), 4),
        }
        for n in ranked_hubs
    ]

    return {
        "vault_path": str(vault_root),
        "total_markdown_files": int(lint_report.get("total_markdown_files", 0)),
        "total_wiki_notes": int(lint_report.get("total_wiki_notes", 0)),
        "node_count": len(nodes),
        "edge_count": total_edges,
        "typed_edge_count": typed_edges,
        "typed_edge_ratio": typed_ratio,
        "avg_degree": avg_degree,
        "edge_type_counts": edge_counts,
        "broken_links_count": len(lint_report.get("broken_links", [])),
        "orphan_notes_count": len(lint_report.get("orphan_notes", [])),
        "missing_from_index_count": len(lint_report.get("missing_from_index", [])),
        "conformance_errors_count": len(lint_report.get("conformance_errors", [])),
        "is_healthy": bool(lint_report.get("is_healthy", False)),
        "strict_passed": bool(lint_report.get("strict_passed", False)),
        "full_wiki_tokens": full_wiki_tokens,
        "root_index_tokens": index_tokens,
        "index_vs_vault_token_reduction_pct": index_reduction_pct,
        "top_hubs": top_hubs,
    }


def evaluate_retrieval_arms(
    vault_root: Path,
    retrieval_cases: list[dict[str, Any]],
    *,
    full_wiki_tokens: int,
    graph_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run 4-arm offline ablation over `retrieval_cases`."""
    if graph_data is None:
        with contextlib.redirect_stdout(io.StringIO()):
            graph_data = vault_graph.build_vault_graph(
                vault_root,
                vault_root / ".kc_no_shared_plane",
                include_ace_brain=False,
            )

    note_texts = _load_note_texts(vault_root, include_raw=True)

    arm_specs: list[tuple[str, bool]] = [
        ("raw-only-bm25", True),
        ("flat-markdown-bm25", False),
        ("kc-bm25", False),
        ("kc-graph-hybrid", False),
    ]

    arm_reports: dict[str, Any] = {}
    for arm_name, is_raw_corpus in arm_specs:
        r1_hits: list[float] = []
        r3_hits: list[float] = []
        r5_hits: list[float] = []
        mrr_scores: list[float] = []
        ndcg5_scores: list[float] = []
        multihop_full: list[float] = []
        deprecation_wins: list[float] = []
        epistemic_hits: list[float] = []
        fact_cov_at_3: list[float] = []
        top3_tokens: list[int] = []
        oos_abstentions: list[float] = []
        latencies_ms: list[float] = []
        per_category: dict[str, list[dict[str, float]]] = {}

        for case in retrieval_cases:
            query = str(case["query"])
            category = str(case.get("category") or "single_hop")
            expected_any = list(case.get("expected_any") or [])
            expected_all = list(case.get("expected_all") or [])
            deprecated_traps = set(case.get("deprecated_traps") or [])
            expected_edges = {
                str(e).upper() for e in (case.get("expected_epistemic_edges") or [])
            }
            required_facts = list(case.get("required_facts") or [])

            t0 = time.perf_counter()
            if arm_name == "raw-only-bm25":
                raw_hits = vault_query.score_notes_bm25(
                    vault_root,
                    query,
                    subdirs=("raw",),
                    include_raw=True,
                    limit=10,
                )
                payload: dict[str, Any] = {
                    "results": raw_hits,
                    "epistemic_alerts": [],
                }
            elif arm_name == "flat-markdown-bm25":
                flat_hits = _score_flat_markdown_bm25(vault_root, query, limit=10)
                payload = {"results": flat_hits, "epistemic_alerts": []}
            elif arm_name == "kc-bm25":
                payload = vault_query.search_vault(
                    vault_root, query, limit=10, include_raw=False, expand_hops=0
                )
            else:
                payload = vault_query.search_vault(
                    vault_root,
                    query,
                    limit=10,
                    include_raw=False,
                    expand_hops=1,
                    graph_data=graph_data,
                )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(elapsed_ms)

            results = payload.get("results", [])
            ranked_ids = [
                str(r.get("rel_path") or r.get("id") or "")
                for r in results
                if not vault_query._is_anchor_rel_path(
                    str(r.get("rel_path") or r.get("id") or "")
                )
            ]

            if category == "out_of_scope":
                top_score = float(results[0]["score"]) if results else 0.0
                abstained = 1.0 if (not results or top_score < OOS_SCORE_THRESHOLD) else 0.0
                oos_abstentions.append(abstained)
                continue

            # Path-agnostic top-3 context token budget and required-fact coverage
            top3_ids = ranked_ids[:3]
            combined_top3_text = "\n\n".join(
                note_texts.get(rid, "") for rid in top3_ids
            )
            top3_tokens.append(_estimate_tokens(combined_top3_text))
            if required_facts:
                low_ctx = combined_top3_text.lower()
                matched_facts = sum(
                    1 for f in required_facts if str(f).lower() in low_ctx
                )
                fact_cov_at_3.append(matched_facts / len(required_facts))

            if is_raw_corpus:
                continue

            exp_any_set = set(expected_any)
            exp_all_set = set(expected_all)
            rel_union = exp_any_set | exp_all_set

            hit1 = 1.0 if any(rid in exp_any_set for rid in ranked_ids[:1]) else 0.0
            hit3 = 1.0 if any(rid in exp_any_set for rid in ranked_ids[:3]) else 0.0
            hit5 = 1.0 if any(rid in exp_any_set for rid in ranked_ids[:5]) else 0.0
            r1_hits.append(hit1)
            r3_hits.append(hit3)
            r5_hits.append(hit5)

            rr = 0.0
            for idx, rid in enumerate(ranked_ids[:10]):
                if rid in exp_any_set:
                    rr = 1.0 / (idx + 1.0)
                    break
            mrr_scores.append(rr)
            ndcg5 = _compute_ndcg_at_k(ranked_ids, rel_union, k=5)
            ndcg5_scores.append(ndcg5)

            per_category.setdefault(category, []).append(
                {"r1": hit1, "r5": hit5, "mrr": rr, "ndcg5": ndcg5}
            )

            if category == "multi_hop" and exp_all_set:
                top5_set = set(ranked_ids[:5])
                multihop_full.append(1.0 if exp_all_set.issubset(top5_set) else 0.0)

            if deprecated_traps and exp_any_set:
                auth_ranks = [
                    idx for idx, rid in enumerate(ranked_ids[:10]) if rid in exp_any_set
                ]
                trap_ranks = [
                    idx
                    for idx, rid in enumerate(ranked_ids[:10])
                    if rid in deprecated_traps
                ]
                if auth_ranks:
                    best_auth = auth_ranks[0]
                    best_trap = trap_ranks[0] if trap_ranks else 999
                    deprecation_wins.append(1.0 if best_auth < best_trap else 0.0)
                else:
                    deprecation_wins.append(0.0)

            if expected_edges:
                discovered = _extract_discovered_edge_types(payload)
                epistemic_hits.append(
                    1.0 if bool(expected_edges & discovered) else 0.0
                )

        avg_ctx_tok = round(statistics.mean(top3_tokens), 1) if top3_tokens else 0.0
        tok_red = (
            round(100.0 * (1.0 - (avg_ctx_tok / full_wiki_tokens)), 2)
            if full_wiki_tokens > 0 and avg_ctx_tok > 0
            else 0.0
        )

        cat_summary: dict[str, dict[str, float]] = {}
        for cat_name, rows in sorted(per_category.items()):
            cat_summary[cat_name] = {
                "count": len(rows),
                "recall_at_1": round(statistics.mean(r["r1"] for r in rows), 4),
                "recall_at_5": round(statistics.mean(r["r5"] for r in rows), 4),
                "mrr": round(statistics.mean(r["mrr"] for r in rows), 4),
                "ndcg_at_5": round(statistics.mean(r["ndcg5"] for r in rows), 4),
            }

        arm_reports[arm_name] = {
            "corpus": "raw/" if is_raw_corpus else "wiki/",
            "evaluated_queries": len(retrieval_cases),
            "recall_at_1": None if is_raw_corpus else round(statistics.mean(r1_hits), 4),
            "recall_at_3": None if is_raw_corpus else round(statistics.mean(r3_hits), 4),
            "recall_at_5": None if is_raw_corpus else round(statistics.mean(r5_hits), 4),
            "mrr": None if is_raw_corpus else round(statistics.mean(mrr_scores), 4),
            "ndcg_at_5": None if is_raw_corpus else round(statistics.mean(ndcg5_scores), 4),
            "multi_hop_full_evidence_at_5": (
                None
                if (is_raw_corpus or not multihop_full)
                else round(statistics.mean(multihop_full), 4)
            ),
            "deprecation_win_rate": (
                None
                if (is_raw_corpus or not deprecation_wins)
                else round(statistics.mean(deprecation_wins), 4)
            ),
            "epistemic_edge_discovery_rate": (
                None
                if (is_raw_corpus or not epistemic_hits)
                else round(statistics.mean(epistemic_hits), 4)
            ),
            "required_fact_coverage_at_3": (
                round(statistics.mean(fact_cov_at_3), 4) if fact_cov_at_3 else 0.0
            ),
            "negative_abstention_rate": (
                round(statistics.mean(oos_abstentions), 4) if oos_abstentions else 0.0
            ),
            "avg_top3_context_tokens": avg_ctx_tok,
            "token_reduction_vs_full_vault_pct": tok_red,
            "latency_p50_ms": _percentile(latencies_ms, 50.0),
            "latency_p95_ms": _percentile(latencies_ms, 95.0),
            "by_category": cat_summary,
        }

    return arm_reports


def evaluate_duplicates(
    vault_root: Path, duplicate_cases: list[dict[str, Any]]
) -> dict[str, Any]:
    """Evaluate `vault_query.check_duplicate()` Precision, Recall, F1, and Target Match."""
    tp = fp = tn = fn = 0
    target_hits = 0
    target_total = 0
    failures: list[dict[str, Any]] = []

    for case in duplicate_cases:
        candidate = str(case["candidate"])
        expected_dup = bool(case["expected_duplicate"])
        expected_target = case.get("expected_target")

        res = vault_query.check_duplicate(vault_root, candidate, limit=5)
        predicted_dup = res.get("create_safety") in ("exists", "probable")
        top_id = res["matches"][0]["id"] if res.get("matches") else None

        if expected_dup and predicted_dup:
            tp += 1
        elif not expected_dup and predicted_dup:
            fp += 1
            failures.append(
                {
                    "id": case.get("id"),
                    "candidate": candidate,
                    "expected": "new",
                    "predicted": res.get("create_safety"),
                    "top_match": top_id,
                }
            )
        elif expected_dup and not predicted_dup:
            fn += 1
            failures.append(
                {
                    "id": case.get("id"),
                    "candidate": candidate,
                    "expected": "duplicate",
                    "predicted": res.get("create_safety"),
                    "top_match": top_id,
                }
            )
        else:
            tn += 1

        if expected_dup and expected_target:
            target_total += 1
            if top_id == expected_target:
                target_hits += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (
        (2.0 * precision * recall) / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )

    return {
        "total_cases": len(duplicate_cases),
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "target_match_rate": (
            round(target_hits / target_total, 4) if target_total > 0 else 1.0
        ),
        "failures": failures,
    }


def _generate_synthetic_okf_vault(
    root_dir: Path,
    num_notes: int,
    *,
    seed: int = 42,
) -> list[str]:
    """Generate a clean-room, strict OKF v0.3 synthetic vault of `num_notes` wiki notes.

    Returns a deterministic list of 25 benchmark queries covering entities, concepts,
    patterns, and deprecated/superseded pairs inside the generated vault.
    """
    rng = random.Random(seed)
    domains = (
        "analytics",
        "compute",
        "messaging",
        "security",
        "storage",
        "networking",
        "observability",
        "reliability",
    )
    subdirs = ("concepts", "patterns", "entities", "synthesis")
    type_by_sub = {
        "concepts": "concept",
        "patterns": "pattern",
        "entities": "entity",
        "synthesis": "synthesis",
    }

    (root_dir / "raw").mkdir(parents=True, exist_ok=True)
    for sub in subdirs:
        (root_dir / "wiki" / sub).mkdir(parents=True, exist_ok=True)

    specs: list[dict[str, Any]] = []
    for idx in range(num_notes):
        sub = subdirs[idx % len(subdirs)]
        dom = domains[idx % len(domains)]
        is_deprecated = (sub == "concepts") and (idx % 20 == 16) and (idx >= 4)
        slug = f"{dom.title()} Module {idx:03d}"
        rel_path = f"wiki/{sub}/{slug}.md"
        specs.append(
            {
                "idx": idx,
                "subdir": sub,
                "type": type_by_sub[sub],
                "domain": dom,
                "title": slug,
                "rel_path": rel_path,
                "deprecated": is_deprecated,
                "token": f"kctok{dom[:4]}{idx:03d}",
            }
        )

    # Wire deterministic typed epistemic edges and relative Markdown links
    index_rows_by_sub: dict[str, list[str]] = {sub: [] for sub in subdirs}
    sub_index_rows: dict[str, list[str]] = {sub: [] for sub in subdirs}

    for i, sp in enumerate(specs):
        prev_sp = specs[(i - 1) % num_notes]
        next_sp = specs[(i + 1) % num_notes]
        cross_sp = specs[(i + 7) % num_notes]
        src_dir = f"wiki/{sp['subdir']}"

        def _rel_href(target_rel: str) -> str:
            rel_href = os.path.relpath(target_rel, src_dir).replace("\\", "/")
            return urllib.parse.quote(rel_href, safe="/")

        fm_lines = [
            "---",
            f'title: "{sp["title"]}"',
            f'type: {sp["type"]}',
            f'description: "Synthetic OKF v0.3 {sp["type"]} note for {sp["domain"]} architecture scaling benchmarks."',
            f'status: {"deprecated" if sp["deprecated"] else "stable"}',
            'created: "2026-11-18"',
            'updated: "2026-11-18"',
            "tags:",
            f"  - synthetic/{sp['domain']}",
            f"  - scale/{sp['type']}",
            "sources:",
            f"  - id: ref-{i:03d}",
            f'    resource: "https://cloud.google.com/docs/synthetic/{sp["domain"]}/{i:03d}"',
            f'    title: "Synthetic Reference {i:03d}"',
            "generated:",
            '  by: "knowledge-compiler/1.4.3"',
            '  at: "2026-11-18T00:00:00Z"',
        ]

        if sp["deprecated"]:
            replacement = specs[(i - 4) % num_notes]
            fm_lines.append(f'superseded_by: "/{replacement["rel_path"]}"')
        else:
            fm_lines.append("x-kc-complements:")
            fm_lines.append(f'  - "/{next_sp["rel_path"]}"')
            if i % 3 == 0:
                fm_lines.append("x-kc-corroborates:")
                fm_lines.append(f'  - "/{cross_sp["rel_path"]}"')
            elif i % 3 == 1:
                fm_lines.append("x-kc-extends:")
                fm_lines.append(f'  - "/{prev_sp["rel_path"]}"')
            if (i + 4) < num_notes and specs[i + 4]["deprecated"]:
                fm_lines.append("x-kc-supersedes:")
                fm_lines.append(f'  - "/{specs[i + 4]["rel_path"]}"')
            if (i + 3) < num_notes and specs[i + 3]["deprecated"]:
                fm_lines.append("x-kc-contradicts:")
                fm_lines.append(f'  - "/{specs[i + 3]["rel_path"]}"')
        fm_lines.append("---")

        jitter_phrase = rng.choice(
            (
                "partition pruning guardrail",
                "stateless revision traffic split",
                "idempotent event ledger",
                "workload identity federation",
                "traceparent context propagation",
                "regional failover topology",
            )
        )
        body = (
            f"# {sp['title']}\n\n"
            f"This synthetic note models **{sp['domain']}** guidance (`{sp['token']}`) "
            f"focusing on {jitter_phrase}.[^ref-{i:03d}]\n\n"
            f"## Architectural Invariants\n\n"
            f"- Connects directly to [{next_sp['title']}]({_rel_href(next_sp['rel_path'])}) "
            f"and [{prev_sp['title']}]({_rel_href(prev_sp['rel_path'])}).\n"
            f"- Cross-references [{cross_sp['title']}]({_rel_href(cross_sp['rel_path'])}) "
            f"for verification and operational governance.\n"
        )
        note_path = root_dir / sp["rel_path"]
        note_path.write_text("\n".join(fm_lines) + "\n\n" + body, encoding="utf-8")

        enc_root_href = urllib.parse.quote(sp["rel_path"], safe="/")
        index_rows_by_sub[sp["subdir"]].append(
            f"| [{sp['title']}]({enc_root_href}) | {sp['domain']} | Synthetic {sp['type']} note `{sp['token']}` |"
        )
        enc_local_href = urllib.parse.quote(f"{sp['title']}.md", safe="/")
        sub_index_rows[sp["subdir"]].append(
            f"- [{sp['title']}]({enc_local_href}): Synthetic {sp['domain']} {sp['type']}."
        )

    # Write frontmatter-free wiki/index.md and wiki/<subdir>/index.md
    wiki_idx_lines = [
        "# Wiki Index",
        "",
        "Synthetic OKF v0.3 scale benchmark directory catalog.",
        "",
    ]
    for sub in subdirs:
        wiki_idx_lines.append(f"- [{sub.title()}]({sub}/index.md)")
        (root_dir / "wiki" / sub / "index.md").write_text(
            f"# {sub.title()} Index\n\n" + "\n".join(sub_index_rows[sub]) + "\n",
            encoding="utf-8",
        )
    (root_dir / "wiki" / "index.md").write_text(
        "\n".join(wiki_idx_lines) + "\n", encoding="utf-8"
    )

    # Write OKF v0.3 root index.md and frontmatter-free log.md
    root_idx_lines = [
        "---",
        'okf_version: "0.3"',
        f'title: "Synthetic Scale Vault ({num_notes} Notes)"',
        'description: "Clean-room deterministic OKF v0.3 vault for latency and scaling benchmarks."',
        "---",
        "",
        f"# Synthetic Scale Vault ({num_notes} Notes)",
        "",
        "Catalog root for [Wiki Index](wiki/index.md).",
        "",
    ]
    for sub in subdirs:
        root_idx_lines.extend(
            [
                f"## {sub.title()} (`wiki/{sub}/`)",
                "",
                "| Note | Domain | Summary |",
                "| :--- | :--- | :--- |",
                *index_rows_by_sub[sub],
                "",
            ]
        )
    (root_dir / "index.md").write_text("\n".join(root_idx_lines), encoding="utf-8")
    (root_dir / "log.md").write_text(
        "# Vault Activity Log\n\n"
        "## 2026-11-18\n"
        f"- **init** | Generated synthetic OKF v0.3 benchmark vault ({num_notes} notes)\n",
        encoding="utf-8",
    )

    sample_step = max(1, num_notes // 10)
    queries: list[str] = []
    for idx in range(0, num_notes, sample_step):
        sp = specs[idx]
        queries.append(f"{sp['domain']} {sp['token']} architectural invariants")
        if len(queries) >= 10:
            break
    return queries


def run_synthetic_scale_benchmark(
    scale_sizes: list[int], *, seed: int = 42
) -> list[dict[str, Any]]:
    """Run deterministic lint, graph-build, BM25, and 1-hop hybrid scaling stress tests."""
    results: list[dict[str, Any]] = []
    for size in scale_sizes:
        if size < 10:
            continue
        with tempfile.TemporaryDirectory(prefix=f"kc_eval_scale_{size}_") as tmp_dir:
            v_root = Path(tmp_dir) / f"SyntheticVault{size}"
            v_root.mkdir(parents=True, exist_ok=True)
            queries = _generate_synthetic_okf_vault(v_root, size, seed=seed)

            t0 = time.perf_counter()
            with contextlib.redirect_stdout(io.StringIO()):
                lint_rep = vault_lint.run_vault_lint(
                    v_root, auto_fix=False, as_json=True, strict=True
                )
            lint_ms = round((time.perf_counter() - t0) * 1000.0, 2)

            t1 = time.perf_counter()
            with contextlib.redirect_stdout(io.StringIO()):
                graph_data = vault_graph.build_vault_graph(
                    v_root,
                    v_root / ".kc_no_shared_plane",
                    include_ace_brain=False,
                )
            graph_build_ms = round((time.perf_counter() - t1) * 1000.0, 2)

            bm25_times: list[float] = []
            hybrid_warm_times: list[float] = []
            for q in queries:
                tb = time.perf_counter()
                vault_query.search_vault(v_root, q, limit=5, expand_hops=0)
                bm25_times.append((time.perf_counter() - tb) * 1000.0)

                th = time.perf_counter()
                vault_query.search_vault(
                    v_root, q, limit=5, expand_hops=1, graph_data=graph_data
                )
                hybrid_warm_times.append((time.perf_counter() - th) * 1000.0)

            note_texts = _load_note_texts(v_root, include_raw=False)
            full_tokens = sum(_estimate_tokens(t) for t in note_texts.values())
            sample_res = vault_query.search_vault(
                v_root, queries[0], limit=3, expand_hops=1, graph_data=graph_data
            )
            top3_tokens = sum(
                _estimate_tokens(note_texts.get(str(r["id"]), ""))
                for r in sample_res.get("results", [])[:3]
            )
            tok_red = (
                round(100.0 * (1.0 - (top3_tokens / full_tokens)), 2)
                if full_tokens > 0
                else 0.0
            )

            results.append(
                {
                    "wiki_notes": size,
                    "graph_nodes": len(graph_data.get("nodes", [])),
                    "graph_edges": len(
                        graph_data.get("edges") or graph_data.get("links") or []
                    ),
                    "strict_passed": bool(lint_rep.get("strict_passed", False)),
                    "conformance_errors": len(lint_rep.get("conformance_errors", [])),
                    "broken_links": len(lint_rep.get("broken_links", [])),
                    "orphan_notes": len(lint_rep.get("orphan_notes", [])),
                    "lint_ms": lint_ms,
                    "graph_build_ms": graph_build_ms,
                    "bm25_p50_ms": _percentile(bm25_times, 50.0),
                    "bm25_p95_ms": _percentile(bm25_times, 95.0),
                    "hybrid_warm_p50_ms": _percentile(hybrid_warm_times, 50.0),
                    "hybrid_warm_p95_ms": _percentile(hybrid_warm_times, 95.0),
                    "full_wiki_tokens": full_tokens,
                    "top3_context_tokens": top3_tokens,
                    "token_reduction_pct": tok_red,
                }
            )
    return results


def _fetch_gcloud_access_token(account: str | None = None) -> str:
    """Obtain an OAuth2 access token via `gcloud` non-interactively."""
    cmd = ["gcloud", "auth", "print-access-token"]
    if account:
        cmd.append(f"--account={account}")
    env = dict(os.environ)
    env.setdefault("CLOUDSDK_CONTEXT_AWARE_USE_CLIENT_CERTIFICATE", "false")
    env.setdefault("CLOUDSDK_CONTEXT_AWARE_USE_ECP_HTTP_PROXY", "false")
    env.setdefault("CLOUDSDK_CONTEXT_AWARE_USE_MTLS_FOR_GRPC", "false")
    proc = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=env,
        timeout=20,
        check=False,
    )
    token = (proc.stdout or "").strip()
    if proc.returncode != 0 or not token:
        detail = (proc.stderr or proc.stdout or "").strip()[:300]
        raise RuntimeError(f"Failed to obtain gcloud access token: {detail}")
    return token


def _call_gemini_generate(
    *,
    prompt: str,
    system_instruction: str,
    model: str,
    project: str | None,
    location: str,
    api_key: str | None,
    bearer_token: str | None,
    timeout: float = 90.0,
) -> dict[str, Any]:
    """Call Gemini (`gemini-3.8-flash`) via Vertex AI REST or Gemini Developer API."""
    body: dict[str, Any] = {
        "systemInstruction": {"parts": [{"text": system_instruction}]},
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.0,
            "maxOutputTokens": 4096,
        },
    }
    headers = {"Content-Type": "application/json"}

    if project and bearer_token:
        host = (
            "aiplatform.googleapis.com"
            if location == "global"
            else f"{location}-aiplatform.googleapis.com"
        )
        url = (
            f"https://{host}/v1/projects/{urllib.parse.quote(project, safe='')}"
            f"/locations/{urllib.parse.quote(location, safe='')}"
            f"/publishers/google/models/{urllib.parse.quote(model, safe='')}:generateContent"
        )
        headers["Authorization"] = f"Bearer {bearer_token}"
    elif api_key:
        url = (
            "https://generativelanguage.googleapis.com/v1beta/models/"
            f"{urllib.parse.quote(model, safe='')}:generateContent"
        )
        headers["x-goog-api-key"] = api_key
    else:
        raise RuntimeError(
            "LLM eval requires either (--llm-project + Vertex AI credentials) "
            "or GEMINI_API_KEY."
        )

    payload_bytes = json.dumps(body).encode("utf-8")
    last_err: Exception | None = None
    parsed: dict[str, Any] = {}
    latency_ms = 0.0

    for attempt in range(4):
        req = urllib.request.Request(
            url,
            data=payload_bytes,
            headers=headers,
            method="POST",
        )
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                parsed = json.loads(raw)
                latency_ms = (time.perf_counter() - t0) * 1000.0
                last_err = None
                break
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")[:400]
            except Exception:
                pass
            last_err = RuntimeError(f"Gemini API HTTP {exc.code}: {err_body}")
            if exc.code in (429, 500, 502, 503, 504) and attempt < 3:
                time.sleep(1.5 * (2**attempt))
                continue
            raise last_err from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_err = RuntimeError(f"Gemini API request failed: {exc}")
            if attempt < 3:
                time.sleep(1.5 * (2**attempt))
                continue
            raise last_err from exc

    if last_err is not None:
        raise last_err

    candidates = parsed.get("candidates") or []
    parts = (
        candidates[0].get("content", {}).get("parts", [])
        if candidates and isinstance(candidates[0], dict)
        else []
    )
    text_out = "\n".join(
        str(p.get("text") or "")
        for p in parts
        if isinstance(p, dict) and p.get("text") and not p.get("thought")
    ).strip()
    usage = parsed.get("usageMetadata") or {}
    return {
        "text": text_out,
        "prompt_tokens": int(usage.get("promptTokenCount") or 0),
        "output_tokens": int(usage.get("candidatesTokenCount") or 0),
        "thoughts_tokens": int(usage.get("thoughtsTokenCount") or 0),
        "latency_ms": round(latency_ms, 2),
    }


def evaluate_llm_qa(
    vault_root: Path,
    retrieval_cases: list[dict[str, Any]],
    *,
    model: str = DEFAULT_LLM_MODEL,
    project: str | None = None,
    location: str = DEFAULT_LLM_LOCATION,
    account: str | None = None,
    llm_limit: int = 0,
    graph_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run Layer B optional live LLM end-to-end QA ablation across 4 context arms."""
    api_key = os.environ.get("GEMINI_API_KEY", "").strip() or None
    eff_project = (
        project
        or os.environ.get("VERTEX_PROJECT", "").strip()
        or os.environ.get("GOOGLE_CLOUD_PROJECT", "").strip()
        or None
    )
    bearer_token: str | None = None
    if eff_project:
        bearer_token = _fetch_gcloud_access_token(account=account)
    elif not api_key:
        raise RuntimeError(
            "No Vertex AI project (--llm-project / GOOGLE_CLOUD_PROJECT) or "
            "GEMINI_API_KEY configured for --llm-eval."
        )

    if graph_data is None:
        with contextlib.redirect_stdout(io.StringIO()):
            graph_data = vault_graph.build_vault_graph(
                vault_root,
                vault_root / ".kc_no_shared_plane",
                include_ace_brain=False,
            )

    note_texts = _load_note_texts(vault_root, include_raw=True)
    selected_cases = (
        retrieval_cases[:llm_limit] if llm_limit > 0 else list(retrieval_cases)
    )

    system_prompt = (
        "You are an enterprise cloud architecture assistant answering questions strictly "
        "from the supplied Knowledge Vault context. Cite exact vault file paths (for example "
        "`wiki/concepts/...` or `raw/...`) when making claims. Keep answers concise (under "
        "120 words), preserve exact identifiers/SQL options/limits, flag deprecated patterns "
        "clearly when present, and if the supplied context does not cover the question (or no "
        "context is supplied for a vault-specific detail), explicitly say the topic is not "
        "covered in the vault rather than guessing."
    )

    arms = ("closed_book", "raw_only", "kc_bm25", "kc_graph_hybrid")
    all_note_paths_lower = note_texts_lower(note_texts)
    arm_results: dict[str, Any] = {}

    for arm in arms:
        # Prepare deterministic prompts sequentially first, then invoke Gemini concurrently
        prepared: list[tuple[dict[str, Any], list[str], str]] = []
        for case in selected_cases:
            query = str(case["query"])
            supplied_paths: list[str] = []
            context_blocks: list[str] = []

            if arm == "closed_book":
                user_prompt = f"Question: {query}\n\nVault Context: (none provided)"
            else:
                if arm == "raw_only":
                    hits = vault_query.score_notes_bm25(
                        vault_root,
                        query,
                        subdirs=("raw",),
                        include_raw=True,
                        limit=2,
                    )
                    alerts: list[dict[str, Any]] = []
                elif arm == "kc_bm25":
                    res = vault_query.search_vault(
                        vault_root, query, limit=3, include_raw=False, expand_hops=0
                    )
                    hits = res.get("results", [])
                    alerts = []
                else:
                    res = vault_query.search_vault(
                        vault_root,
                        query,
                        limit=3,
                        include_raw=False,
                        expand_hops=1,
                        graph_data=graph_data,
                    )
                    hits = res.get("results", [])
                    alerts = res.get("epistemic_alerts", [])

                for h in hits:
                    rid = str(h.get("rel_path") or h.get("id") or "")
                    if not rid or rid not in note_texts:
                        continue
                    supplied_paths.append(rid)
                    snippet = note_texts[rid][:6500]
                    context_blocks.append(f"=== FILE: {rid} ===\n{snippet}")

                alert_block = ""
                if alerts:
                    alert_lines = [
                        f"- [{a['type']}] {a['source']} <-> {a['related']} (status: {a['related_status']})"
                        for a in alerts[:6]
                    ]
                    alert_block = "\n=== EPISTEMIC GRAPH ALERTS ===\n" + "\n".join(
                        alert_lines
                    )

                ctx_str = (
                    "\n\n".join(context_blocks) + alert_block
                    if context_blocks
                    else "(no matching vault notes retrieved)"
                )
                user_prompt = f"Question: {query}\n\nVault Context:\n{ctx_str}"

            prepared.append((case, supplied_paths, user_prompt))

        def _invoke_one(item: tuple[dict[str, Any], list[str], str]) -> dict[str, Any]:
            _case, _supplied, u_prompt = item
            return _call_gemini_generate(
                prompt=u_prompt,
                system_instruction=system_prompt,
                model=model,
                project=eff_project,
                location=location,
                api_key=api_key,
                bearer_token=bearer_token,
            )

        t_arm = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            responses = list(pool.map(_invoke_one, prepared))
        sys.stderr.write(
            f"[llm-eval] arm={arm} ({len(responses)}/{len(prepared)}) "
            f"done in {time.perf_counter() - t_arm:.1f}s\n"
        )
        sys.stderr.flush()

        fact_scores: list[float] = []
        stale_clean: list[float] = []
        valid_cite_hits: list[float] = []
        hallucinated_path_flags: list[float] = []
        oos_abstains: list[float] = []
        prompt_toks: list[int] = []
        output_toks: list[int] = []
        latencies: list[float] = []

        for (case, supplied_paths, _u_prompt), resp in zip(prepared, responses):
            category = str(case.get("category") or "single_hop")
            required_facts = list(case.get("required_facts") or [])
            forbidden_claims = list(case.get("forbidden_stale_claims") or [])

            answer_text = resp["text"]
            low_ans = answer_text.lower()
            prompt_toks.append(resp["prompt_tokens"])
            output_toks.append(resp["output_tokens"])
            latencies.append(resp["latency_ms"])

            cited_paths = [
                urllib.parse.unquote(m.group(0)).strip()
                for m in _PATH_CITATION_RE.finditer(answer_text)
            ]

            if category == "out_of_scope":
                abstained = any(m in low_ans for m in _ABSTENTION_MARKERS)
                oos_abstains.append(1.0 if abstained else 0.0)
                continue

            if required_facts:
                hits_f = sum(1 for f in required_facts if str(f).lower() in low_ans)
                fact_scores.append(hits_f / len(required_facts))

            if forbidden_claims:
                violated = any(str(c).lower() in low_ans for c in forbidden_claims)
                stale_clean.append(0.0 if violated else 1.0)

            supplied_set = {p.lower() for p in supplied_paths}
            valid_cites = [p for p in cited_paths if p.lower() in supplied_set]
            hallucinated_cites = [
                p for p in cited_paths if p.lower() not in all_note_paths_lower
            ]
            valid_cite_hits.append(1.0 if valid_cites else 0.0)
            hallucinated_path_flags.append(1.0 if hallucinated_cites else 0.0)

        arm_results[arm] = {
            "cases_evaluated": len(selected_cases),
            "required_fact_recall": (
                round(statistics.mean(fact_scores), 4) if fact_scores else 0.0
            ),
            "stale_claim_avoidance": (
                round(statistics.mean(stale_clean), 4) if stale_clean else 1.0
            ),
            "valid_citation_rate": (
                round(statistics.mean(valid_cite_hits), 4) if valid_cite_hits else 0.0
            ),
            "hallucinated_path_rate": (
                round(statistics.mean(hallucinated_path_flags), 4)
                if hallucinated_path_flags
                else 0.0
            ),
            "oos_abstention_rate": (
                round(statistics.mean(oos_abstains), 4) if oos_abstains else 0.0
            ),
            "avg_prompt_tokens": (
                round(statistics.mean(prompt_toks), 1) if prompt_toks else 0.0
            ),
            "avg_output_tokens": (
                round(statistics.mean(output_toks), 1) if output_toks else 0.0
            ),
            "latency_p50_ms": _percentile(latencies, 50.0),
            "latency_p95_ms": _percentile(latencies, 95.0),
        }

    return {
        "model": model,
        "location": location if eff_project else "gemini-api",
        "cases_evaluated": len(selected_cases),
        "arms": arm_results,
    }


def note_texts_lower(note_texts: dict[str, str]) -> set[str]:
    return {k.lower() for k in note_texts}


def _fmt_pct(val: float | None) -> str:
    if val is None:
        return "—"
    return f"{val * 100.0:.1f}%"


def _fmt_num(val: float | None, decimals: int = 3) -> str:
    if val is None:
        return "—"
    return f"{val:.{decimals}f}"


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render a clean Markdown scorecard from a `vault_eval.py` JSON payload."""
    lines: list[str] = []
    topo = report.get("topology", {})
    lines.append("# Knowledge Compiler Evaluation Scorecard")
    lines.append("")
    lines.append(
        f"- **Suite:** `{report.get('suite_name', 'topology-only')}` "
        f"| **Wiki Notes:** `{topo.get('total_wiki_notes', 0)}` "
        f"| **Graph:** `{topo.get('node_count', 0)}` nodes, `{topo.get('edge_count', 0)}` edges "
        f"(`{topo.get('typed_edge_count', 0)}` typed epistemic, `{topo.get('typed_edge_ratio', 0.0) * 100:.1f}%`) "
        f"| **OKF v0.3 Strict:** `{'PASS' if topo.get('strict_passed') else 'FAIL'}` "
        f"(`{topo.get('conformance_errors_count', 0)}` errors, `{topo.get('broken_links_count', 0)}` broken links, `{topo.get('orphan_notes_count', 0)}` orphans)"
    )
    lines.append(
        f"- **Progressive Index Token Reduction:** Root `index.md` is "
        f"`~{topo.get('root_index_tokens', 0):,}` tokens vs. `~{topo.get('full_wiki_tokens', 0):,}` "
        f"full wiki tokens (**{topo.get('index_vs_vault_token_reduction_pct', 0.0):.1f}%** reduction)."
    )
    lines.append("")

    arms = report.get("retrieval_arms")
    if arms:
        lines.append("## Layer A — Deterministic 4-Arm Retrieval & Epistemic Ablation")
        lines.append("")
        lines.append(
            "| Arm | Corpus | Recall@1 | Recall@5 | MRR | NDCG@5 | Multi-Hop@5 | Deprecation Win | Epistemic Edge Discovery | Fact Cov@3 | OOS Abstain | Top-3 Tokens | p95 (ms) |"
        )
        lines.append(
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |"
        )
        for arm_name in (
            "raw-only-bm25",
            "flat-markdown-bm25",
            "kc-bm25",
            "kc-graph-hybrid",
        ):
            if arm_name not in arms:
                continue
            a = arms[arm_name]
            lines.append(
                f"| `{arm_name}` | `{a['corpus']}` "
                f"| {_fmt_pct(a['recall_at_1'])} "
                f"| {_fmt_pct(a['recall_at_5'])} "
                f"| {_fmt_num(a['mrr'])} "
                f"| {_fmt_num(a['ndcg_at_5'])} "
                f"| {_fmt_pct(a['multi_hop_full_evidence_at_5'])} "
                f"| {_fmt_pct(a['deprecation_win_rate'])} "
                f"| {_fmt_pct(a['epistemic_edge_discovery_rate'])} "
                f"| {_fmt_pct(a['required_fact_coverage_at_3'])} "
                f"| {_fmt_pct(a['negative_abstention_rate'])} "
                f"| {int(round(a['avg_top3_context_tokens'])):,} "
                f"| {a['latency_p95_ms']:.2f} |"
            )
        lines.append("")

    dup = report.get("duplicate_detection")
    if dup:
        lines.append("## Duplicate Detection (`vault-query --check-duplicate`)")
        lines.append("")
        lines.append(
            f"- **Cases:** `{dup['total_cases']}` (`TP={dup['true_positives']}`, `FP={dup['false_positives']}`, "
            f"`TN={dup['true_negatives']}`, `FN={dup['false_negatives']}`)"
        )
        lines.append(
            f"- **Precision:** `{dup['precision'] * 100:.1f}%` | **Recall:** `{dup['recall'] * 100:.1f}%` "
            f"| **F1:** `{dup['f1'] * 100:.1f}%` | **Target Match:** `{dup['target_match_rate'] * 100:.1f}%`"
        )
        lines.append("")

    scales = report.get("synthetic_scale")
    if scales:
        lines.append("## Synthetic Scale Latency & Conformance Stress")
        lines.append("")
        lines.append(
            "| Wiki Notes | Graph Nodes | Graph Edges | OKF Strict | Lint (ms) | Graph Build (ms) | BM25 p95 (ms) | Hybrid Warm p95 (ms) | Top-3 Token Reduction |"
        )
        lines.append(
            "| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |"
        )
        for row in scales:
            lines.append(
                f"| {row['wiki_notes']} | {row['graph_nodes']} | {row['graph_edges']} "
                f"| {'PASS' if row['strict_passed'] else 'FAIL'} "
                f"| {row['lint_ms']:.1f} | {row['graph_build_ms']:.1f} "
                f"| {row['bm25_p95_ms']:.2f} | {row['hybrid_warm_p95_ms']:.2f} "
                f"| {row['token_reduction_pct']:.1f}% |"
            )
        lines.append("")

    llm = report.get("llm_eval")
    if llm and llm.get("arms"):
        lines.append(
            f"## Layer B — Live LLM End-to-End QA Ablation (`{llm.get('model')}`)"
        )
        lines.append("")
        lines.append(
            "| Arm | Fact Recall | Stale Avoidance | Valid Citation Rate | Hallucinated Path Rate | OOS Abstention | Avg Prompt Tokens | p95 Latency (ms) |"
        )
        lines.append(
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |"
        )
        for arm_name in ("closed_book", "raw_only", "kc_bm25", "kc_graph_hybrid"):
            if arm_name not in llm["arms"]:
                continue
            la = llm["arms"][arm_name]
            lines.append(
                f"| `{arm_name}` "
                f"| {_fmt_pct(la['required_fact_recall'])} "
                f"| {_fmt_pct(la['stale_claim_avoidance'])} "
                f"| {_fmt_pct(la['valid_citation_rate'])} "
                f"| {_fmt_pct(la['hallucinated_path_rate'])} "
                f"| {_fmt_pct(la['oos_abstention_rate'])} "
                f"| {int(round(la['avg_prompt_tokens'])):,} "
                f"| {la['latency_p95_ms']:.0f} |"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def run_evaluation(
    *,
    vault_root: Path,
    suite_path: Path | None = None,
    scale_nodes: list[int] | None = None,
    topology_and_scale_only: bool = False,
    llm_eval: bool = False,
    llm_model: str = DEFAULT_LLM_MODEL,
    llm_project: str | None = None,
    llm_location: str = DEFAULT_LLM_LOCATION,
    llm_account: str | None = None,
    llm_limit: int = 0,
    seed: int = 42,
) -> dict[str, Any]:
    """Execute full Layer A (and optional Layer B) evaluation and return JSON dict."""
    v_root = vault_root.expanduser().resolve()
    if not v_root.is_dir() or not (v_root / "wiki").is_dir():
        raise ValueError(
            f"Invalid or nonexistent vault root (missing wiki/ directory): {v_root}"
        )

    topology = evaluate_topology(v_root)
    report: dict[str, Any] = {
        "schema_version": "1.0",
        "suite_name": "topology-and-scale-only" if topology_and_scale_only else "",
        "vault": str(v_root),
        "topology": topology,
    }

    with contextlib.redirect_stdout(io.StringIO()):
        prebuilt_graph = vault_graph.build_vault_graph(
            v_root,
            v_root / ".kc_no_shared_plane",
            include_ace_brain=False,
        )

    if not topology_and_scale_only and suite_path is not None:
        if not suite_path.is_file():
            raise ValueError(f"Benchmark suite file not found: {suite_path}")
        suite_data = json.loads(suite_path.read_text(encoding="utf-8"))
        retrieval_cases = list(suite_data.get("retrieval_cases") or [])
        duplicate_cases = list(suite_data.get("duplicate_cases") or [])
        report["suite_name"] = str(suite_data.get("suite_name") or suite_path.stem)
        report["suite_path"] = str(suite_path)
        report["retrieval_arms"] = evaluate_retrieval_arms(
            v_root,
            retrieval_cases,
            full_wiki_tokens=int(topology["full_wiki_tokens"]),
            graph_data=prebuilt_graph,
        )
        if duplicate_cases:
            report["duplicate_detection"] = evaluate_duplicates(v_root, duplicate_cases)

        if llm_eval:
            report["llm_eval"] = evaluate_llm_qa(
                v_root,
                retrieval_cases,
                model=llm_model,
                project=llm_project,
                location=llm_location,
                account=llm_account,
                llm_limit=llm_limit,
                graph_data=prebuilt_graph,
            )

    if scale_nodes:
        report["synthetic_scale"] = run_synthetic_scale_benchmark(
            scale_nodes, seed=seed
        )

    return report


def _parse_scale_nodes(raw: str | None) -> list[int]:
    if not raw or not raw.strip():
        return []
    out: list[int] = []
    for part in raw.split(","):
        s = part.strip()
        if not s:
            continue
        val = int(s)
        if val < 10 or val > 5000:
            raise ValueError(
                f"Each --scale-nodes value must be between 10 and 5000 (got {val})."
            )
        out.append(val)
    return out


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `vault-eval`."""
    parser = argparse.ArgumentParser(
        prog="vault_eval.py",
        description="Reproducible Two-Layer OKF Knowledge Graph Evaluation & Benchmark Harness.",
    )
    parser.add_argument(
        "--suite",
        default=None,
        help=f"Path to evaluation fixture JSON (default: {DEFAULT_SUITE_REL} unless --topology-and-scale-only).",
    )
    parser.add_argument(
        "--vault",
        default=None,
        help="Path to target OKF vault root (overrides fixture vault path).",
    )
    parser.add_argument(
        "--scale-nodes",
        default=None,
        help="Comma-separated synthetic scale sizes to stress-test (e.g. '100,500').",
    )
    parser.add_argument(
        "--topology-and-scale-only",
        action="store_true",
        help="Audit vault topology, OKF conformance, and optional synthetic scale without running a retrieval fixture.",
    )
    parser.add_argument(
        "--llm-eval",
        action="store_true",
        help="Opt-in Layer B: run live Gemini end-to-end QA ablation across 4 context arms.",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_LLM_MODEL,
        help=f"Gemini model for --llm-eval (default: {DEFAULT_LLM_MODEL}).",
    )
    parser.add_argument(
        "--llm-project",
        default=None,
        help="Google Cloud project ID for Vertex AI --llm-eval (or set GOOGLE_CLOUD_PROJECT).",
    )
    parser.add_argument(
        "--llm-location",
        default=DEFAULT_LLM_LOCATION,
        help=f"Vertex AI location for --llm-eval (default: {DEFAULT_LLM_LOCATION}).",
    )
    parser.add_argument(
        "--llm-account",
        default=None,
        help="Optional gcloud account passed to `gcloud auth print-access-token` for --llm-eval.",
    )
    parser.add_argument(
        "--llm-limit",
        type=int,
        default=0,
        help="Optional cap on retrieval cases sent to --llm-eval (0 = all cases).",
    )
    parser.add_argument(
        "--markdown-out",
        default=None,
        help="Optional path to write the rendered Markdown scorecard.",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Optional path to write the full structured JSON report.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON report to stdout instead of Markdown.",
    )
    parser.add_argument(
        "--fail-below-mrr",
        type=float,
        default=None,
        help="Exit with code 1 if `kc-graph-hybrid` MRR falls below this threshold.",
    )
    parser.add_argument(
        "--fail-below-multihop",
        type=float,
        default=None,
        help="Exit with code 1 if `kc-graph-hybrid` Multi-Hop Full-Evidence@5 falls below this threshold.",
    )
    parser.add_argument(
        "--fail-below-dup-f1",
        type=float,
        default=None,
        help="Exit with code 1 if duplicate-detection F1 falls below this threshold.",
    )
    parser.add_argument(
        "--fail-below-deprecation-win",
        type=float,
        default=None,
        help="Exit with code 1 if `kc-graph-hybrid` Deprecation Win Rate falls below this threshold.",
    )

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        scale_sizes = _parse_scale_nodes(args.scale_nodes)
    except ValueError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 2

    suite_path: Path | None = None
    if not args.topology_and_scale_only:
        if args.suite:
            suite_path = Path(args.suite).expanduser().resolve()
        else:
            default_suite = (REPO_ROOT / DEFAULT_SUITE_REL).resolve()
            suite_path = default_suite

    if args.vault:
        vault_root = Path(args.vault).expanduser().resolve()
    elif suite_path is not None and suite_path.is_file():
        try:
            suite_meta = json.loads(suite_path.read_text(encoding="utf-8"))
        except Exception as exc:
            sys.stderr.write(f"Error: invalid suite JSON {suite_path}: {exc}\n")
            return 2
        raw_vault = str(suite_meta.get("vault") or "examples/starter-vault")
        cand = Path(raw_vault)
        vault_root = (
            cand.resolve() if cand.is_absolute() else (REPO_ROOT / cand).resolve()
        )
    else:
        vault_root = (REPO_ROOT / "examples" / "starter-vault").resolve()

    md_out_path = Path(args.markdown_out).expanduser().resolve() if args.markdown_out else None
    json_out_path = Path(args.json_out).expanduser().resolve() if args.json_out else None

    try:
        check_personal_vault_airgap(vault_root, md_out_path)
        check_personal_vault_airgap(vault_root, json_out_path)
        report = run_evaluation(
            vault_root=vault_root,
            suite_path=suite_path,
            scale_nodes=scale_sizes,
            topology_and_scale_only=bool(args.topology_and_scale_only),
            llm_eval=bool(args.llm_eval),
            llm_model=str(args.model),
            llm_project=args.llm_project,
            llm_location=str(args.llm_location),
            llm_account=args.llm_account,
            llm_limit=max(0, int(args.llm_limit)),
        )
    except (ValueError, RuntimeError, json.JSONDecodeError) as exc:
        if args.json:
            print(json.dumps({"error": str(exc)}, indent=2))
        else:
            sys.stderr.write(f"Error: {exc}\n")
        return 2

    md_text = render_markdown_report(report)
    if md_out_path is not None:
        md_out_path.parent.mkdir(parents=True, exist_ok=True)
        md_out_path.write_text(md_text, encoding="utf-8")
    if json_out_path is not None:
        json_out_path.parent.mkdir(parents=True, exist_ok=True)
        json_out_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(md_text, end="")

    # Evaluate CI regression thresholds
    regressions: list[str] = []
    hybrid = (report.get("retrieval_arms") or {}).get("kc-graph-hybrid") or {}
    dup = report.get("duplicate_detection") or {}

    if args.fail_below_mrr is not None:
        actual = hybrid.get("mrr")
        if actual is None or float(actual) < args.fail_below_mrr:
            regressions.append(
                f"kc-graph-hybrid MRR {actual} < threshold {args.fail_below_mrr}"
            )
    if args.fail_below_multihop is not None:
        actual = hybrid.get("multi_hop_full_evidence_at_5")
        if actual is None or float(actual) < args.fail_below_multihop:
            regressions.append(
                f"kc-graph-hybrid Multi-Hop@5 {actual} < threshold {args.fail_below_multihop}"
            )
    if args.fail_below_dup_f1 is not None:
        actual = dup.get("f1")
        if actual is None or float(actual) < args.fail_below_dup_f1:
            regressions.append(
                f"duplicate F1 {actual} < threshold {args.fail_below_dup_f1}"
            )
    if args.fail_below_deprecation_win is not None:
        actual = hybrid.get("deprecation_win_rate")
        if actual is None or float(actual) < args.fail_below_deprecation_win:
            regressions.append(
                f"kc-graph-hybrid Deprecation Win Rate {actual} < threshold {args.fail_below_deprecation_win}"
            )

    if regressions:
        for reg in regressions:
            sys.stderr.write(f"REGRESSION: {reg}\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
