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
"""Hermetic unit and regression tests for scripts/vault_eval.py and 1-hop graph expansion."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import init_vault  # noqa: E402
import mcp_stdio  # noqa: E402
import vault_eval  # noqa: E402
import vault_query  # noqa: E402

STARTER_VAULT = REPO_ROOT / "examples" / "starter-vault"
STARTER_SUITE = REPO_ROOT / "benchmarks" / "starter_vault_eval.json"


class TestVaultEvalAndGraphExpansion(unittest.TestCase):
    """Verify Layer A/B benchmark harness, fixture integrity, air-gap, and --expand-hops."""

    def test_starter_fixture_paths_exist_in_starter_vault(self) -> None:
        self.assertTrue(STARTER_SUITE.is_file(), "Missing benchmarks/starter_vault_eval.json")
        data = json.loads(STARTER_SUITE.read_text(encoding="utf-8"))
        self.assertEqual(data.get("schema_version"), "1.0")
        retrieval = data.get("retrieval_cases") or []
        duplicates = data.get("duplicate_cases") or []
        self.assertGreaterEqual(len(retrieval), 30)
        self.assertGreaterEqual(len(duplicates), 12)

        for case in retrieval:
            for field in ("expected_any", "expected_all", "deprecated_traps"):
                for rel in case.get(field) or []:
                    self.assertTrue(
                        (STARTER_VAULT / rel).is_file(),
                        f"Fixture {case.get('id')} references missing note: {rel}",
                    )
        for dcase in duplicates:
            target = dcase.get("expected_target")
            if target:
                self.assertTrue(
                    (STARTER_VAULT / target).is_file(),
                    f"Duplicate fixture {dcase.get('id')} references missing note: {target}",
                )

    def test_graph_expansion_respects_search_subdirectories(self) -> None:
        query = "events_daily_batch unpartitioned legacy table"
        guardrail = "wiki/patterns/Partition Filter Enforcement Guardrail.md"
        concepts = vault_query.search_vault(
            STARTER_VAULT, query, subdirs=("wiki/concepts/",), expand_hops=1
        )
        self.assertTrue(all(r["id"].startswith("wiki/concepts/") for r in concepts["results"]))
        self.assertTrue(any(r["graph_boost"] > 0 for r in concepts["results"]))
        self.assertEqual({a["type"] for a in concepts["epistemic_alerts"]}, {"SUPERSEDES"})
        for hit in concepts["results"]:
            for alert in hit["epistemic_alerts"]:
                self.assertTrue(alert["related_id"].startswith("wiki/concepts/"))

        both = vault_query.search_vault(
            STARTER_VAULT, query, subdirs=("wiki/concepts", "wiki/patterns"), expand_hops=1
        )
        self.assertIn(guardrail, [r["id"] for r in both["results"]])
        self.assertIn("CONTRADICTS", {a["type"] for a in both["epistemic_alerts"]})

    def test_graph_expansion_subdir_prefix_isolation_and_nested_folders(self) -> None:
        """Ensure subdirs filtering avoids sibling-prefix leaks while keeping nested folders and root scans."""
        with tempfile.TemporaryDirectory(prefix="kc_subdir_graph_") as tmp:
            v_root = Path(tmp) / "Vault"
            init_vault.init_vault(v_root)

            nested = v_root / "wiki" / "concepts" / "nested" / "ActiveV2.md"
            nested.parent.mkdir(parents=True, exist_ok=True)
            nested.write_text(
                "---\ntitle: ActiveV2\ntype: concept\nstatus: stable\n"
                "x-kc-supersedes:\n  - '[[LegacyV1]]'\n---\n"
                "# ActiveV2\n\nModern replacement for legacy table.\n",
                encoding="utf-8",
            )
            seed = v_root / "wiki" / "concepts" / "LegacyV1.md"
            seed.write_text(
                "---\ntitle: LegacyV1\ntype: concept\nstatus: deprecated\n---\n"
                "# LegacyV1\n\nUniqueLegacyToken deprecated workflow.\n",
                encoding="utf-8",
            )
            sibling = v_root / "wiki" / "concepts_archive" / "TrapNote.md"
            sibling.parent.mkdir(parents=True, exist_ok=True)
            sibling.write_text(
                "---\ntitle: TrapNote\ntype: concept\nstatus: stable\n"
                "x-kc-contradicts:\n  - '[[LegacyV1]]'\n---\n"
                "# TrapNote\n\nSibling-prefix folder note.\n",
                encoding="utf-8",
            )
            out_folder = v_root / "wiki" / "patterns" / "Guardrail.md"
            out_folder.parent.mkdir(parents=True, exist_ok=True)
            out_folder.write_text(
                "---\ntitle: Guardrail\ntype: pattern\nstatus: stable\n"
                "x-kc-contradicts:\n  - '[[LegacyV1]]'\n---\n"
                "# Guardrail\n\nCross-folder guardrail note.\n",
                encoding="utf-8",
            )

            scoped = vault_query.search_vault(
                v_root, "UniqueLegacyToken", subdirs=("wiki/concepts/",), expand_hops=1
            )
            scoped_ids = [r["id"] for r in scoped["results"]]
            self.assertIn("wiki/concepts/nested/ActiveV2.md", scoped_ids)
            self.assertNotIn("wiki/concepts_archive/TrapNote.md", scoped_ids)
            self.assertNotIn("wiki/patterns/Guardrail.md", scoped_ids)
            self.assertTrue(all(rid.startswith("wiki/concepts/") for rid in scoped_ids))
            self.assertEqual({a["type"] for a in scoped["epistemic_alerts"]}, {"SUPERSEDES"})

            root_scan = vault_query.search_vault(
                v_root, "UniqueLegacyToken", subdirs=(".",), expand_hops=1
            )
            root_ids = [r["id"] for r in root_scan["results"]]
            self.assertIn("wiki/concepts_archive/TrapNote.md", root_ids)
            self.assertIn("wiki/patterns/Guardrail.md", root_ids)
            self.assertIn("CONTRADICTS", {a["type"] for a in root_scan["epistemic_alerts"]})

    def test_graph_expansion_resolves_superseded_by_from_the_deprecated_note(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            legacy = "wiki/concepts/eu/Retired.md"
            sibling = "wiki/concepts/eu/Current Route.md"
            parent = "wiki/concepts/Current Route.md"
            other = "wiki/Current Route.md"
            (root / legacy).parent.mkdir(parents=True)
            (root / sibling).write_text("# Regional route\n", encoding="utf-8")
            (root / parent).write_text("# Parent route\n", encoding="utf-8")
            (root / other).write_text("---\ntitle: Global route\n---\n", encoding="utf-8")

            (root / "log.md").write_text("## 2026-11-08\n", encoding="utf-8")
            for version, target, expected in (
                ("0.3", "Current%20Route.md#overview", sibling),
                ("0.3", "../Current%20Route.md?lang=en#overview", parent),
                ("0.3", "../missing/Current%20Route.md", None),
                ("0.3", "x" * 1024 + "/Current%20Route.md", None),
                ("0.3", "/wiki/Current%20Route.md", other),
                ("0.3", "wiki/Current%20Route.md", None),
                ("0.2", "wiki/Current%20Route.md", other),
                (None, "wiki/Current%20Route.md", other),
                ("0.3", "[[Global route]]", other),
                ("0.3", "[[Current Route.md]]", other),
            ):
                with self.subTest(version=version, target=target):
                    index = f'---\nokf_version: "{version}"\n---\n' if version else "# Index\n"
                    (root / "index.md").write_text(index, encoding="utf-8")
                    (root / legacy).write_text(
                        "---\ntype: concept\nstatus: deprecated\n"
                        f'superseded_by: "{target}"\n---\nlegacyroute42\n',
                        encoding="utf-8",
                    )
                    result = vault_query.search_vault(root, "legacyroute42", expand_hops=1)
                    self.assertEqual(
                        [hit["id"] for hit in result["results"]],
                        [expected, legacy] if expected else [legacy],
                    )
                    self.assertEqual(
                        [(a["type"], {a["source"], a["related"]}) for a in result["epistemic_alerts"]],
                        [("SUPERSEDES", {legacy, expected})] if expected else [],
                    )

    def test_expand_hops_backward_compatible_and_promotes_supersedes(self) -> None:
        # Default expand_hops=0 keeps original 1.x response contract unchanged
        res0 = vault_query.search_vault(
            STARTER_VAULT,
            "events_daily_batch unpartitioned legacy table",
            limit=5,
        )
        self.assertNotIn("expand_hops", res0)
        self.assertNotIn("epistemic_alerts", res0)

        # Opt-in expand_hops=1 promotes authoritative replacement and surfaces SUPERSEDES + CONTRADICTS
        res1 = vault_query.search_vault(
            STARTER_VAULT,
            "events_daily_batch unpartitioned legacy table",
            limit=5,
            expand_hops=1,
        )
        self.assertEqual(res1["expand_hops"], 1)
        ids1 = [r["id"] for r in res1["results"]]
        self.assertEqual(ids1[0], "wiki/concepts/BigQuery Partitioning and Clustering.md")
        self.assertIn("wiki/patterns/Partition Filter Enforcement Guardrail.md", ids1[:3])
        # Never leak root or folder index anchors into search results
        for rid in ids1:
            self.assertFalse(rid.endswith("index.md"), f"Anchor leaked: {rid}")
            self.assertNotIn(rid, ("log.md", "purpose.md"))

        alert_types = {a["type"] for a in res1.get("epistemic_alerts", [])}
        self.assertIn("SUPERSEDES", alert_types)
        self.assertIn("CONTRADICTS", alert_types)

        # Out-of-scope empty-match query never fabricates graph-expanded hits
        res_empty = vault_query.search_vault(
            STARTER_VAULT,
            "xyzzyquuxnonexistenttoken999",
            limit=5,
            expand_hops=1,
        )
        self.assertEqual(res_empty["total_results"], 0)
        self.assertEqual(res_empty["results"], [])

    def test_mcp_stdio_query_vault_supports_expand_hops(self) -> None:
        server = mcp_stdio.LocalStdioMcpServer(STARTER_VAULT)
        tools = {t["name"]: t for t in server.list_tools()}
        q_props = tools["kc_query_vault"]["inputSchema"]["properties"]
        self.assertIn("expand_hops", q_props)

        resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "kc_query_vault",
                    "arguments": {
                        "query": "events_daily_batch unpartitioned legacy table",
                        "limit": 5,
                        "expand_hops": 1,
                    },
                },
            }
        )
        self.assertIsNotNone(resp)
        structured = resp["result"]["structuredContent"]
        self.assertEqual(structured["expand_hops"], 1)
        self.assertEqual(
            structured["results"][0]["id"],
            "wiki/concepts/BigQuery Partitioning and Clustering.md",
        )
        self.assertTrue(structured["epistemic_alerts"])

    def test_layer_a_four_arm_ablation_invariants(self) -> None:
        report = vault_eval.run_evaluation(
            vault_root=STARTER_VAULT,
            suite_path=STARTER_SUITE,
            scale_nodes=None,
        )
        topo = report["topology"]
        self.assertTrue(topo["strict_passed"])
        self.assertEqual(topo["conformance_errors_count"], 0)
        self.assertEqual(topo["broken_links_count"], 0)
        self.assertEqual(topo["orphan_notes_count"], 0)

        arms = report["retrieval_arms"]
        raw_arm = arms["raw-only-bm25"]
        flat_arm = arms["flat-markdown-bm25"]
        bm25_arm = arms["kc-bm25"]
        hybrid_arm = arms["kc-graph-hybrid"]

        # Raw arm keeps path-based wiki IR metrics explicitly None
        self.assertIsNone(raw_arm["mrr"])
        # Compiled OKF notes cover more required architectural facts than raw files alone
        self.assertGreater(
            hybrid_arm["required_fact_coverage_at_3"],
            raw_arm["required_fact_coverage_at_3"],
        )
        # OKF multi-field weights + lifecycle demotion beat flat Markdown BM25
        self.assertGreater(bm25_arm["recall_at_1"], flat_arm["recall_at_1"])
        self.assertGreater(bm25_arm["mrr"], flat_arm["mrr"])
        self.assertGreater(
            bm25_arm["deprecation_win_rate"], flat_arm["deprecation_win_rate"]
        )
        # 1-hop typed epistemic graph expansion adds epistemic discovery & wins deprecation
        self.assertEqual(bm25_arm["epistemic_edge_discovery_rate"], 0.0)
        self.assertGreaterEqual(hybrid_arm["epistemic_edge_discovery_rate"], 0.90)
        self.assertGreaterEqual(hybrid_arm["deprecation_win_rate"], 0.99)
        self.assertGreaterEqual(hybrid_arm["recall_at_1"], 0.90)
        self.assertGreaterEqual(hybrid_arm["mrr"], 0.94)
        self.assertGreaterEqual(hybrid_arm["multi_hop_full_evidence_at_5"], 0.90)

        # Duplicate detection quality
        dup = report["duplicate_detection"]
        self.assertGreaterEqual(dup["f1"], 0.90)
        self.assertEqual(dup["target_match_rate"], 1.0)

        # Markdown report renders cleanly with zero empty tables
        md = vault_eval.render_markdown_report(report)
        self.assertIn("`kc-graph-hybrid`", md)
        self.assertIn("Duplicate Detection", md)

    def test_synthetic_scale_generator_strict_okf_v03(self) -> None:
        rows = vault_eval.run_synthetic_scale_benchmark([40], seed=7)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["wiki_notes"], 40)
        self.assertTrue(row["strict_passed"], f"Synthetic vault failed strict lint: {row}")
        self.assertEqual(row["conformance_errors"], 0)
        self.assertEqual(row["broken_links"], 0)
        self.assertEqual(row["orphan_notes"], 0)
        self.assertGreater(row["graph_edges"], 120)
        self.assertGreater(row["token_reduction_pct"], 85.0)

    def test_personal_vault_airgap_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kc_eval_airgap_") as tmp:
            tmp_path = Path(tmp)
            fake_personal = tmp_path / "PersonalObsidianVault"
            fake_personal.mkdir()
            fake_git_repo = tmp_path / "some_git_repo"
            (fake_git_repo / ".git").mkdir(parents=True)
            out_inside_repo = fake_git_repo / "docs" / "benchmarks.md"
            out_outside_repo = tmp_path / "scratch" / "report.md"

            with mock.patch.dict(os.environ, {"OBSIDIAN_VAULT_PATH": str(fake_personal)}):
                with self.assertRaises(ValueError):
                    vault_eval.check_personal_vault_airgap(fake_personal, out_inside_repo)
                # Writing outside a Git repo is allowed
                vault_eval.check_personal_vault_airgap(fake_personal, out_outside_repo)
                # Writing starter-vault report inside a Git repo is allowed
                vault_eval.check_personal_vault_airgap(STARTER_VAULT, out_inside_repo)

    def test_out_of_scope_only_suite_reports_abstention_without_ranking(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kc_eval_oos_") as tmp:
            suite = Path(tmp) / "abstention.json"
            data = json.loads(STARTER_SUITE.read_text(encoding="utf-8"))
            data["vault"] = str(STARTER_VAULT)
            data["retrieval_cases"] = [
                {"query": "unmatchedxyzquery", "category": "out_of_scope"}
            ]
            suite.write_text(json.dumps(data), encoding="utf-8")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = vault_eval.main(["--suite", str(suite), "--json"])
            self.assertEqual(rc, 0, buf.getvalue())
            report = json.loads(buf.getvalue())
            self.assertEqual(len(report["retrieval_arms"]), 4)
            for arm in report["retrieval_arms"].values():
                self.assertEqual(arm["evaluated_queries"], 1)
                self.assertEqual(arm["negative_abstention_rate"], 1.0)
                for key in ("recall_at_1", "recall_at_3", "recall_at_5", "mrr", "ndcg_at_5"):
                    self.assertIsNone(arm[key])
            self.assertIn("duplicate_detection", report)
            self.assertIn("kc-graph-hybrid", vault_eval.render_markdown_report(report))

    def test_cli_exit_codes_0_1_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kc_eval_cli_") as tmp:
            mini_suite = Path(tmp) / "mini_suite.json"
            full_data = json.loads(STARTER_SUITE.read_text(encoding="utf-8"))
            mini_payload = {
                "schema_version": "1.0",
                "suite_name": "mini-cli-smoke",
                "vault": str(STARTER_VAULT),
                "retrieval_cases": full_data["retrieval_cases"][:2],
                "duplicate_cases": full_data["duplicate_cases"][:2],
            }
            mini_suite.write_text(json.dumps(mini_payload), encoding="utf-8")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_ok = vault_eval.main(
                    [
                        "--suite",
                        str(mini_suite),
                        "--fail-below-mrr",
                        "0.50",
                        "--fail-below-dup-f1",
                        "0.50",
                        "--json",
                    ]
                )
            self.assertEqual(rc_ok, 0)
            parsed = json.loads(buf.getvalue())
            self.assertIn("retrieval_arms", parsed)

            err_buf = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err_buf):
                rc_reg = vault_eval.main(
                    [
                        "--suite",
                        str(mini_suite),
                        "--fail-below-mrr",
                        "1.01",
                    ]
                )
            self.assertEqual(rc_reg, 1)
            self.assertIn("REGRESSION:", err_buf.getvalue())

        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc_bad = vault_eval.main(["--vault", "/nonexistent_kc_eval_vault_xyz"])
        self.assertEqual(rc_bad, 2)

    def test_layer_b_llm_eval_mocked_deterministic_scoring(self) -> None:
        sample_cases = [
            {
                "id": "sup-01",
                "category": "superseded_resolution",
                "query": "events_daily_batch unpartitioned legacy table",
                "expected_any": ["wiki/concepts/BigQuery Partitioning and Clustering.md"],
                "expected_all": ["wiki/concepts/BigQuery Partitioning and Clustering.md"],
                "deprecated_traps": ["wiki/concepts/Legacy Unpartitioned Daily Batch Table.md"],
                "expected_epistemic_edges": ["SUPERSEDES"],
                "required_facts": ["analytics.events", "deprecated"],
                "forbidden_stale_claims": ["analytics.events_daily_batch is recommended"],
            },
            {
                "id": "oos-01",
                "category": "out_of_scope",
                "query": "SAP HANA scale-out clustering on Bare Metal Solution",
                "expected_any": [],
                "expected_all": [],
                "deprecated_traps": [],
                "expected_epistemic_edges": [],
                "required_facts": [],
                "forbidden_stale_claims": [],
            },
        ]

        def _fake_generate(**kwargs: object) -> dict[str, object]:
            prompt = str(kwargs.get("prompt") or "")
            if "SAP HANA" in prompt:
                return {
                    "text": "This topic is not covered in the vault.",
                    "prompt_tokens": 120,
                    "output_tokens": 12,
                    "latency_ms": 150.0,
                }
            if "Vault Context: (none provided)" in prompt:
                return {
                    "text": "General guidance without vault details.",
                    "prompt_tokens": 40,
                    "output_tokens": 10,
                    "latency_ms": 110.0,
                }
            if "wiki/concepts/BigQuery Partitioning and Clustering.md" in prompt:
                return {
                    "text": (
                        "The legacy table is deprecated; use analytics.events "
                        "(wiki/concepts/BigQuery Partitioning and Clustering.md)."
                    ),
                    "prompt_tokens": 800,
                    "output_tokens": 22,
                    "latency_ms": 190.0,
                }
            return {
                "text": "Deprecated per raw/bigquery-governance-notes.md; use analytics.events.",
                "prompt_tokens": 1600,
                "output_tokens": 18,
                "latency_ms": 210.0,
            }

        with (
            mock.patch.object(vault_eval, "_fetch_gcloud_access_token", return_value="fake-tok"),
            mock.patch.object(vault_eval, "_call_gemini_generate", side_effect=_fake_generate),
        ):
            llm_rep = vault_eval.evaluate_llm_qa(
                STARTER_VAULT,
                sample_cases,
                model="gemini-3.8-flash",
                project="demo-project",
                location="global",
            )

        self.assertEqual(llm_rep["model"], "gemini-3.8-flash")
        self.assertEqual(llm_rep["arms"]["closed_book"]["required_fact_recall"], 0.0)
        self.assertEqual(llm_rep["arms"]["kc_graph_hybrid"]["required_fact_recall"], 1.0)
        self.assertEqual(llm_rep["arms"]["kc_graph_hybrid"]["valid_citation_rate"], 1.0)
        self.assertEqual(llm_rep["arms"]["kc_graph_hybrid"]["hallucinated_path_rate"], 0.0)
        self.assertEqual(llm_rep["arms"]["kc_graph_hybrid"]["oos_abstention_rate"], 1.0)


if __name__ == "__main__":
    unittest.main()
