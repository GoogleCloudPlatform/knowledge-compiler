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
"""
Unit tests for OKF v0.2 Vault Correction Engine (vault_correct.py).
"""
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from scripts.vault_correct import (
    execute_vault_correction,
    is_historical_note,
    replace_restatements_with_link,
    update_frontmatter_date,
)


class TestVaultCorrectSuite(unittest.TestCase):
    def setUp(self):
        self.test_dir = Path(tempfile.mkdtemp(prefix="kc_correct_test_"))
        self.vault_root = self.test_dir / "TestVault"
        self.vault_root.mkdir(parents=True, exist_ok=True)

        # Create OKF folders
        (self.vault_root / "raw").mkdir(parents=True)
        (self.vault_root / "wiki" / "entities").mkdir(parents=True)
        (self.vault_root / "wiki" / "concepts").mkdir(parents=True)
        (self.vault_root / "wiki" / "sources").mkdir(parents=True)
        (self.vault_root / "wiki" / "synthesis").mkdir(parents=True)

        # Create GEMINI.md, index.md, log.md
        (self.vault_root / "GEMINI.md").write_text("# Test Vault\n", encoding="utf-8")
        (self.vault_root / "index.md").write_text("# Index\n", encoding="utf-8")
        (self.vault_root / "log.md").write_text(
            "# Operations Log\n\n## [2026-10-01] init\n- Initialized\n",
            encoding="utf-8",
        )

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_historical_note_detection(self):
        # 1. Note in raw/
        raw_note = self.vault_root / "raw" / "deck.md"
        raw_note.write_text("raw text", encoding="utf-8")
        is_hist, reason = is_historical_note(raw_note, self.vault_root, {})
        self.assertTrue(is_hist)
        self.assertIn("record directory", reason)

        # 2. Note in wiki/sources/
        source_note = self.vault_root / "wiki" / "sources" / "Discovery Deck.md"
        source_note.write_text("source summary", encoding="utf-8")
        is_hist, reason = is_historical_note(source_note, self.vault_root, {})
        self.assertTrue(is_hist)
        self.assertIn("wiki/sources", reason)

        # 3. Date in filename
        dated_note = (
            self.vault_root / "wiki" / "concepts" / "Meeting 2026-10-08 Notes.md"
        )
        dated_note.write_text("notes", encoding="utf-8")
        is_hist, reason = is_historical_note(dated_note, self.vault_root, {})
        self.assertTrue(is_hist)
        self.assertIn("date provenance", reason)

        # 4. Status in frontmatter
        superseded_note = self.vault_root / "wiki" / "concepts" / "Old Arch.md"
        superseded_note.write_text("content", encoding="utf-8")
        is_hist, reason = is_historical_note(
            superseded_note, self.vault_root, {"status": "superseded"}
        )
        self.assertTrue(is_hist)
        self.assertIn("superseded", reason)

        # 5. Living concept note
        living_note = self.vault_root / "wiki" / "concepts" / "Agent Memory.md"
        living_note.write_text("content", encoding="utf-8")
        is_hist, _ = is_historical_note(
            living_note, self.vault_root, {"status": "stable"}
        )
        self.assertFalse(is_hist)

    def test_frontmatter_date_update(self):
        content = (
            "---\ntitle: Test\ncreated: 2026-08-01\nupdated: 2026-08-01\n---\n# Body\n"
        )
        updated = update_frontmatter_date(content, "2026-10-12")
        self.assertIn("updated: 2026-10-12", updated)
        self.assertIn("created: 2026-08-01", updated)

    def test_replace_restatement_with_wikilink(self):
        text = (
            "We determined that the customer spend is $30,000/mo on Aurora.\n"
            "```markdown\n"
            "Do not replace $30,000/mo in code blocks.\n"
            "```\n"
            "Summary: $30,000/mo total.\n"
        )
        new_text, count = replace_restatements_with_link(
            content=text,
            stale_patterns=["$30,000/mo"],
            authoritative_title="Acme Database Fleet",
        )
        self.assertEqual(count, 2)
        self.assertIn("[[Acme Database Fleet]]", new_text)
        self.assertIn("Do not replace $30,000/mo in code blocks.", new_text)

    def test_correction_preserves_inline_code_across_soft_line_breaks(self):
        from scripts.vault_correct import _replace_stale_in_authoritative_body

        for newline in ("\n", "\r\n"):
            with self.subTest(newline=newline):
                code = f"Run ``echo `value`{newline}old limit``."
                text = f"{code}{newline}Use old limit."
                self.assertEqual(
                    replace_restatements_with_link(text, ["old limit"], "Limits"),
                    (f"{code}{newline}Use [[Limits]].", 1),
                )
                self.assertEqual(
                    _replace_stale_in_authoritative_body(text, "old limit", "new limit"),
                    (f"{code}{newline}Use new limit.", 1),
                )

    def test_backticks_in_separate_paragraphs_do_not_hide_prose(self):
        text = "An unmatched ` here.\n\nUse old limit.\n\nAnother ` here."
        updated, count = replace_restatements_with_link(text, ["old limit"], "Limits")
        self.assertEqual(count, 1)
        self.assertEqual(updated, text.replace("old limit", "[[Limits]]"))

    def test_full_correction_sweep_execution(self):
        # Setup 3 notes:
        # 1. Authoritative: wiki/entities/Acme Corp.md
        auth_file = self.vault_root / "wiki" / "entities" / "Acme Corp.md"
        auth_file.write_text(
            "---\ntitle: Acme Corp\ntype: entity\nstatus: stable\ncreated: 2026-08-01\nupdated: 2026-08-01\n---\n"
            "# Acme Corp\nDatabase spend is currently $50,000/mo across MySQL.\n",
            encoding="utf-8",
        )

        # 2. Restatement: wiki/synthesis/TCO Modernization.md
        restate_file = self.vault_root / "wiki" / "synthesis" / "TCO Modernization.md"
        restate_file.write_text(
            "---\ntitle: TCO Modernization\ntype: synthesis\nstatus: stable\ncreated: 2026-08-05\nupdated: 2026-08-05\n---\n"
            "# TCO\nAcme has $50,000/mo in MySQL database infrastructure.\n",
            encoding="utf-8",
        )

        # 3. Historical Record: wiki/sources/Acme Discovery (2026-08-01).md
        hist_file = (
            self.vault_root / "wiki" / "sources" / "Acme Discovery (2026-08-01).md"
        )
        hist_text = (
            "---\ntitle: Discovery Transcript\ntype: source-summary\nstatus: stable\n---\n"
            "# Discovery\nClient stated $50,000/mo during initial kickoff.\n"
        )
        hist_file.write_text(hist_text, encoding="utf-8")

        # Run correction sweep
        results = execute_vault_correction(
            vault_root=self.vault_root,
            fact="Acme Corp database spend is actually $32,000/mo across MySQL",
            stale_claim="$50,000/mo",
            target_authoritative="Acme Corp",
            dry_run=False,
            auto=False,
        )

        # Check results structure
        self.assertEqual(len(results["authoritative_updated"]), 1)
        self.assertEqual(len(results["restatements_refactored"]), 1)
        self.assertEqual(len(results["historical_preserved"]), 1)

        # Check Authoritative note was updated with new fact
        auth_updated = auth_file.read_text(encoding="utf-8")
        self.assertIn("$32,000/mo", auth_updated)

        # Check Restatement was refactored to a wikilink
        restate_updated = restate_file.read_text(encoding="utf-8")
        self.assertIn("[[Acme Corp]]", restate_updated)
        self.assertNotIn("$50,000/mo", restate_updated)

        # Check Historical note was strictly PRESERVED
        hist_current = hist_file.read_text(encoding="utf-8")
        self.assertEqual(hist_current, hist_text)

        # Check legacy v0.2 log.md recorded the operation and preserved bracketed format
        log_content = (self.vault_root / "log.md").read_text(encoding="utf-8")
        self.assertIn("correct | Acme Corp", log_content)
        self.assertIn("Preserved Historical Records", log_content)
        self.assertLess(
            log_content.index("correct | Acme Corp"),
            log_content.index("## [2026-10-01]"),
        )

    def test_dry_run_leaves_files_untouched(self):
        auth_file = self.vault_root / "wiki" / "entities" / "Beta Inc.md"
        orig_content = (
            "---\ntitle: Beta Inc\ntype: entity\nstatus: stable\ncreated: 2026-08-01\nupdated: 2026-08-01\n---\n"
            "# Beta Inc\nDatabase is Postgres 14.\n"
        )
        auth_file.write_text(orig_content, encoding="utf-8")

        results = execute_vault_correction(
            vault_root=self.vault_root,
            fact="Beta Inc uses Postgres 16",
            stale_claim="Postgres 14",
            target_authoritative="Beta Inc",
            dry_run=True,
            auto=False,
        )

        self.assertEqual(len(results["authoritative_updated"]), 1)
        self.assertEqual(auth_file.read_text(encoding="utf-8"), orig_content)

    def test_vault_correct_multiday_v03_log_order_passes_strict_lint(self):
        """Regression test: vault-correct on an OKF v0.3 vault must prepend newest-first and pass vault-lint --strict."""
        import contextlib
        import datetime
        import io
        from scripts import init_vault, vault_lint

        v3 = self.test_dir / "V03CorrectVault"
        init_vault.init_vault(v3, quiet=True)
        today = datetime.date.today().isoformat()
        log_p = v3 / "log.md"
        log_p.write_text(
            log_p.read_text(encoding="utf-8").replace(f"## {today}", "## 2026-01-01"),
            encoding="utf-8",
        )
        auth_note = v3 / "wiki" / "entities" / "Northwind.md"
        auth_note.write_text(
            '---\ntitle: "Northwind"\ntype: entity\nstatus: stable\n'
            'created: "2026-01-01"\nupdated: "2026-01-01"\ntags: [cloud]\n---\n\n'
            "# Northwind\n\nSpend is $50k/mo.\n",
            encoding="utf-8",
        )
        idx_p = v3 / "index.md"
        idx_p.write_text(
            idx_p.read_text(encoding="utf-8") + "\n- [[Northwind]]\n",
            encoding="utf-8",
        )

        res = execute_vault_correction(
            vault_root=v3,
            fact="Spend is $32k/mo",
            stale_claim="Spend is $50k/mo",
            target_authoritative="Northwind",
            dry_run=False,
            auto=False,
        )
        self.assertEqual(res["errors"], [])

        today_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        log_after = log_p.read_text(encoding="utf-8")
        self.assertIn(f"## {today_utc}", log_after)
        self.assertNotIn(f"## [{today_utc}]", log_after)
        self.assertLess(log_after.index(f"## {today_utc}"), log_after.index("## 2026-01-01"))

        with contextlib.redirect_stdout(io.StringIO()):
            lint_res = vault_lint.run_vault_lint(v3, strict=True, as_json=False)
        self.assertTrue(lint_res["is_healthy"], lint_res)
        self.assertTrue(lint_res["strict_passed"], lint_res)
        self.assertEqual(lint_res["workspace_profile_warnings"], [])

    def test_v03_human_reviewed_invalidation_and_same_second_tie_guard(self):
        """Editing a human-reviewed OKF v0.3 note bumps generated.at without bare updated: and flags stale_verification_notes."""
        import contextlib
        import io
        from scripts import init_vault, okf, vault_lint

        v3 = self.test_dir / "V03VerifyVault"
        init_vault.init_vault(v3, quiet=True)
        (v3 / "log.md").write_text(
            "# Audit Log\n\n## 2026-11-18\n\n- **init** | Baseline.\n",
            encoding="utf-8",
        )
        concept = v3 / "wiki" / "concepts" / "Service Timeout.md"
        concept.write_text(
            '---\n'
            'title: "Service Timeout"\n'
            'type: concept\n'
            'status: stable\n'
            'tags:\n  - reliability/timeouts\n'
            'sources:\n  - id: src-policy\n    resource: "https://example.com/timeout-policy"\n'
            'generated:\n  by: "knowledge-compiler/1.4.3"\n  at: "2026-11-18T00:00:00Z"\n'
            'verified:\n  - by: "human:alice"\n    at: "2026-11-18T00:05:00Z"\n'
            '---\n\n'
            '# Service Timeout\n\n'
            'Default RPC timeout is 30 seconds.[^src-policy]\n',
            encoding="utf-8",
        )
        (v3 / "index.md").write_text(
            (v3 / "index.md").read_text(encoding="utf-8").rstrip()
            + "\n- [Service Timeout](wiki/concepts/Service%20Timeout.md)\n",
            encoding="utf-8",
        )

        with contextlib.redirect_stdout(io.StringIO()):
            before = vault_lint.run_vault_lint(v3, strict=True, as_json=False)
        self.assertEqual(before["trust_tier_counts"]["human-reviewed"], 1)
        self.assertEqual(before["stale_verification_notes"], [])

        res = execute_vault_correction(
            vault_root=v3,
            fact="Default RPC timeout is 60 seconds",
            stale_claim="30 seconds",
            target_authoritative="Service Timeout",
            apply=True,
        )
        self.assertEqual(res["errors"], [])
        _, fm_yaml, _ = okf.split_frontmatter(concept.read_text(encoding="utf-8"))
        self.assertIsNotNone(fm_yaml)
        self.assertNotIn("updated:", fm_yaml)
        fm = okf.parse_frontmatter(fm_yaml, strict=True)
        self.assertRegex(fm["generated"]["at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertNotEqual(fm["generated"]["at"], "2026-11-18T00:00:00Z")

        with contextlib.redirect_stdout(io.StringIO()):
            after = vault_lint.run_vault_lint(v3, strict=True, as_json=False)
        self.assertTrue(after["strict_passed"], after)
        self.assertEqual(after["trust_tier_counts"]["human-reviewed"], 0)
        self.assertEqual(after["stale_verification_notes"], ["wiki/concepts/Service Timeout.md"])

        # Re-approve and mutate immediately (same second): +1s tie guard still flags stale verification
        approve_res = vault_lint.approve_human_note(
            v3, "wiki/concepts/Service Timeout.md", actor="human:bob"
        )
        self.assertTrue(approve_res["success"], approve_res)
        res2 = execute_vault_correction(
            vault_root=v3,
            fact="Default RPC timeout is 120 seconds",
            stale_claim="60 seconds",
            target_authoritative="Service Timeout",
            apply=True,
        )
        self.assertEqual(res2["errors"], [])
        with contextlib.redirect_stdout(io.StringIO()):
            after_fast = vault_lint.run_vault_lint(v3, strict=True, as_json=False)
        self.assertEqual(after_fast["stale_verification_notes"], ["wiki/concepts/Service Timeout.md"])

    def test_v03_inline_minimal_and_stale_syntheses_percent_encoded_links(self):
        """Verify inline generated, missing generated, generated.at fallback, and %20 relative links in stale_syntheses."""
        import contextlib
        import io
        from scripts import init_vault, okf, vault_lint

        v3 = self.test_dir / "V03DriftVault"
        init_vault.init_vault(v3, quiet=True)
        (v3 / "log.md").write_text(
            "# Audit Log\n\n## 2026-11-18\n\n- **init** | Baseline.\n",
            encoding="utf-8",
        )
        concept = v3 / "wiki" / "concepts" / "Retry Budget.md"
        concept.write_text(
            '---\n'
            'title: "Retry Budget"\n'
            'type: concept\n'
            'status: stable\n'
            'generated: { by: "knowledge-compiler/1.4.3", at: "2026-11-18T00:00:00Z" }\n'
            'verified:\n  - by: "human:alice"\n    at: "2026-11-18T00:05:00Z"\n'
            '---\n\n'
            '# Retry Budget\n\n'
            'Retry budget cap is 10 percent.\n',
            encoding="utf-8",
        )
        minimal = v3 / "wiki" / "concepts" / "Minimal Concept.md"
        minimal.write_text(
            '---\n'
            'title: "Minimal Concept"\n'
            'type: concept\n'
            'status: stable\n'
            'verified:\n  - by: "human:alice"\n    at: "2026-11-18T00:05:00Z"\n'
            '---\n\n'
            'Limit is 16GiB RAM.\n',
            encoding="utf-8",
        )
        synthesis = v3 / "wiki" / "synthesis" / "Reliability Overview.md"
        synthesis.write_text(
            '---\n'
            'title: "Reliability Overview"\n'
            'type: synthesis\n'
            'status: stable\n'
            'generated:\n  by: "knowledge-compiler/1.4.3"\n  at: "2026-11-18T00:00:00Z"\n'
            '---\n\n'
            '# Reliability Overview\n\n'
            'Synthesizes [Retry Budget](../concepts/Retry%20Budget.md) and '
            '[Minimal Concept](../concepts/Minimal%20Concept.md).\n',
            encoding="utf-8",
        )
        (v3 / "index.md").write_text(
            (v3 / "index.md").read_text(encoding="utf-8").rstrip()
            + "\n- [Retry Budget](wiki/concepts/Retry%20Budget.md)\n"
            + "- [Minimal Concept](wiki/concepts/Minimal%20Concept.md)\n"
            + "- [Reliability Overview](wiki/synthesis/Reliability%20Overview.md)\n",
            encoding="utf-8",
        )

        with contextlib.redirect_stdout(io.StringIO()):
            before = vault_lint.run_vault_lint(v3, strict=True, strict_drift=True, as_json=False)
        self.assertTrue(before["strict_drift_passed"], before)
        self.assertEqual(before["stale_syntheses"], [])

        res1 = execute_vault_correction(
            vault_root=v3,
            fact="Retry budget cap is 20 percent",
            stale_claim="10 percent",
            target_authoritative="Retry Budget",
            apply=True,
        )
        self.assertEqual(res1["errors"], [])
        res2 = execute_vault_correction(
            vault_root=v3,
            fact="Limit is 32GiB RAM",
            stale_claim="16GiB RAM",
            target_authoritative="Minimal Concept",
            apply=True,
        )
        self.assertEqual(res2["errors"], [])

        _, min_yaml, _ = okf.split_frontmatter(minimal.read_text(encoding="utf-8"))
        self.assertNotIn("updated:", min_yaml or "")
        min_fm = okf.parse_frontmatter(min_yaml or "", strict=True)
        self.assertEqual(min_fm["generated"]["by"], "process:vault-correct")
        self.assertTrue(okf.has_stale_verifications(min_fm))

        with contextlib.redirect_stdout(io.StringIO()):
            after = vault_lint.run_vault_lint(v3, strict=True, strict_drift=True, as_json=False)
        self.assertTrue(after["strict_passed"], after)
        self.assertFalse(after["strict_drift_passed"])
        self.assertEqual(len(after["stale_syntheses"]), 1)
        stale_deps = [d["file"] for d in after["stale_syntheses"][0]["newer_dependencies"]]
        self.assertIn("wiki/concepts/Retry Budget.md", stale_deps)
        self.assertIn("wiki/concepts/Minimal Concept.md", stale_deps)

    def test_starter_vault_copy_approve_correct_and_strict_lint(self):
        """End-to-end verification on a temp copy of shipped examples/starter-vault."""
        import contextlib
        import io
        from scripts import okf, vault_lint

        starter_src = Path(__file__).resolve().parent.parent / "examples" / "starter-vault"
        if not starter_src.is_dir():
            self.skipTest("examples/starter-vault not present")
        sv = self.test_dir / "starter_copy"
        shutil.copytree(starter_src, sv)

        target_rel = "wiki/concepts/Cloud Run Serverless Containers.md"
        approve_res = vault_lint.approve_human_note(sv, target_rel, actor="human:reviewer")
        self.assertTrue(approve_res["success"], approve_res)

        res = execute_vault_correction(
            vault_root=sv,
            fact="Cloud Run supports up to 64 GiB memory per instance",
            stale_claim="32 GiB",
            target_authoritative="Cloud Run Serverless Containers",
            apply=True,
        )
        self.assertEqual(res["errors"], [])
        self.assertTrue(res["applied"])

        _, fm_yaml, _ = okf.split_frontmatter((sv / target_rel).read_text(encoding="utf-8"))
        self.assertNotIn("updated:", fm_yaml or "")

        with contextlib.redirect_stdout(io.StringIO()):
            lint_after = vault_lint.run_vault_lint(sv, strict=True, strict_drift=True, as_json=False)
        self.assertTrue(lint_after["is_healthy"], lint_after)
        self.assertTrue(lint_after["strict_passed"], lint_after)
        self.assertEqual(lint_after["workspace_profile_warnings"], [])
        self.assertEqual(lint_after["conformance_errors"], [])
        self.assertIn(target_rel, lint_after["stale_verification_notes"])
        self.assertGreaterEqual(len(lint_after["stale_syntheses"]), 1)

    def test_subdirectory_index_and_log_preserved_byte_for_byte(self):
        """OKF v0.3 §3.1/§9: vault-correct must never mutate subdirectory index.md or log.md."""
        from scripts import vault_correct

        (self.vault_root / "wiki" / "patterns").mkdir(parents=True, exist_ok=True)
        reserved_files = {
            "wiki/concepts/index.md": "# Concepts Index\n- Mentions legacy 32 GiB limit.\n",
            "wiki/patterns/index.md": "# Patterns Index\n- Mentions legacy 32 GiB limit.\n",
            "wiki/patterns/log.md": "# Patterns Log\n\n## 2026-12-22\n- **Update**: Recorded 32 GiB limit.\n",
            "wiki/concepts/log.md": "# Concepts Log\n\n## 2026-12-22\n- **Update**: Recorded 32 GiB limit.\n",
        }
        for rel, body in reserved_files.items():
            p = self.vault_root / rel
            p.write_text(body, encoding="utf-8")
            if rel.endswith("index.md"):
                is_res, _ = vault_correct.is_reserved_or_instruction_path(p, self.vault_root)
                self.assertTrue(is_res, f"Expected reserved path protection for {rel}")
            if rel.endswith("log.md"):
                is_hist, _ = vault_correct.is_historical_note(p, self.vault_root, {})
                self.assertTrue(is_hist, f"Expected historical ledger protection for {rel}")

        (self.vault_root / "wiki" / "concepts" / "Memory Policy.md").write_text(
            "---\ntitle: Memory Policy\ntype: concept\nstatus: stable\ncreated: 2026-12-01\nupdated: 2026-12-01\n---\n\n# Memory Policy\n\nCurrent cap is 32 GiB.\n",
            encoding="utf-8",
        )
        res = execute_vault_correction(
            vault_root=self.vault_root,
            fact="Memory cap increased to 64 GiB",
            stale_claim="32 GiB",
            target_authoritative="Memory Policy",
            apply=True,
        )
        self.assertEqual(res["errors"], [])
        self.assertTrue(res["applied"])
        preserved_rels = {item["rel_path"] for item in res["historical_preserved"]}
        self.assertIn("wiki/patterns/log.md", preserved_rels)
        self.assertIn("wiki/concepts/log.md", preserved_rels)
        for rel, orig_body in reserved_files.items():
            self.assertEqual(
                (self.vault_root / rel).read_text(encoding="utf-8"),
                orig_body,
                f"Reserved OKF file was mutated: {rel}",
            )

        # Direct targeting of subdirectory log.md must also be rejected as historical
        direct_res = execute_vault_correction(
            vault_root=self.vault_root,
            fact="Memory cap increased to 64 GiB",
            stale_claim="32 GiB",
            target_authoritative="wiki/patterns/log.md",
            apply=True,
        )
        self.assertTrue(direct_res["errors"])
        self.assertFalse(direct_res["applied"])
        self.assertEqual(
            (self.vault_root / "wiki/patterns/log.md").read_text(encoding="utf-8"),
            reserved_files["wiki/patterns/log.md"],
        )


if __name__ == "__main__":
    unittest.main()
