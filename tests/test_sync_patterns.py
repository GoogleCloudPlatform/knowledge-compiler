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
Unit tests for Federated Pattern Exchange & Sanitization Engine (sync_patterns.py).
"""
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

# Add scripts directory to path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import sync_patterns  # noqa: E402
import okf  # noqa: E402


class TestSyncPatterns(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="kc_patterns_test_")
        self.mock_vault = Path(self.test_dir) / "MockVault"
        self.mock_shared_repo = Path(self.test_dir) / "MockSharedRepo"

        # Create Mock Vault structure
        (self.mock_vault / "wiki" / "concepts").mkdir(parents=True)
        (self.mock_vault / "wiki" / "patterns").mkdir(parents=True)
        (self.mock_vault / "wiki" / "entities").mkdir(parents=True)
        (self.mock_vault / "wiki" / "synthesis").mkdir(parents=True)
        (self.mock_vault / "raw").mkdir(parents=True)
        (self.mock_vault / "tables").mkdir(parents=True)

        (self.mock_vault / "GEMINI.md").write_text("# Mock Schema\n", encoding="utf-8")
        (self.mock_vault / "index.md").write_text(
            "# Mock Index\n\n## 🔬 Core Concepts & Frameworks\n\n## 🛠 Invariants & Engineering Patterns\n",
            encoding="utf-8",
        )
        (self.mock_vault / "log.md").write_text("# Mock Log\n", encoding="utf-8")

        # Initialize mock shared repo via init_patterns_repo
        sync_patterns.init_patterns_repo(self.mock_shared_repo, init_git=False)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_init_patterns_repo(self):
        """Test repository scaffolding contains all required OKF v0.2 components."""
        self.assertTrue((self.mock_shared_repo / "GEMINI.md").exists())
        self.assertTrue((self.mock_shared_repo / "README.md").exists())
        self.assertTrue((self.mock_shared_repo / "index.md").exists())
        self.assertTrue((self.mock_shared_repo / "log.md").exists())
        self.assertTrue(
            (self.mock_shared_repo / ".github" / "workflows" / "lint.yml").exists()
        )
        self.assertTrue((self.mock_shared_repo / "wiki" / "concepts").is_dir())
        self.assertTrue((self.mock_shared_repo / "wiki" / "patterns").is_dir())

    def test_sanitize_markdown(self):
        """Test customer de-identification, local path scrubbing, and frontmatter cleaning."""
        (self.mock_vault / "tables" / "customers.md").write_text(
            "| Customer Account | Industry | Notes |\n"
            "| :--- | :--- | :--- |\n"
            "| **[[AcmeCorp]]** | Enterprise Commercial Account | Active |\n"
            "| **[[Northwind|NW]]** | Global Retail & Supply Chain Enterprise | Active |\n",
            encoding="utf-8",
        )
        raw_content = """---
title: "Dual Run Migration"
type: concept
sources:
  - "/home/alice/ObsidianVault/raw/AcmeCorp_Meeting.pptx"
  - "https://cloud.google.com/architecture/dual-run"
generated:
  by: antigravity/gemini-pro
verified:
  - by: human:alice
---

# Dual Run Migration

We deployed [[Dual Run]] for [[AcmeCorp]] and [[Northwind|NW]] in production.
Inspect trace at `/home/alice/project/logs/trace.log`.
"""
        sanitized, scrub_notes = sync_patterns.sanitize_markdown(
            raw_content, vault_root=self.mock_vault
        )

        # Assert customer wikilinks replaced with generic terms
        self.assertNotIn("[[AcmeCorp]]", sanitized)
        self.assertIn("Enterprise Commercial Account", sanitized)
        self.assertNotIn("[[Northwind|NW]]", sanitized)
        self.assertIn("Global Retail & Supply Chain Enterprise", sanitized)

        # Assert local filesystem paths scrubbed
        self.assertNotIn("/home/alice/project", sanitized)
        self.assertIn("/workspace/project/logs/trace.log", sanitized)

        # Assert raw customer deck scrubbed from sources frontmatter
        self.assertNotIn("AcmeCorp_Meeting.pptx", sanitized)
        self.assertIn("https://cloud.google.com/architecture/dual-run", sanitized)

        # Assert human author sanitized
        self.assertIn("by: human:cloud-ce", sanitized)
        self.assertGreater(len(scrub_notes), 3)

    def test_audit_vault_detection(self):
        """Test audit correctly categorizes clean, scrub-needed, and blocked files."""
        # 1. Clean concept
        clean_note = self.mock_vault / "wiki" / "concepts" / "CleanConcept.md"
        clean_note.write_text(
            "---\ntitle: CleanConcept\ntype: concept\n---\n# Clean Concept\nPure architecture pattern.\n",
            encoding="utf-8",
        )

        # 2. Scrub needed concept (has customer reference)
        scrub_note = self.mock_vault / "wiki" / "concepts" / "ScrubConcept.md"
        scrub_note.write_text(
            "---\ntitle: ScrubConcept\ntype: concept\n---\n# Scrub Concept\nTested with [[AcmeCorp]].\n",
            encoding="utf-8",
        )

        # 3. Blocked concept (has performance rating / promo packet keyword)
        blocked_note = self.mock_vault / "wiki" / "concepts" / "BlockedConcept.md"
        blocked_note.write_text(
            "---\ntitle: Blocked\ntype: concept\n---\n# Performance\nThis was submitted for performance rating and promo packet.\n",
            encoding="utf-8",
        )

        audit_res = sync_patterns.audit_vault(self.mock_vault)
        clean_files = [item["file"] for item in audit_res["clean"]]
        scrub_files = [item["file"] for item in audit_res["scrub_needed"]]
        blocked_files = [item["file"] for item in audit_res["blocked"]]

        self.assertIn("wiki/concepts/CleanConcept.md", clean_files)
        self.assertIn("wiki/concepts/ScrubConcept.md", scrub_files)
        self.assertIn("wiki/concepts/BlockedConcept.md", blocked_files)

    def test_share_security_enforcement(self):
        """Test sharing raises SecurityException when trying to share private/raw/eval notes."""
        # Test sharing from raw/
        raw_file = self.mock_vault / "raw" / "customer_deck.md"
        raw_file.write_text("# Private Customer Presentation\n", encoding="utf-8")
        with self.assertRaises(sync_patterns.SecurityException):
            sync_patterns.share_pattern(
                raw_file, self.mock_shared_repo, vault_root=self.mock_vault
            )

        # Test sharing from wiki/entities/
        entity_file = self.mock_vault / "wiki" / "entities" / "AcmeCorp.md"
        entity_file.write_text(
            "---\ntitle: AcmeCorp\ntags: [customer]\n---\n# Customer Dossier\n",
            encoding="utf-8",
        )
        with self.assertRaises(sync_patterns.SecurityException):
            sync_patterns.share_pattern(
                entity_file, self.mock_shared_repo, vault_root=self.mock_vault
            )

        # Test sharing note with performance rating content
        eval_note = self.mock_vault / "wiki" / "concepts" / "PerfNote.md"
        eval_note.write_text(
            "# My performance rating and promo packet\n", encoding="utf-8"
        )
        with self.assertRaises(sync_patterns.SecurityException):
            sync_patterns.share_pattern(
                eval_note, self.mock_shared_repo, vault_root=self.mock_vault
            )

    def test_share_pattern_success(self):
        """Test successfully sharing and sanitizing a pattern into target repository."""
        concept_file = self.mock_vault / "wiki" / "concepts" / "A2A Protocol.md"
        concept_file.write_text(
            """---
title: "A2A Protocol"
type: concept
tags:
  - architecture/agent
sources:
  - "https://a2a-protocol.org"
---

# A2A Protocol

Demonstrated interoperability with [[AcmeCorp]].
""",
            encoding="utf-8",
        )

        res = sync_patterns.share_pattern(
            concept_file,
            self.mock_shared_repo,
            vault_root=self.mock_vault,
            dry_run=False,
        )

        self.assertTrue(res["success"])
        target_file = self.mock_shared_repo / "wiki" / "concepts" / "A2A Protocol.md"
        self.assertTrue(target_file.exists())

        # Verify content was sanitized
        content = target_file.read_text(encoding="utf-8")
        self.assertNotIn("[[AcmeCorp]]", content)
        self.assertIn("Enterprise Commercial Account", content)

        # Verify index.md updated
        index_content = (self.mock_shared_repo / "index.md").read_text(encoding="utf-8")
        self.assertIn("A2A Protocol", index_content)

        # Verify log.md updated
        log_content = (self.mock_shared_repo / "log.md").read_text(encoding="utf-8")
        self.assertIn("A2A Protocol", log_content)

    def test_pull_patterns(self):
        """Test pulling patterns from shared repo into local vault."""
        # Create a new pattern in shared repo
        shared_pattern = (
            self.mock_shared_repo / "wiki" / "patterns" / "CircuitBreaker.md"
        )
        shared_pattern.write_text(
            """---
title: "Circuit Breaker"
type: pattern
---

# Circuit Breaker Invariant
Prevents infinite LLM recursion loops.
""",
            encoding="utf-8",
        )

        res = sync_patterns.pull_patterns(
            self.mock_shared_repo,
            vault_root=self.mock_vault,
            dry_run=False,
        )

        self.assertTrue(res["success"])
        self.assertEqual(res["pulled_count"], 1)

        local_file = self.mock_vault / "wiki" / "patterns" / "CircuitBreaker.md"
        self.assertTrue(local_file.exists())
        self.assertIn(
            "Circuit Breaker Invariant", local_file.read_text(encoding="utf-8")
        )
        log_text = (self.mock_vault / "log.md").read_text(encoding="utf-8")
        self.assertIn("[[CircuitBreaker]]", log_text)
        self.assertNotIn("shared patterns]]", log_text)

        # Verify local newer note with private customer link is NOT clobbered by older shared note
        newer_local = self.mock_vault / "wiki" / "concepts" / "ShiftLeft.md"
        newer_local.write_text(
            "---\ntitle: ShiftLeft\ntype: concept\nupdated: 2026-10-28\n---\n# ShiftLeft\nUsed at [[AcmeCorp]].\n",
            encoding="utf-8",
        )
        older_shared = self.mock_shared_repo / "wiki" / "concepts" / "ShiftLeft.md"
        older_shared.write_text(
            "---\ntitle: ShiftLeft\ntype: concept\nupdated: 2026-08-26\n---\n# ShiftLeft\nSanitized.\n",
            encoding="utf-8",
        )
        res2 = sync_patterns.pull_patterns(
            self.mock_shared_repo,
            vault_root=self.mock_vault,
            dry_run=False,
        )
        self.assertEqual(res2["pulled_count"], 0)
        self.assertEqual(res2["skipped_count"], 1)
        self.assertIn("[[AcmeCorp]]", newer_local.read_text(encoding="utf-8"))

    def _write_note(self, path, body="Body.", updated="2026-05-05"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            f"---\ntitle: {path.stem}\ntype: pattern\nupdated: {updated}\n---\n\n# {path.stem}\n{body}\n",
            encoding="utf-8",
        )
        return path

    def _link(self, link, target):
        try:
            link.symlink_to(target, target_is_directory=target.is_dir())
        except OSError:
            self.skipTest("symlinks are not available")

    def test_pull_brings_a_note_shared_from_a_subfolder(self):
        """A note shared from wiki/patterns/<folder>/ reaches a teammate at the same path."""
        rel = "wiki/patterns/networking/RetryBackoff.md"
        note = self._write_note(self.mock_vault / rel, "Retry with jitter.")
        shared = sync_patterns.share_pattern(
            note, self.mock_shared_repo, vault_root=self.mock_vault
        )
        self.assertEqual(shared["destination"], rel)

        teammate = Path(self.test_dir) / "teammate_vault"
        preview = sync_patterns.pull_patterns(
            self.mock_shared_repo, vault_root=teammate, dry_run=True
        )
        self.assertEqual(preview["pulled_files"], [rel])
        self.assertFalse((teammate / rel).exists())

        res = sync_patterns.pull_patterns(self.mock_shared_repo, vault_root=teammate)
        self.assertEqual(res["pulled_files"], [rel])
        self.assertIn("Retry with jitter.", (teammate / rel).read_text(encoding="utf-8"))

    def test_pull_skips_hidden_subfolders(self):
        """Notes below .git, .obsidian or .trash are not pulled."""
        for hidden in (".git", ".obsidian/nested", "networking/.trash"):
            self._write_note(self.mock_shared_repo / "wiki" / "patterns" / hidden / "Hidden.md")

        res = sync_patterns.pull_patterns(self.mock_shared_repo, vault_root=self.mock_vault)
        self.assertEqual(res["pulled_files"], [])

    def test_pull_does_not_walk_a_linked_shared_category(self):
        """A shared `wiki/patterns`, or `wiki`, that is a link does not give its subfolders."""
        for linked in ("wiki/patterns", "wiki"):
            with self.subTest(linked=linked):
                case = Path(self.test_dir) / linked.replace("/", "_")
                outside, repo, teammate = case / "outside", case / "repo", case / "teammate"
                self._write_note(outside / "wiki" / "patterns" / "Top.md")
                self._write_note(outside / "wiki" / "patterns" / "diary" / "deep" / "Diary.md")
                (repo / linked).parent.mkdir(parents=True)
                self._link(repo / linked, outside / linked)

                res = sync_patterns.pull_patterns(repo, vault_root=teammate)
                # A note directly in the category is pulled, as before.
                self.assertEqual(res["pulled_files"], ["wiki/patterns/Top.md"])
                self.assertFalse((teammate / "wiki" / "patterns" / "diary").exists())

    def test_pull_does_not_follow_a_linked_subfolder(self):
        """Pull reads and writes nothing through a linked subfolder or note, on the two sides."""
        rel = "wiki/patterns/ext/Doc.md"
        for side in ("shared", "local"):
            for updated in ("2025-01-01", "2027-01-01", "2026-05-05"):
                with self.subTest(side=side, outside_updated=updated):
                    case = Path(self.test_dir) / f"{side}-{updated}"
                    roots = {"shared": case / "shared", "local": case / "local"}
                    body = "Same." if updated == "2026-05-05" else "Outside."
                    outside = self._write_note(case / "outside" / "Doc.md", body, updated)
                    before = outside.read_text(encoding="utf-8")
                    normal = roots["local" if side == "shared" else "shared"] / rel
                    self._write_note(normal, "Same.")
                    self._write_note(roots["shared"] / "wiki" / "patterns" / "net" / "Ok.md")
                    link = (roots[side] / rel).parent
                    link.parent.mkdir(parents=True, exist_ok=True)
                    self._link(link, outside.parent)
                    if side == "shared":
                        self._link(roots[side] / "wiki" / "patterns" / "net" / "Link.md", outside)

                    res = sync_patterns.pull_patterns(roots["shared"], vault_root=roots["local"])
                    self.assertEqual(res["pulled_files"], ["wiki/patterns/net/Ok.md"])
                    self.assertEqual(res["skipped_count"], 0)
                    self.assertEqual(res["refused_files"], [rel] if side == "local" else [])
                    self.assertEqual(outside.read_text(encoding="utf-8"), before)
                    self.assertIn("Same.", normal.read_text(encoding="utf-8"))

    def test_pull_continues_when_a_local_name_blocks_a_subfolder_note(self):
        """A local file named like a shared subfolder, or the reverse, skips only that note."""
        shared = self.mock_shared_repo / "wiki" / "patterns"
        for name in ("blocked/deep/A.md", "networking/B.md", "networking/C.md"):
            self._write_note(shared / name)
        local = self.mock_vault / "wiki" / "patterns"
        (local / "blocked").write_text("my file\n", encoding="utf-8")
        (local / "networking" / "B.md").mkdir(parents=True)

        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                res = sync_patterns.pull_patterns(
                    self.mock_shared_repo, vault_root=self.mock_vault, dry_run=dry_run
                )
                self.assertEqual(res["pulled_files"], ["wiki/patterns/networking/C.md"])
                self.assertEqual(
                    res["refused_files"],
                    ["wiki/patterns/blocked/deep/A.md", "wiki/patterns/networking/B.md"],
                )
        self.assertEqual((local / "blocked").read_text(encoding="utf-8"), "my file\n")

    def test_pull_still_updates_a_linked_top_level_note(self):
        """A note directly in wiki/patterns may be a link in the vault, as before."""
        outside = self._write_note(Path(self.test_dir) / "outside" / "Top.md", updated="2025-01-01")
        self._link(self.mock_vault / "wiki" / "patterns" / "Top.md", outside)
        self._write_note(self.mock_shared_repo / "wiki" / "patterns" / "Top.md", "Newer.")

        res = sync_patterns.pull_patterns(self.mock_shared_repo, vault_root=self.mock_vault)
        self.assertEqual(res["pulled_files"], ["wiki/patterns/Top.md"])
        self.assertIn("Newer.", outside.read_text(encoding="utf-8"))

    def test_share_all_clean_leaves_out_subfolders(self):
        """`share --all-clean` publishes only the notes directly in the category folders."""
        from unittest import mock

        self._write_note(self.mock_vault / "wiki" / "patterns" / "Top.md")
        self._write_note(self.mock_vault / "wiki" / "patterns" / "private" / "Draft.md")
        argv = ["sync_patterns.py", "share", "--all-clean", "--vault", str(self.mock_vault)]
        with mock.patch.object(sys, "argv", [*argv, "--repo-dir", str(self.mock_shared_repo)]):
            sync_patterns.main()

        shared = self.mock_shared_repo / "wiki" / "patterns"
        self.assertEqual([p.name for p in shared.rglob("*.md")], ["Top.md"])

    def test_private_wiki_entities_and_dynamic_archetype_sanitization(self):
        """Test path-prefixed wiki/entities/, dynamic industry archetypes, workstation paths, and code-span safety."""
        (self.mock_vault / "tables" / "customers.md").write_text(
            "| Customer Account | Industry | Notes |\n"
            "| :--- | :--- | :--- |\n"
            "| **[[QuantumFin Corp|QFin]]** | Capital Markets & Fintech | Active |\n"
            "| **[[CyberForensics Inc]]** | Multi-Tenant SaaS ISV | Active |\n"
            "| **[[Apex Equity|PE Sponsor]]** | Private Equity Sponsor | Active |\n",
            encoding="utf-8",
        )
        (self.mock_vault / "wiki" / "entities" / "BioGenix.md").write_text(
            "---\ntitle: BioGenix\ntype: entity\ntags:\n  - entity/customer\n  - industry/biotech\naliases:\n  - BioGenix Labs\n---\n# BioGenix\n",
            encoding="utf-8",
        )
        (self.mock_vault / "wiki" / "entities" / "Cloud Run.md").write_text(
            "---\ntitle: Cloud Run\ntype: entity\ntags:\n  - gcp/serverless\n---\n# Cloud Run\n",
            encoding="utf-8",
        )
        (
            self.mock_vault
            / "wiki"
            / "synthesis"
            / "CyberForensics Inc - GCP Migration Strategy.md"
        ).write_text(
            "---\ntitle: CyberForensics Inc - GCP Migration Strategy\ntype: synthesis\n---\n",
            encoding="utf-8",
        )

        concept_note = self.mock_vault / "wiki" / "concepts" / "Zero Trust C2C.md"
        concept_note.write_text(
            "---\n"
            'title: "Zero Trust C2C"\n'
            "type: concept\n"
            "status: stable\n"
            "created: 2026-10-01\n"
            "updated: 2026-10-28\n"
            "tags:\n"
            "  - migration\n"
            "sources:\n"
            '  - "/usr/local/corp/home/alice/ObsidianVault/raw/client_deck.pptx"\n'
            '  - "https://cloud.google.com/architecture"\n'
            "corroborates:\n"
            '  - "[[CyberForensics Inc - GCP Migration Strategy]]"\n'
            "---\n\n"
            "# Zero Trust C2C\n\n"
            "Validated with [[wiki/entities/CyberForensics Inc]], [[wiki/entities/Apex Equity|PE Sponsor]], "
            "[[wiki/entities/QuantumFin Corp|QFin]], [[BioGenix Labs]], and [[wiki/entities/StealthClient]].\n"
            "Runs on [[wiki/entities/Cloud Run|Google Cloud Run]] at `/usr/local/corp/home/alice/repo/app.py`.\n\n"
            "```markdown\n"
            "Keep literal syntax example: [[wiki/entities/ExampleAccount]]\n"
            "```\n",
            encoding="utf-8",
        )

        res = sync_patterns.share_pattern(
            concept_note,
            self.mock_shared_repo,
            vault_root=self.mock_vault,
            dry_run=False,
        )
        self.assertTrue(res["success"])

        out_text = (
            self.mock_shared_repo / "wiki" / "concepts" / "Zero Trust C2C.md"
        ).read_text(encoding="utf-8")
        self.assertIn("Multi-Tenant SaaS ISV", out_text)
        self.assertIn("Private Equity Sponsor", out_text)
        self.assertIn("Enterprise Capital Markets & Fintech Organization", out_text)
        self.assertIn("Enterprise Biotech Organization", out_text)
        self.assertIn("Enterprise Commercial Account", out_text)
        self.assertIn("Runs on Google Cloud Run at `/workspace/repo/app.py`.", out_text)
        self.assertNotIn("CyberForensics", out_text)
        self.assertNotIn("Apex Equity", out_text)
        self.assertNotIn("QuantumFin", out_text)
        self.assertNotIn("BioGenix", out_text)
        self.assertNotIn("StealthClient", out_text)
        self.assertNotIn("/usr/local/corp/home/", out_text)
        self.assertNotIn("corroborates:", out_text)
        # Code block example must remain untouched
        self.assertIn("Keep literal syntax example: [[wiki/entities/ExampleAccount]]", out_text)

    def test_multiline_okf_sources_sanitization_and_share(self):
        """Test multi-line {id, resource} block mappings, flow lists, indent-0/-2 lists, and OKF conformance."""
        (self.mock_vault / "tables" / "customers.md").write_text(
            "| Customer Account | Industry | Notes |\n"
            "| :--- | :--- | :--- |\n"
            "| **[[AcmeCorp]]** | Enterprise Commercial Account | Active |\n",
            encoding="utf-8",
        )

        # 1. Mixed private & public multi-line sources + epistemic links + human/author identity in kept items
        raw_mixed = (
            "---\n"
            'title: "MultiLine Pattern"\n'
            "type: concept\n"
            "status: stable\n"
            "created: 2026-10-01\n"
            "updated: 2026-11-11\n"
            "tags:\n"
            "  - architecture/cloud\n"
            "sources:\n"
            "  - id: raw-deck\n"
            '    resource: "raw/AcmeCorp_Review.pptx"\n'
            '    title: "Internal Review"\n'
            "  - id: local-log\n"
            '    resource: "/home/alice/ObsidianVault/trace.md"\n'
            "    author: jdoe\n"
            "  - id: pub-doc\n"
            '    resource: "https://cloud.google.com/architecture"\n'
            '    title: "Cloud Architecture"\n'
            '    by: "human:alice"\n'
            "corroborates:\n"
            "- id: priv-link\n"
            '  target: "[[wiki/entities/AcmeCorp]]"\n'
            "- id: shared-link\n"
            '  target: "[[Cloud Pattern]]"\n'
            "---\n\n"
            "# MultiLine Pattern\n\n"
            "Validated with [[AcmeCorp]] and [[Cloud Pattern]].\n"
        )
        shared_dir = self.mock_shared_repo / "wiki" / "concepts"
        (shared_dir / "Cloud Pattern.md").write_text(
            "---\ntitle: Cloud Pattern\ntype: concept\nstatus: stable\ncreated: 2026-10-01\nupdated: 2026-11-11\ntags: [cloud]\n---\n# Cloud Pattern\n",
            encoding="utf-8",
        )
        valid_targets = sync_patterns._collect_shared_targets(self.mock_shared_repo)
        sanitized, _notes = sync_patterns.sanitize_markdown(
            raw_mixed, vault_root=self.mock_vault, valid_shared_targets=valid_targets
        )

        self.assertNotIn("raw-deck", sanitized)
        self.assertNotIn("Internal Review", sanitized)
        self.assertNotIn("local-log", sanitized)
        self.assertNotIn("/workspace/ObsidianVault/trace.md", sanitized)
        self.assertNotIn("author: jdoe", sanitized)
        self.assertNotIn("priv-link", sanitized)
        self.assertNotIn("AcmeCorp", sanitized)
        self.assertIn("  - id: pub-doc\n    resource: \"https://cloud.google.com/architecture\"", sanitized)
        self.assertIn('by: "human:cloud-ce"', sanitized)
        self.assertIn("- id: shared-link\n  target: \"[[Cloud Pattern]]\"", sanitized)

        for use_yaml in (True, False):
            val_res = okf.validate_okf_concept(sanitized, use_pyyaml=use_yaml)
            self.assertTrue(val_res["valid"], msg=f"use_yaml={use_yaml}: {val_res['errors']}")
            self.assertEqual(val_res["errors"], [])

        # 2. All-private multi-line sources -> `sources: []`; all-private epistemic -> omitted
        raw_all_priv = (
            "---\n"
            'title: "Private Sources Pattern"\n'
            "type: concept\n"
            "status: stable\n"
            "created: 2026-10-01\n"
            "updated: 2026-11-11\n"
            "tags:\n"
            "  - architecture/cloud\n"
            "sources:\n"
            "  - id: only-raw\n"
            '    resource: "raw/internal.pdf"\n'
            "  - id: only-home\n"
            '    resource: "/home/alice/notes.md"\n'
            "corroborates:\n"
            "  - id: priv-only\n"
            '    target: "[[wiki/entities/AcmeCorp]]"\n'
            "---\n\n"
            "# Private Sources Pattern\n"
        )
        san_priv, _ = sync_patterns.sanitize_markdown(
            raw_all_priv, vault_root=self.mock_vault, valid_shared_targets=valid_targets
        )
        self.assertIn("sources: []", san_priv)
        self.assertNotIn("only-raw", san_priv)
        self.assertNotIn("only-home", san_priv)
        self.assertNotIn("/workspace/notes.md", san_priv)
        self.assertNotIn("corroborates:", san_priv)
        self.assertNotIn("priv-only", san_priv)
        for use_yaml in (True, False):
            val_priv = okf.validate_okf_concept(san_priv, use_pyyaml=use_yaml)
            self.assertTrue(val_priv["valid"], msg=f"use_yaml={use_yaml}: {val_priv['errors']}")

        # 3. Inline & multi-line flow lists
        raw_flow = (
            "---\n"
            'title: "Flow Sources Pattern"\n'
            "type: concept\n"
            "status: stable\n"
            "created: 2026-10-01\n"
            "updated: 2026-11-11\n"
            "tags: [cloud]\n"
            'sources: [{id: "priv", resource: "/home/alice/deck.pdf"}, {id: "pub", resource: "https://cloud.google.com/docs", by: "human:alice"}]\n'
            "corroborates: [\n"
            '  "[[wiki/entities/AcmeCorp]]",\n'
            '  "[[Cloud Pattern]]"\n'
            "]\n"
            "---\n\n"
            "# Flow Sources Pattern\n"
        )
        san_flow, _ = sync_patterns.sanitize_markdown(
            raw_flow, vault_root=self.mock_vault, valid_shared_targets=valid_targets
        )
        self.assertNotIn("deck.pdf", san_flow)
        self.assertNotIn("/workspace/deck.pdf", san_flow)
        self.assertIn("https://cloud.google.com/docs", san_flow)
        self.assertIn("human:cloud-ce", san_flow)
        self.assertNotIn("AcmeCorp", san_flow)
        self.assertIn("[[Cloud Pattern]]", san_flow)
        for use_yaml in (True, False):
            val_flow = okf.validate_okf_concept(san_flow, use_pyyaml=use_yaml)
            self.assertTrue(val_flow["valid"], msg=f"use_yaml={use_yaml}: {val_flow['errors']}")

        # 4. End-to-end share_pattern() with multi-line OKF sources
        src_note = self.mock_vault / "wiki" / "concepts" / "Share Multiline OKF.md"
        src_note.write_text(raw_mixed, encoding="utf-8")
        share_res = sync_patterns.share_pattern(
            src_note,
            self.mock_shared_repo,
            vault_root=self.mock_vault,
            dry_run=False,
        )
        self.assertTrue(share_res["success"])
        shared_text = (self.mock_shared_repo / "wiki" / "concepts" / "Share Multiline OKF.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("https://cloud.google.com/architecture", shared_text)
        self.assertNotIn("raw-deck", shared_text)
        self.assertNotIn("local-log", shared_text)

    def test_ensure_patterns_repo_auto_clones_fast_forwards_and_bootstraps_vault(self):
        """Auto-clone from a git remote, bootstrap missing vault boilerplate, and fast-forward new commits."""
        import subprocess

        remote_repo = Path(self.test_dir) / "remote_patterns_src"
        sync_patterns.init_patterns_repo(remote_repo, init_git=True)
        subprocess.run(
            ["git", "-C", str(remote_repo), "config", "user.email", "test@example.com"],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["git", "-C", str(remote_repo), "config", "user.name", "Test User"],
            check=True,
            capture_output=True,
        )
        note1 = remote_repo / "wiki" / "concepts" / "Pattern One.md"
        note1.write_text(
            "---\ntitle: Pattern One\ntype: concept\nstatus: stable\nupdated: 2026-11-18\n---\n\n# Pattern One\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "-C", str(remote_repo), "add", "-A"], check=True, capture_output=True)
        subprocess.run(
            ["git", "-C", str(remote_repo), "commit", "-m", "Add Pattern One"],
            check=True,
            capture_output=True,
        )

        clone_target = Path(self.test_dir) / "auto_cloned_patterns"
        ensured = sync_patterns.ensure_patterns_repo(
            repo_dir=clone_target,
            repo_url=str(remote_repo),
            auto_clone=True,
            pull_latest=True,
        )
        self.assertTrue(ensured["ok"], ensured)
        self.assertTrue(ensured["cloned"])
        self.assertTrue((clone_target / "wiki" / "concepts" / "Pattern One.md").is_file())

        # Pull into a brand-new non-existent vault dir -> scaffolds boilerplate + pulls pattern
        fresh_vault = Path(self.test_dir) / "BrandNewVault"
        pull_res = sync_patterns.pull_patterns(Path(ensured["path"]), vault_root=fresh_vault)
        self.assertEqual(pull_res["pulled_count"], 1)
        self.assertTrue((fresh_vault / "index.md").is_file())
        self.assertTrue((fresh_vault / "GEMINI.md").is_file())
        self.assertTrue((fresh_vault / "log.md").is_file())
        self.assertTrue((fresh_vault / "wiki" / "concepts" / "Pattern One.md").is_file())

        # Add a second commit upstream and verify subsequent call fast-forwards
        note2 = remote_repo / "wiki" / "patterns" / "Pattern Two.md"
        note2.write_text(
            "---\ntitle: Pattern Two\ntype: pattern\nstatus: stable\nupdated: 2026-11-18\n---\n\n# Pattern Two\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "-C", str(remote_repo), "add", "-A"], check=True, capture_output=True)
        subprocess.run(
            ["git", "-C", str(remote_repo), "commit", "-m", "Add Pattern Two"],
            check=True,
            capture_output=True,
        )

        ensured2 = sync_patterns.ensure_patterns_repo(
            repo_dir=clone_target,
            auto_clone=True,
            pull_latest=True,
        )
        self.assertTrue(ensured2["ok"], ensured2)
        self.assertFalse(ensured2["cloned"])
        self.assertTrue(ensured2["updated_remote"])
        self.assertTrue((clone_target / "wiki" / "patterns" / "Pattern Two.md").is_file())

    def test_ensure_patterns_repo_dry_run_failure_and_url_validation(self):
        """Verify dry-run never clones, missing dir fails loudly, bad URLs are rejected, and clone failure includes hint."""
        missing_target = Path(self.test_dir) / "not_cloned_yet"
        dry = sync_patterns.ensure_patterns_repo(
            repo_dir=missing_target,
            repo_url="https://example.invalid/org/patterns.git",
            auto_clone=True,
            dry_run=True,
        )
        self.assertFalse(dry["ok"])
        self.assertTrue(dry.get("dry_run_missing"))
        self.assertFalse(missing_target.exists())
        self.assertTrue(dry.get("fallback_hint"))

        with self.assertRaises(FileNotFoundError):
            sync_patterns.pull_patterns(missing_target, vault_root=self.mock_vault)

        with self.assertRaises(ValueError):
            sync_patterns._validate_clone_repo_url("--upload-pack=evil")

        with self.assertRaises(ValueError):
            sync_patterns._validate_clone_repo_url("javascript:alert(1)")

        failed = sync_patterns.ensure_patterns_repo(
            repo_dir=missing_target,
            repo_url="file:///nonexistent_okf_patterns_repo_xyz",
            auto_clone=True,
            dry_run=False,
        )
        self.assertFalse(failed["ok"])
        self.assertTrue(failed.get("fallback_hint"))

    def test_x_kc_epistemic_frontmatter_prunes_private_entities_and_paths(self):
        """Verify x-kc-* frontmatter epistemic keys prune private wiki/entities/ paths (plain or percent-encoded)."""
        note = (
            "---\n"
            "title: Shared Serverless Pattern\n"
            "type: pattern\n"
            "status: stable\n"
            "x-kc-corroborates:\n"
            '  - "/wiki/entities/Acme%20Corp.md"\n'
            '  - "/wiki/concepts/Public%20Concept.md"\n'
            "---\n\n"
            "# Shared Serverless Pattern\n\n"
            "Clean cloud pattern.\n"
        )
        sanitized, notes = sync_patterns.sanitize_markdown(
            note,
            vault_root=self.mock_vault,
            custom_anonymizations={"Acme Corp": "Enterprise Retail Account"},
            valid_shared_targets={"Public Concept", "wiki/concepts/Public Concept"},
        )
        self.assertNotIn("Acme", sanitized)
        self.assertIn("x-kc-corroborates:", sanitized)
        self.assertIn("/wiki/concepts/Public%20Concept.md", sanitized)
        self.assertTrue(any("x-kc-corroborates" in n for n in notes))

    def test_share_and_pull_multiday_log_order_passes_strict_vault_lint(self):
        """Regression test for Issue #24: share/pull across calendar days must keep log.md newest-first for vault-lint."""
        import contextlib
        import datetime
        import io
        import subprocess

        import init_vault
        import vault_lint
        from hooks import auto_sync_vault

        scripts_dir = Path(__file__).resolve().parent.parent / "scripts"
        today = datetime.date.today().isoformat()

        def _make_backdated_vault(root: Path, older_date: str = "2026-01-01") -> None:
            init_vault.init_vault(root, quiet=True)
            lp = root / "log.md"
            lp.write_text(
                lp.read_text(encoding="utf-8").replace(f"## {today}", f"## {older_date}"),
                encoding="utf-8",
            )

        def _write_pattern(root: Path, rel_path: str, title: str) -> Path:
            p = root / rel_path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(
                f"---\n"
                f'title: "{title}"\n'
                f"type: concept\n"
                f'description: "Retry with backoff."\n'
                f'created: "2026-01-01"\n'
                f'updated: "2026-01-01"\n'
                f"tags:\n"
                f"  - resilience\n"
                f"status: draft\n"
                f"---\n\n"
                f"# {title}\n\n"
                f"Retry idempotent calls with exponential backoff.\n",
                encoding="utf-8",
            )
            return p

        # 1. Exact Issue #24 CLI repro: vault-init -> backdate -> share -> vault-lint --strict
        shared = Path(self.test_dir) / "issue24_shared"
        personal = Path(self.test_dir) / "issue24_personal"
        _make_backdated_vault(shared, "2026-01-01")
        _make_backdated_vault(personal, "2026-01-01")
        _write_pattern(personal, "wiki/patterns/Retry Pattern.md", "Retry Pattern")

        r_share = subprocess.run(
            [
                sys.executable,
                str(scripts_dir / "sync_patterns.py"),
                "share",
                "wiki/patterns/Retry Pattern.md",
                "--vault",
                str(personal),
                "--repo-dir",
                str(shared),
            ],
            capture_output=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(r_share.returncode, 0, r_share.stdout + r_share.stderr)

        shared_log = (shared / "log.md").read_text(encoding="utf-8")
        self.assertIn(f"## {today}", shared_log)
        self.assertNotIn(f"## [{today}]", shared_log)
        self.assertLess(shared_log.index(f"## {today}"), shared_log.index("## 2026-01-01"))

        r_lint_shared = subprocess.run(
            [sys.executable, str(scripts_dir / "vault_lint.py"), str(shared), "--strict"],
            capture_output=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(r_lint_shared.returncode, 0, r_lint_shared.stdout + r_lint_shared.stderr)

        # 2. Second share on the same day reuses the existing ## YYYY-MM-DD heading
        _write_pattern(personal, "wiki/patterns/Idempotency Key.md", "Idempotency Key")
        res_share2 = sync_patterns.share_pattern(
            personal / "wiki/patterns/Idempotency Key.md",
            shared,
            vault_root=personal,
            dry_run=False,
        )
        self.assertTrue(res_share2["success"])
        shared_log_2 = (shared / "log.md").read_text(encoding="utf-8")
        self.assertEqual(shared_log_2.count(f"## {today}"), 1)
        with contextlib.redirect_stdout(io.StringIO()):
            lint_shared = vault_lint.run_vault_lint(shared, strict=True, as_json=False)
        self.assertTrue(lint_shared["is_healthy"], lint_shared)
        self.assertTrue(lint_shared["strict_passed"], lint_shared)
        self.assertEqual(lint_shared["workspace_profile_warnings"], [])

        # 3. Pull via CLI into a backdated personal vault -> vault-lint --strict exits 0
        personal_pull = Path(self.test_dir) / "issue24_personal_pull"
        _make_backdated_vault(personal_pull, "2026-01-01")
        r_pull = subprocess.run(
            [
                sys.executable,
                str(scripts_dir / "sync_patterns.py"),
                "pull",
                "--vault",
                str(personal_pull),
                "--repo-dir",
                str(shared),
                "--no-git-pull",
            ],
            capture_output=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(r_pull.returncode, 0, r_pull.stdout + r_pull.stderr)

        pull_log = (personal_pull / "log.md").read_text(encoding="utf-8")
        self.assertIn(f"## {today}", pull_log)
        self.assertNotIn(f"## [{today}]", pull_log)
        self.assertIn("[[Retry Pattern]]", pull_log)
        self.assertLess(pull_log.index(f"## {today}"), pull_log.index("## 2026-01-01"))

        r_lint_pull = subprocess.run(
            [sys.executable, str(scripts_dir / "vault_lint.py"), str(personal_pull), "--strict"],
            capture_output=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(r_lint_pull.returncode, 0, r_lint_pull.stdout + r_lint_pull.stderr)

        # 4. Shared repo created via init_patterns_repo also stays strict-lint green across days
        init_repo_dir = Path(self.test_dir) / "issue24_init_patterns_repo"
        sync_patterns.init_patterns_repo(init_repo_dir, init_git=False)
        (init_repo_dir / "log.md").write_text(
            (init_repo_dir / "log.md").read_text(encoding="utf-8").replace(f"## {today}", "## 2026-01-01"),
            encoding="utf-8",
        )
        res_repo_share = sync_patterns.share_pattern(
            personal / "wiki/patterns/Retry Pattern.md",
            init_repo_dir,
            vault_root=personal,
            dry_run=False,
        )
        self.assertTrue(res_repo_share["success"])
        with contextlib.redirect_stdout(io.StringIO()):
            lint_repo = vault_lint.run_vault_lint(init_repo_dir, strict=True, as_json=False)
        self.assertTrue(lint_repo["is_healthy"], lint_repo)
        self.assertTrue(lint_repo["strict_passed"], lint_repo)
        self.assertEqual(lint_repo["workspace_profile_warnings"], [])

        # 5. Union-merging concurrent v0.3 logs with share + pull entries keeps newest-first order
        merged = auto_sync_vault.merge_log_markdown(shared_log_2, pull_log)
        self.assertEqual(merged.count(f"## {today}"), 1)
        self.assertLess(merged.index(f"## {today}"), merged.index("## 2026-01-01"))
        self.assertIn("- **share** | [[Retry Pattern]]", merged)
        self.assertIn("- **pull** | Synchronized 2 shared pattern(s)", merged)

    def test_audit_ignores_bundle_metadata_and_starter_vault_subindexes(self):
        """Regression test for Issue #39 / PR #40: audit must skip reserved OKF index.md and log.md at all levels."""
        for category in ("concepts", "patterns"):
            cat_dir = self.mock_vault / "wiki" / category
            for name in ("index.md", "log.md", "INDEX.MD", "Log.md"):
                (cat_dir / name).write_text("# Reserved metadata\n", encoding="utf-8")
        (self.mock_vault / "wiki" / "concepts" / "catalog.md").write_text(
            "---\ntitle: Catalog\ntype: concept\n---\n# Catalog\nClean concept.\n",
            encoding="utf-8",
        )

        audit = sync_patterns.audit_vault(self.mock_vault)
        all_listed = [
            item["file"]
            for bucket in ("clean", "scrub_needed", "blocked")
            for item in audit[bucket]
        ]
        self.assertEqual(all_listed, ["wiki/concepts/catalog.md"])

        starter_vault = Path(__file__).resolve().parent.parent / "examples" / "starter-vault"
        if starter_vault.is_dir():
            sv_audit = sync_patterns.audit_vault(starter_vault)
            sv_files = [
                item["file"]
                for bucket in ("clean", "scrub_needed", "blocked")
                for item in sv_audit[bucket]
            ]
            self.assertGreater(len(sv_files), 0)
            for rel in sv_files:
                self.assertFalse(
                    okf.is_reserved_bundle_file(rel),
                    f"Reserved OKF metadata file leaked into starter-vault audit: {rel}",
                )

    def test_share_rejects_bundle_metadata_and_preserves_path_isolation(self):
        """Regression test for Issue #39 / PR #40: share rejects reserved files before writing, keeping path-isolation errors intact."""
        orig_index = (self.mock_shared_repo / "index.md").read_text(encoding="utf-8")
        orig_log = (self.mock_shared_repo / "log.md").read_text(encoding="utf-8")

        for rel_str in (
            "wiki/concepts/index.md",
            "wiki/concepts/log.md",
            "wiki/patterns/index.md",
            "wiki/patterns/log.md",
            "wiki/patterns/INDEX.MD",
            "wiki/patterns/Log.md",
            "index.md",
            "log.md",
        ):
            with self.subTest(rel_path=rel_str):
                path = self.mock_vault / rel_str
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("# Local metadata\n", encoding="utf-8")
                with self.assertRaisesRegex(sync_patterns.SecurityException, "reserved"):
                    sync_patterns.share_pattern(
                        path, self.mock_shared_repo, vault_root=self.mock_vault
                    )
                if rel_str.startswith("wiki/"):
                    self.assertFalse((self.mock_shared_repo / rel_str).exists())

        # Root index.md and log.md of shared repo remain completely unchanged
        self.assertEqual(
            (self.mock_shared_repo / "index.md").read_text(encoding="utf-8"), orig_index
        )
        self.assertEqual(
            (self.mock_shared_repo / "log.md").read_text(encoding="utf-8"), orig_log
        )

        # Path isolation errors for raw/index.md and wiki/entities/index.md remain preserved
        for blocked_rel in ("raw/index.md", "wiki/entities/index.md"):
            with self.subTest(blocked_rel=blocked_rel):
                p = self.mock_vault / blocked_rel
                p.write_text("# Private metadata\n", encoding="utf-8")
                with self.assertRaisesRegex(
                    sync_patterns.SecurityException, "blocked pattern"
                ):
                    sync_patterns.share_pattern(
                        p, self.mock_shared_repo, vault_root=self.mock_vault
                    )

        # Defense-in-depth: direct update_target_index refuses reserved filenames
        sync_patterns.update_target_index(
            self.mock_shared_repo, "wiki/patterns/index.md", "index"
        )
        sync_patterns.update_target_index(
            self.mock_shared_repo, "wiki/patterns/log.md", "log"
        )
        self.assertEqual(
            (self.mock_shared_repo / "index.md").read_text(encoding="utf-8"), orig_index
        )

    def test_pull_preserves_local_bundle_metadata_and_starter_vault_cli_repro(self):
        """Regression test for Issue #39 / PR #40: pull skips reserved files (even with overwrite=True) and passes CLI starter-vault repro."""
        import subprocess
        import init_vault

        for category in ("concepts", "patterns"):
            for name in ("index.md", "log.md"):
                rel = Path("wiki") / category / name
                (self.mock_shared_repo / rel).write_text("# Shared\n", encoding="utf-8")
                (self.mock_vault / rel).write_text("# Local\n", encoding="utf-8")

        result = sync_patterns.pull_patterns(
            self.mock_shared_repo, vault_root=self.mock_vault, overwrite=True
        )
        self.assertEqual(result["pulled_files"], [])
        for category in ("concepts", "patterns"):
            for name in ("index.md", "log.md"):
                path = self.mock_vault / "wiki" / category / name
                self.assertEqual(path.read_text(encoding="utf-8"), "# Local\n")
        local_root_idx = (self.mock_vault / "index.md").read_text(encoding="utf-8")
        self.assertNotIn("|index]]", local_root_idx)
        self.assertNotIn("|log]]", local_root_idx)

        # End-to-end CLI repro from Issue #39 using examples/starter-vault
        starter_vault = Path(__file__).resolve().parent.parent / "examples" / "starter-vault"
        scripts_dir = Path(__file__).resolve().parent.parent / "scripts"
        if starter_vault.is_dir():
            personal = Path(self.test_dir) / "issue39_personal"
            shared = Path(self.test_dir) / "issue39_shared"
            init_vault.init_vault(personal, quiet=True)
            init_vault.init_vault(shared, quiet=True)

            r_pull = subprocess.run(
                [
                    sys.executable,
                    str(scripts_dir / "sync_patterns.py"),
                    "pull",
                    "--vault",
                    str(personal),
                    "--repo-dir",
                    str(starter_vault),
                    "--no-git-pull",
                ],
                capture_output=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(r_pull.returncode, 0, r_pull.stdout + r_pull.stderr)
            self.assertFalse((personal / "wiki" / "concepts" / "index.md").exists())
            self.assertFalse((personal / "wiki" / "patterns" / "index.md").exists())
            p_idx = (personal / "index.md").read_text(encoding="utf-8")
            self.assertNotIn("|index]]", p_idx)
            self.assertNotIn("|log]]", p_idx)
            self.assertIn("BigQuery Partitioning and Clustering", p_idx)

            # Explicit CLI share of subdirectory index.md and log.md must exit 1
            (personal / "wiki" / "patterns" / "index.md").write_text(
                "# Patterns Index\n", encoding="utf-8"
            )
            (personal / "wiki" / "patterns" / "log.md").write_text(
                "# Patterns Log\n", encoding="utf-8"
            )
            for reserved_arg in ("wiki/patterns/index.md", "wiki/patterns/log.md"):
                r_share = subprocess.run(
                    [
                        sys.executable,
                        str(scripts_dir / "sync_patterns.py"),
                        "share",
                        reserved_arg,
                        "--vault",
                        str(personal),
                        "--repo-dir",
                        str(shared),
                    ],
                    capture_output=True,
                    encoding="utf-8",
                    check=False,
                )
                self.assertEqual(r_share.returncode, 1, r_share.stdout + r_share.stderr)
                self.assertIn("reserved", (r_share.stdout + r_share.stderr).lower())
                self.assertFalse((shared / reserved_arg).exists())

    def test_reserved_metadata_across_entity_discovery_lint_yml_and_sibling_modules(self):
        """Regression test for sibling root causes: entities discovery, generated lint.yml, federation, and sanitize_check."""
        import subprocess
        import federation_provider
        import sanitize_check

        # 1. Mixed-case wiki/entities/INDEX.md, INDEX.MD, and Log.md must never pollute customer/egress maps
        for entity_meta in ("INDEX.md", "INDEX.MD", "Log.md"):
            (self.mock_vault / "wiki" / "entities" / entity_meta).write_text(
                "# Entities Reserved Metadata\n\n## 2026-12-22\n- Init.\n",
                encoding="utf-8",
            )
        archetypes, _ = sync_patterns.build_entity_archetype_map(self.mock_vault)
        egress_names = sync_patterns.collect_egress_customer_names(self.mock_vault)
        discovered = sync_patterns.discover_customer_entities(self.mock_vault)
        for bad_stem in ("INDEX", "Log", "index", "log"):
            self.assertNotIn(bad_stem, archetypes)
            self.assertNotIn(bad_stem, egress_names)
            self.assertNotIn(bad_stem, discovered)

        # 2. init_patterns_repo generated .github/workflows/lint.yml must allow frontmatter-free index.md / log.md
        (self.mock_shared_repo / "wiki" / "index.md").write_text("# Wiki Index\n", encoding="utf-8")
        (self.mock_shared_repo / "wiki" / "concepts" / "index.md").write_text("# Concepts Index\n", encoding="utf-8")
        (self.mock_shared_repo / "wiki" / "patterns" / "log.md").write_text("# Patterns Log\n", encoding="utf-8")
        (self.mock_shared_repo / "wiki" / "patterns" / "ValidPattern.md").write_text(
            "---\ntitle: Valid Pattern\ntype: pattern\ncreated: 2026-12-22\nupdated: 2026-12-22\ntags: [cloud]\nstatus: stable\n---\n# Valid Pattern\nBody.\n",
            encoding="utf-8",
        )
        lint_yml = (self.mock_shared_repo / ".github" / "workflows" / "lint.yml").read_text(encoding="utf-8")
        self.assertIn("index.md", lint_yml)
        self.assertIn("log.md", lint_yml)
        m_py = sync_patterns.re.search(r'python3 -c "\n([\s\S]*?)\n"', lint_yml)
        self.assertIsNotNone(m_py)
        r_wf = subprocess.run(
            [sys.executable, "-c", m_py.group(1)],
            cwd=str(self.mock_shared_repo),
            capture_output=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(r_wf.returncode, 0, r_wf.stdout + r_wf.stderr)

        # 3. federation_provider.list_ce_patterns_catalog must skip reserved files
        fed_items = federation_provider.list_ce_patterns_catalog(self.mock_shared_repo)
        self.assertEqual([x["rel_path"] for x in fed_items], ["wiki/patterns/ValidPattern.md"])

        # 4. sanitize_check must not flag frontmatter-free wiki/**/index.md or log.md as okf_frontmatter errors
        sc_res = sanitize_check.run_sanitize_check(
            [self.mock_shared_repo],
            repo_root=self.mock_shared_repo,
            vault_root=self.mock_vault,
            strict=True,
            fix=False,
        )
        fm_violations = [v for v in sc_res["violations"] if v["category"] == "okf_frontmatter"]
        self.assertEqual(fm_violations, [], fm_violations)

        # 5. OKF v0.3 starter-vault passes sanitize_check with 0 violations and shares every concept/pattern cleanly
        starter_vault = Path(__file__).resolve().parent.parent / "examples" / "starter-vault"
        if starter_vault.is_dir():
            sv_sc = sanitize_check.run_sanitize_check(
                [starter_vault],
                repo_root=starter_vault,
                vault_root=starter_vault,
                strict=True,
                fix=False,
            )
            self.assertTrue(sv_sc["ok"], sv_sc["violations"])
            self.assertEqual(sv_sc["violations"], [])

            sv_audit = sync_patterns.audit_vault(starter_vault)
            self.assertEqual(sv_audit["blocked"], [])
            self.assertGreaterEqual(len(sv_audit["clean"]), 10)
            sv_target = Path(self.test_dir) / "starter_share_target"
            sync_patterns.init_patterns_repo(sv_target, init_git=False)
            for item in sv_audit["clean"]:
                res = sync_patterns.share_pattern(
                    starter_vault / item["file"],
                    sv_target,
                    vault_root=starter_vault,
                    dry_run=False,
                )
                self.assertTrue(res["success"], item["file"])

        # 6. Legacy v0.2 notes missing both `generated` and `created`/`updated` still fail sanitize_check
        v02_missing_dates = self.mock_shared_repo / "wiki" / "concepts" / "MissingDates.md"
        v02_missing_dates.write_text(
            "---\ntitle: Missing Dates\ntype: concept\nstatus: stable\ntags:\n  - cloud\n---\n# Missing Dates\n",
            encoding="utf-8",
        )
        sc_missing = sanitize_check.run_sanitize_check(
            [v02_missing_dates],
            repo_root=self.mock_shared_repo,
            vault_root=self.mock_vault,
            strict=True,
            fix=False,
        )
        fm_msgs = [v["message"] for v in sc_missing["violations"] if v["category"] == "okf_frontmatter"]
        self.assertTrue(any("'created'" in m for m in fm_msgs), fm_msgs)
        self.assertTrue(any("'updated'" in m for m in fm_msgs), fm_msgs)


if __name__ == "__main__":
    unittest.main()
