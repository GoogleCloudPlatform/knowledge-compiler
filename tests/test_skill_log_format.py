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
"""Regression tests guarding skills, rules, protocols, and templates on OKF v0.3 log.md."""

from __future__ import annotations

from pathlib import Path
import re
import sys
import tempfile
import textwrap
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import init_vault  # noqa: E402
import okf  # noqa: E402
import vault_lint  # noqa: E402

_APPEND_LOG_RE = re.compile(r"(?i)\bappend(?:s|ing)?\b[^\n.]{0,80}`?log\.md`?")
_LEGACY_HEADING_RE = re.compile(r"## \[YYYY-MM-DD\]")
_V02_QUALIFIER_RE = re.compile(r"(?i)legacy.*v0\.2|v0\.2.*legacy")

_QUALIFIED_V02_FALLBACK_SUFFIXES = (
    "vault-correct/SKILL.md",
    "STABILITY.md",
    ".agents/workflows/correct-vault.md",
)

_LOG_WRITING_SKILLS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("ingest/SKILL.md", ("- **ingest** |",)),
    ("ingest/references/compiler_protocol.md", ("- **ingest** |",)),
    ("distill-session/SKILL.md", ("- **learn** |", "- **sync** |")),
    ("vault-query/SKILL.md", ("- **query** |",)),
    ("vault-lint/SKILL.md", ("- **lint** |",)),
    ("wikiskill/SKILL.md", ("- **evolve** |",)),
)


def _iter_instruction_docs(repo_root: Path) -> list[Path]:
    docs: list[Path] = []
    for skills_dir in (repo_root / "skills", repo_root / ".agents" / "skills"):
        if skills_dir.is_dir():
            docs.extend(sorted(skills_dir.glob("*/SKILL.md")))
            for extra in (
                skills_dir / "ingest" / "references" / "compiler_protocol.md",
                skills_dir / "knowledge-compiler" / "references" / "compiler_protocol.md",
            ):
                if extra.is_file():
                    docs.append(extra)
    for rel in (
        "rules/AGENTS.md",
        ".agents/rules/AGENTS.md",
        "docs/compiler_protocol.md",
        "STABILITY.md",
    ):
        candidate = repo_root / rel
        if candidate.is_file():
            docs.append(candidate)
    workflows_dir = repo_root / ".agents" / "workflows"
    if workflows_dir.is_dir():
        docs.extend(sorted(workflows_dir.glob("*.md")))
    return docs


class TestSkillLogFormatConformance(unittest.TestCase):
    """Ensure skills, rules, workflows, and templates emit OKF v0.3 newest-first log.md."""

    def test_no_append_to_log_md_or_unqualified_legacy_headings(self) -> None:
        docs = _iter_instruction_docs(REPO_ROOT)
        self.assertTrue(docs, "Expected at least one skill/protocol doc to inspect.")
        for doc_path in docs:
            rel = doc_path.relative_to(REPO_ROOT).as_posix()
            text = doc_path.read_text(encoding="utf-8")
            self.assertIsNone(
                _APPEND_LOG_RE.search(text),
                msg=f"{rel} must instruct prepending newest-first, not appending to log.md",
            )
            if rel.endswith(_QUALIFIED_V02_FALLBACK_SUFFIXES):
                self.assertIn("## YYYY-MM-DD", text, msg=rel)
                for match in _LEGACY_HEADING_RE.finditer(text):
                    window = text[max(0, match.start() - 120) : match.end() + 120]
                    self.assertRegex(
                        window,
                        _V02_QUALIFIER_RE,
                        msg=f"{rel} legacy heading reference must qualify v0.2 only",
                    )
            else:
                self.assertNotIn("## [YYYY-MM-DD]", text, msg=rel)

    def test_log_writing_skills_specify_v03_heading_and_op_bullets(self) -> None:
        skill_roots = [REPO_ROOT / "skills"]
        if (REPO_ROOT / ".agents" / "skills").is_dir():
            skill_roots.append(REPO_ROOT / ".agents" / "skills")
        for s_root in skill_roots:
            for rel_doc, expected_bullets in _LOG_WRITING_SKILLS:
                doc_path = s_root / rel_doc
                self.assertTrue(doc_path.is_file(), msg=f"Missing {doc_path}")
                text = doc_path.read_text(encoding="utf-8")
                self.assertIn("## YYYY-MM-DD", text, msg=str(doc_path))
                for bullet in expected_bullets:
                    self.assertIn(bullet, text, msg=str(doc_path))

    def test_log_templates_are_frontmatter_free_v03(self) -> None:
        for rel in (
            "templates/log.md",
            ".agents/skills/knowledge-compiler/assets/sample_vault_template/log.md",
        ):
            tpl_path = REPO_ROOT / rel
            if not tpl_path.is_file():
                continue
            text = tpl_path.read_text(encoding="utf-8")
            self.assertFalse(
                text.lstrip().startswith("---"),
                msg=f"{rel} must not contain YAML frontmatter (OKF v0.3 §9)",
            )
            self.assertRegex(text, r"(?m)^## \d{4}-\d{2}-\d{2}$", msg=rel)
            self.assertNotRegex(text, r"(?m)^## \[\d{4}-\d{2}-\d{2}\]", msg=rel)

    def test_prepended_v03_entry_passes_strict_lint_while_appended_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kc_skill_log_") as tmp:
            vault_root = Path(tmp) / "vault"
            init_vault.init_vault(vault_root, quiet=True)
            log_path = vault_root / "log.md"
            baseline_log = textwrap.dedent("""\
                # Vault Activity Log

                ## 2026-11-17

                - **init** | Scaffolded synthetic OKF v0.3 vault.
                """)
            log_path.write_text(baseline_log, encoding="utf-8")

            # Appending a newer legacy heading at EOF breaks vault_lint --strict.
            log_path.write_text(
                baseline_log
                + "\n## [2026-12-16] ingest | Example Source\n"
                + "- Compiled synthetic source.\n",
                encoding="utf-8",
            )
            bad_report = vault_lint.run_vault_lint(
                vault_root, auto_fix=False, as_json=True, strict=True
            )
            self.assertFalse(bad_report["strict_passed"])
            bad_rules = {
                issue["rule"] for issue in bad_report["workspace_profile_warnings"]
            }
            self.assertIn("okf_log_date_order", bad_rules)

            # Prepending a canonical OKF v0.3 newest-first entry passes strictly.
            updated_log = okf.prepend_log_entry(
                baseline_log,
                ["- **ingest** | Example Source: Compiled synthetic source."],
                day_str="2026-12-16",
            )
            log_path.write_text(updated_log, encoding="utf-8")
            good_report = vault_lint.run_vault_lint(
                vault_root, auto_fix=False, as_json=True, strict=True
            )
            self.assertTrue(good_report["strict_passed"])
            self.assertEqual(good_report["workspace_profile_warnings"], [])


if __name__ == "__main__":
    unittest.main()
