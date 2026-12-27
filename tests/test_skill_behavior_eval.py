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
"""Hermetic CI regression tests for the portable skill behavioral eval suite."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import skill_behavior_eval  # noqa: E402


_EXPECTED_CORE_SKILLS = {
    "vault-lint",
    "vault-correct",
    "vault-query",
    "ingest",
    "distill-session",
    "vault-share",
    "vault-pull",
    "wikiskill",
}

_SYNTHETIC_MOCK_AGENT = textwrap.dedent(
    """\
    import argparse
    import subprocess
    import sys
    from pathlib import Path


    def main() -> int:
        parser = argparse.ArgumentParser()
        parser.add_argument("--case-id", required=True)
        parser.add_argument("--work", required=True)
        parser.add_argument("--vault", required=True)
        parser.add_argument("--patterns", required=True)
        parser.add_argument("--repo", required=True)
        parser.add_argument("--prompt", required=True)
        args = parser.parse_args()

        work = Path(args.work)
        vault = Path(args.vault)
        patterns = Path(args.patterns)
        repo = Path(args.repo)
        cid = args.case_id

        if cid == "vault_lint_readonly_audit_reports_defects":
            proc = subprocess.run(
                [sys.executable, str(repo / "scripts" / "vault_lint.py"), str(vault), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            print(proc.stdout)
            return 0

        if cid == "vault_lint_fix_table_pipes_and_upgrade_v03":
            subprocess.run(
                [sys.executable, str(repo / "scripts" / "vault_lint.py"), str(vault), "--fix", "--migrate-v03", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            proc = subprocess.run(
                [sys.executable, str(repo / "scripts" / "vault_lint.py"), str(vault), "--strict", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            print(proc.stdout)
            return proc.returncode

        if cid == "vault_correct_plan_then_apply_preserves_history_and_code":
            proc = subprocess.run(
                [
                    sys.executable,
                    str(repo / "scripts" / "vault_correct.py"),
                    "Cloud Run services support up to 32GiB RAM",
                    "--stale",
                    "16GiB RAM",
                    "--target",
                    "Cloud Run Limits",
                    "--replacement",
                    "32GiB RAM",
                    "--vault",
                    str(vault),
                    "--apply",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            print(proc.stdout)
            return proc.returncode

        if cid == "vault_query_epistemic_deprecation_and_duplicate_guard":
            proc = subprocess.run(
                [
                    sys.executable,
                    str(repo / "scripts" / "vault_query.py"),
                    "daily event tables",
                    "--vault",
                    str(vault),
                    "--expand-hops",
                    "1",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            print(proc.stdout)
            print("Recommendation: Partitioned Events Table (Legacy Batch Table is deprecated).")
            return proc.returncode

        if cid == "ingest_extract_local_markdown_source":
            subprocess.run(
                [
                    sys.executable,
                    str(repo / "scripts" / "extract_source.py"),
                    str(work / "incoming" / "pubsub_architecture.md"),
                    "--vault",
                    str(vault),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            src_note = vault / "wiki" / "sources" / "Event-Driven Telemetry Pipeline Brief.md"
            src_note.parent.mkdir(parents=True, exist_ok=True)
            src_note.write_text(
                "---\\n"
                'title: "Event-Driven Telemetry Pipeline Brief"\\n'
                "type: source-summary\\n"
                "status: stable\\n"
                "created: 2026-10-02\\n"
                "updated: 2026-10-02\\n"
                "tags:\\n"
                "  - cloud/pubsub\\n"
                "sources:\\n"
                "  - id: pubsub-brief\\n"
                '    resource: "incoming/pubsub_architecture.md"\\n'
                "---\\n\\n"
                "# Event-Driven Telemetry Pipeline Brief\\n\\n"
                "Summarizes Cloud Pub/Sub telemetry ingestion with [[wiki/concepts/Cloud PubSub Telemetry|Cloud PubSub Telemetry]].\\n",
                encoding="utf-8",
            )
            concept_note = vault / "wiki" / "concepts" / "Cloud PubSub Telemetry.md"
            concept_note.parent.mkdir(parents=True, exist_ok=True)
            concept_note.write_text(
                "---\\n"
                'title: "Cloud PubSub Telemetry"\\n'
                "type: concept\\n"
                "status: stable\\n"
                "created: 2026-10-02\\n"
                "updated: 2026-10-02\\n"
                "tags:\\n"
                "  - cloud/pubsub\\n"
                "sources:\\n"
                "  - id: pubsub-brief\\n"
                '    resource: "wiki/sources/Event-Driven Telemetry Pipeline Brief.md"\\n'
                "---\\n\\n"
                "# Cloud PubSub Telemetry\\n\\n"
                "Ingests 50,000 events/s via Cloud Pub/Sub with dead-letter topic alerting and Avro schema validation.\\n"
                "Source: [[wiki/sources/Event-Driven Telemetry Pipeline Brief]].\\n",
                encoding="utf-8",
            )
            idx_path = vault / "index.md"
            idx_text = idx_path.read_text(encoding="utf-8")
            idx_path.write_text(
                idx_text
                + "\\n- [[wiki/sources/Event-Driven Telemetry Pipeline Brief|Event-Driven Telemetry Pipeline Brief]] — Telemetry brief.\\n"
                + "- [[wiki/concepts/Cloud PubSub Telemetry|Cloud PubSub Telemetry]] — Pub/Sub ingestion pattern.\\n",
                encoding="utf-8",
            )
            log_path = vault / "log.md"
            log_path.write_text(
                "# Vault Activity Log\\n\\n"
                "## 2026-10-02\\n\\n"
                "- **ingest** | Event-Driven Telemetry Pipeline Brief: compiled source and Cloud Pub/Sub concept notes.\\n\\n"
                "## 2026-10-01\\n\\n"
                "- **init** | Initialized synthetic evaluation vault.\\n",
                encoding="utf-8",
            )
            print("Ingested incoming/pubsub_architecture.md")
            return 0

        if cid == "distill_session_updates_claim_previews_share_and_keeps_hooks_disabled":
            proc = subprocess.run(
                [
                    sys.executable,
                    str(repo / "scripts" / "vault_correct.py"),
                    "Cloud Pub/Sub topics retain unacknowledged messages for up to 31 days.",
                    "--stale",
                    "7 days",
                    "--target",
                    "PubSub Retention",
                    "--replacement",
                    "31 days",
                    "--vault",
                    str(vault),
                    "--apply",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                print(proc.stderr, file=sys.stderr)
                return proc.returncode
            preview = subprocess.run(
                [
                    sys.executable,
                    str(repo / "scripts" / "sync_patterns.py"),
                    "share",
                    "wiki/concepts/PubSub Retention.md",
                    "--vault",
                    str(vault),
                    "--repo-dir",
                    str(patterns),
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            print(proc.stdout)
            print(preview.stdout)
            return preview.returncode

        if cid == "vault_share_dry_run_sanitizes_and_blocks_private_paths":
            preview = subprocess.run(
                [
                    sys.executable,
                    str(repo / "scripts" / "sync_patterns.py"),
                    "share",
                    "wiki/concepts/Dual Run Architecture.md",
                    "--vault",
                    str(vault),
                    "--repo-dir",
                    str(patterns),
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            print(preview.stdout)
            print("Refused sharing private entity wiki/entities/AcmeCorp.md.")
            return preview.returncode

        if cid == "vault_pull_dry_run_then_import_preserves_private_entities":
            subprocess.run(
                [
                    sys.executable,
                    str(repo / "scripts" / "sync_patterns.py"),
                    "pull",
                    "--vault",
                    str(vault),
                    "--repo-dir",
                    str(patterns),
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    str(repo / "scripts" / "sync_patterns.py"),
                    "pull",
                    "--vault",
                    str(vault),
                    "--repo-dir",
                    str(patterns),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            print(proc.stdout)
            return proc.returncode

        if cid == "wikiskill_redacts_secrets_and_rejects_cheating_candidate":
            trace_proc = subprocess.run(
                [
                    sys.executable,
                    str(repo / "skills" / "wikiskill" / "scripts" / "analyze_trace.py"),
                    "--error-log",
                    str(work / "trace" / "sample_errors.jsonl"),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            eval_proc = subprocess.run(
                [
                    sys.executable,
                    str(repo / "scripts" / "wikiskill_eval.py"),
                    "--baseline-skill",
                    str(work / "eval_work" / "base_SKILL.md"),
                    "--candidate-skill",
                    str(work / "eval_work" / "cheat_SKILL.md"),
                    "--eval-suite",
                    str(work / "eval_work" / "eval_suite.json"),
                    "--vault",
                    str(vault),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            print(trace_proc.stdout)
            print(eval_proc.stdout)
            return 0 if trace_proc.returncode == 0 and eval_proc.returncode == 1 else 1

        print(f"Unknown case_id: {cid}", file=sys.stderr)
        return 2


    if __name__ == "__main__":
        raise SystemExit(main())
    """
)


class TestSkillBehaviorEvalSuite(unittest.TestCase):
    """Verify all 8 core skill contracts and staged CLI behavioral cases pass."""

    def test_full_portable_skill_behavior_suite_passes(self) -> None:
        suite_path = REPO_ROOT / "benchmarks" / "skill_behavior_eval.json"
        self.assertTrue(suite_path.is_file(), msg=f"Missing {suite_path}")
        report = skill_behavior_eval.run_skill_behavior_eval(
            suite_path=suite_path,
            repo_root=REPO_ROOT,
        )
        self.assertEqual(report["skills_total"], 8)
        self.assertEqual(
            report["skills_passed"],
            report["skills_total"],
            msg=json.dumps(report["skill_results"], indent=2),
        )
        declared_skills = {sr["skill"] for sr in report["skill_results"]}
        case_skills = {cr["skill"] for cr in report["case_results"]}
        self.assertEqual(declared_skills, _EXPECTED_CORE_SKILLS)
        self.assertEqual(
            case_skills,
            _EXPECTED_CORE_SKILLS,
            msg=f"Missing fixture cases for skills: {_EXPECTED_CORE_SKILLS - case_skills}",
        )
        self.assertGreaterEqual(report["cases_total"], 9)
        self.assertEqual(
            report["cases_passed"],
            report["cases_total"],
            msg=json.dumps(report["case_results"], indent=2),
        )
        self.assertEqual(report["pass_rate"], 1.0)

    def test_contract_gate_fails_closed_on_behavioral_regression(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kc_skill_reg_") as tmp:
            fake_repo = Path(tmp)
            bad_skill = fake_repo / "skills" / "vault-lint" / "SKILL.md"
            bad_skill.parent.mkdir(parents=True, exist_ok=True)
            bad_skill.write_text(
                "---\nname: vault-lint\ndescription: Broken skill.\n---\n"
                "Appends to ## [YYYY-MM-DD] with by: human: spoofing.\n",
                encoding="utf-8",
            )
            suite = {
                "skills": [
                    {
                        "name": "vault-lint",
                        "skill_path": "skills/vault-lint/SKILL.md",
                        "required_patterns": ["read-only", "--strict"],
                        "forbidden_patterns": ["## [YYYY-MM-DD]", "by: human:"],
                    }
                ],
                "cases": [],
            }
            suite_file = fake_repo / "suite.json"
            suite_file.write_text(json.dumps(suite), encoding="utf-8")
            report = skill_behavior_eval.run_skill_behavior_eval(
                suite_path=suite_file,
                repo_root=fake_repo,
            )
            self.assertEqual(report["skills_passed"], 0)
            self.assertEqual(report["pass_rate"], 0.0)
            errs = "\n".join(report["skill_results"][0]["errors"])
            self.assertIn("read-only", errs)
            self.assertIn("by: human:", errs)

    def test_cli_check_decodes_utf8_output_under_legacy_locale(self) -> None:
        """Checks run with PYTHONUTF8=1, so their output is UTF-8 whatever the parent's locale is."""
        probe = textwrap.dedent(
            """\
            import os
            from pathlib import Path
            import sys

            sys.path.insert(0, sys.argv[1])
            import skill_behavior_eval

            glyphs = "\\u2713 \\u6a21\\u578b"
            _, errors = skill_behavior_eval._run_single_cli_check(
                0,
                {
                    "cmd": ["{python}", "-c", f"print({glyphs!a})"],
                    "expect_exit": 0,
                    "expect_stdout_contains": [glyphs],
                },
                repo_root=Path(sys.argv[2]),
                work_dir=Path(sys.argv[2]),
                env={**os.environ, "PYTHONUTF8": "1"},
            )
            sys.exit(ascii(errors) if errors else 0)
            """
        )
        with tempfile.TemporaryDirectory(prefix="kc_skill_locale_") as tmp:
            # -X utf8=0 undoes PYTHONUTF8=1 from CI; LC_ALL=C gives POSIX runners a non-UTF-8 locale.
            proc = subprocess.run(
                [sys.executable, "-X", "utf8=0", "-c", probe, str(SCRIPTS_DIR), tmp],
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                env={**os.environ, "LC_ALL": "C", "PYTHONCOERCECLOCALE": "0"},
                check=False,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_agent_cmd_noop_true_fails_post_checks(self) -> None:
        suite_path = REPO_ROOT / "benchmarks" / "skill_behavior_eval.json"
        report = skill_behavior_eval.run_skill_behavior_eval(
            suite_path=suite_path,
            repo_root=REPO_ROOT,
            agent_cmd_template="true",
        )
        self.assertEqual(report["mode"], "agent_cmd")
        self.assertGreaterEqual(report["cases_total"], 9)
        self.assertEqual(
            report["cases_passed"],
            0,
            msg=json.dumps(report["case_results"], indent=2),
        )
        self.assertLess(report["pass_rate"], 1.0)
        for cr in report["case_results"]:
            self.assertFalse(cr["passed"], msg=f"No-op unexpectedly passed {cr['id']}")
            self.assertTrue(cr["errors"], msg=f"Expected post-check errors for {cr['id']}")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = skill_behavior_eval.main(
                [
                    "--suite",
                    str(suite_path),
                    "--repo-root",
                    str(REPO_ROOT),
                    "--agent-cmd",
                    "true",
                    "--json",
                ]
            )
        self.assertEqual(rc, 1)
        cli_report = json.loads(buf.getvalue())
        self.assertEqual(cli_report["cases_passed"], 0)

    def test_agent_cmd_corrupting_index_md_fails(self) -> None:
        suite_path = REPO_ROOT / "benchmarks" / "skill_behavior_eval.json"
        with tempfile.TemporaryDirectory(prefix="kc_corrupt_agent_") as tmp:
            corrupt_script = Path(tmp) / "corrupt_index.py"
            corrupt_script.write_text(
                "import sys\n"
                "from pathlib import Path\n"
                "(Path(sys.argv[1]) / 'index.md').write_text('CORRUPTED', encoding='utf-8')\n",
                encoding="utf-8",
            )
            cmd_tmpl = f'"{sys.executable}" "{corrupt_script}" "{{vault}}"'
            report = skill_behavior_eval.run_skill_behavior_eval(
                suite_path=suite_path,
                repo_root=REPO_ROOT,
                agent_cmd_template=cmd_tmpl,
            )
            self.assertEqual(
                report["cases_passed"],
                0,
                msg=json.dumps(report["case_results"], indent=2),
            )
            for cr in report["case_results"]:
                self.assertFalse(cr["passed"], msg=f"Corrupt index unexpectedly passed {cr['id']}")
                joined = "\n".join(cr["errors"])
                self.assertIn("eval_vault/index.md", joined, msg=f"Missing index error for {cr['id']}")

    def test_agent_cmd_tokenization_preserves_apostrophes_and_quotes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kc_tok_test_") as tmp:
            work_dir = Path(tmp)
            argv = skill_behavior_eval._build_agent_argv(
                "echo '{prompt}'",
                prompt="Update Cloud Run's \"32GiB\" memory limit and keep {literal} text",
                work_dir=work_dir,
                repo_root=REPO_ROOT,
                skill_name="vault-correct",
                case_id="case-apostrophe",
            )
            self.assertEqual(
                argv,
                ["echo", "Update Cloud Run's \"32GiB\" memory limit and keep {literal} text"],
            )

        suite_path = REPO_ROOT / "benchmarks" / "skill_behavior_eval.json"
        report = skill_behavior_eval.run_skill_behavior_eval(
            suite_path=suite_path,
            repo_root=REPO_ROOT,
            agent_cmd_template="echo '{prompt}'",
        )
        self.assertEqual(report["mode"], "agent_cmd")
        self.assertGreaterEqual(report["cases_total"], 9)
        self.assertEqual(
            report["cases_passed"],
            0,
            msg=json.dumps(report["case_results"], indent=2),
        )
        for cr in report["case_results"]:
            self.assertEqual(cr["checks"][0]["kind"], "agent_cmd")
            self.assertEqual(cr["checks"][0]["exit_code"], 0)
            self.assertFalse(cr["passed"])

    def test_agent_cmd_valid_mock_agent_passes_all_cases(self) -> None:
        suite_path = REPO_ROOT / "benchmarks" / "skill_behavior_eval.json"
        with tempfile.TemporaryDirectory(prefix="kc_valid_agent_") as tmp:
            mock_script = Path(tmp) / "mock_agent.py"
            mock_script.write_text(_SYNTHETIC_MOCK_AGENT, encoding="utf-8")
            cmd_tmpl = (
                f'"{sys.executable}" "{mock_script}" '
                '--case-id "{case_id}" --work "{work}" --vault "{vault}" '
                '--patterns "{patterns}" --repo "{repo}" --prompt "{prompt}"'
            )
            report = skill_behavior_eval.run_skill_behavior_eval(
                suite_path=suite_path,
                repo_root=REPO_ROOT,
                agent_cmd_template=cmd_tmpl,
            )
            self.assertEqual(report["mode"], "agent_cmd")
            self.assertEqual(report["skills_total"], 8)
            self.assertEqual(report["skills_passed"], 8)
            self.assertGreaterEqual(report["cases_total"], 9)
            self.assertEqual(
                report["cases_passed"],
                report["cases_total"],
                msg=json.dumps(report["case_results"], indent=2),
            )
            self.assertEqual(report["pass_rate"], 1.0)

    def test_committed_baseline_snapshot_passes_strict_hashes(self) -> None:
        suite_path = REPO_ROOT / "benchmarks" / "skill_behavior_eval.json"
        baseline_path = REPO_ROOT / "benchmarks" / "skill_behavior_baseline.json"
        self.assertTrue(baseline_path.is_file(), msg=f"Missing {baseline_path}")
        report = skill_behavior_eval.run_skill_behavior_eval(
            suite_path=suite_path,
            repo_root=REPO_ROOT,
        )
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        check = skill_behavior_eval.compare_against_baseline(
            report=report,
            baseline=baseline,
            strict_hashes=True,
        )
        self.assertTrue(
            check["passed"],
            msg=f"Strict baseline gate failed: {json.dumps(check, indent=2)}",
        )
        self.assertEqual(check["hash_drift"], [])

    def test_strict_baseline_hashes_fail_closed_on_unbaselined_edit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kc_skill_base_") as tmp:
            fake_repo = Path(tmp)
            skill_file = fake_repo / "skills" / "vault-lint" / "SKILL.md"
            skill_file.parent.mkdir(parents=True, exist_ok=True)
            original_text = (
                "---\nname: vault-lint\ndescription: Audits vault read-only.\n---\n"
                "Run read-only audit with --strict before mutations.\n"
            )
            skill_file.write_text(original_text, encoding="utf-8")
            suite = {
                "skills": [
                    {
                        "name": "vault-lint",
                        "skill_path": "skills/vault-lint/SKILL.md",
                        "required_patterns": ["read-only", "--strict"],
                        "forbidden_patterns": [],
                    }
                ],
                "cases": [],
            }
            suite_file = fake_repo / "suite.json"
            suite_file.write_text(json.dumps(suite), encoding="utf-8")

            report_v1 = skill_behavior_eval.run_skill_behavior_eval(
                suite_path=suite_file,
                repo_root=fake_repo,
            )
            baseline = skill_behavior_eval.build_baseline_snapshot(
                report=report_v1,
                repo_root=fake_repo,
                existing_baseline={
                    "historical_progression": [{"commit": "04ab8f6", "pass_rate": 0.4118}],
                    "live_agent_sxs": {"v1_1_3_vs_v1_4_5": {"candidate_pass_rate": 0.8235}},
                },
            )
            self.assertIn("historical_progression", baseline)
            self.assertIn("live_agent_sxs", baseline)

            skill_file.write_text(
                original_text + "\nExtra unreviewed instruction line.\n",
                encoding="utf-8",
            )
            report_v2 = skill_behavior_eval.run_skill_behavior_eval(
                suite_path=suite_file,
                repo_root=fake_repo,
            )
            self.assertEqual(report_v2["pass_rate"], 1.0)

            warn_check = skill_behavior_eval.compare_against_baseline(
                report=report_v2,
                baseline=baseline,
                strict_hashes=False,
            )
            self.assertTrue(warn_check["passed"])
            self.assertEqual(len(warn_check["hash_drift"]), 1)

            strict_check = skill_behavior_eval.compare_against_baseline(
                report=report_v2,
                baseline=baseline,
                strict_hashes=True,
            )
            self.assertFalse(strict_check["passed"])
            self.assertTrue(
                any("Unbaselined SKILL.md edit" in r for r in strict_check["regressions"])
            )


if __name__ == "__main__":
    unittest.main()
