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

import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import skill_behavior_eval  # noqa: E402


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
        self.assertGreaterEqual(report["cases_total"], 8)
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


if __name__ == "__main__":
    unittest.main()
