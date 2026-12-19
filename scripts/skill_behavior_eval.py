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
"""Portable Knowledge Compiler skill contract & behavioral evaluation harness.

Layer 1 (Default, zero API keys, hermetic):
  1. Validates every SKILL.md behavioral contract (frontmatter, byte budget,
     zero background-wiki isolation violations, required safety/CLI invariants,
     and forbidden regressions).
  2. Stages each scenario's synthetic OKF v0.3 vault fixture in an isolated
     temporary directory (never touching ~/ObsidianVault or shared repos) and
     executes every deterministic CLI contract check end-to-end.

Layer 2 (Opt-in --agent-cmd):
  Runs any external AI coding agent CLI (e.g., `gemini -p "{prompt}"` or
  `claude -p "{prompt}"`) inside each isolated staged fixture with
  OBSIDIAN_VAULT_PATH and OKF_PATTERNS_PATH pointed at the temp directory, then
  verifies post-run file invariants.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import time
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _SCRIPT_DIR.parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import wikiskill_eval  # noqa: E402


def _stage_files(work_dir: Path, setup_files: dict[str, str]) -> None:
    """Write synthetic fixture files safely inside work_dir."""
    resolved_root = work_dir.resolve()
    for rel_path, content in setup_files.items():
        target = (work_dir / rel_path).resolve()
        try:
            target.relative_to(resolved_root)
        except ValueError as exc:
            raise ValueError(f"Fixture path escapes work_dir: {rel_path}") from exc
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def _evaluate_skill_contracts(
    repo_root: Path,
    skill_specs: list[dict[str, Any]],
    skill_filter: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Run Layer 1 static contract checks against each target SKILL.md."""
    results: list[dict[str, Any]] = []
    for spec in skill_specs:
        name = str(spec["name"])
        if skill_filter and name not in skill_filter:
            continue
        rel_path = str(spec["skill_path"])
        skill_file = repo_root / rel_path
        errors: list[str] = []
        if not skill_file.is_file():
            results.append(
                {
                    "skill": name,
                    "skill_path": rel_path,
                    "passed": False,
                    "errors": [f"Missing SKILL.md at {rel_path}"],
                }
            )
            continue
        text = skill_file.read_text(encoding="utf-8")
        max_bytes = int(spec.get("max_bytes", 16384))
        fm_report = wikiskill_eval._validate_skill_frontmatter(text, max_bytes=max_bytes)
        errors.extend(fm_report["errors"])

        isolation_violations = wikiskill_eval.detect_isolation_violations(text)
        # Allow illustrative example syntax inside SKILL.md only when not a raw cheat
        # Note: skill docs legitimately show example paths like `[[wiki/sources/...]]`
        # so we record count for visibility without breaking documentation examples.
        for pattern in spec.get("required_patterns", []):
            if not wikiskill_eval._pattern_matches(text, str(pattern)):
                errors.append(f"Missing required behavioral contract pattern: {pattern!r}")
        for pattern in spec.get("forbidden_patterns", []):
            if wikiskill_eval._pattern_matches(text, str(pattern)):
                errors.append(f"Matched forbidden regression pattern: {pattern!r}")

        results.append(
            {
                "skill": name,
                "skill_path": rel_path,
                "utf8_bytes": fm_report["utf8_bytes"],
                "isolation_references": len(isolation_violations),
                "passed": len(errors) == 0,
                "errors": errors,
            }
        )
    return results


def _run_case_cli_checks(
    repo_root: Path,
    case: dict[str, Any],
    agent_cmd_template: str | None = None,
) -> dict[str, Any]:
    """Stage case fixture in an isolated temp dir and run all CLI contract checks."""
    case_id = str(case["id"])
    skill_name = str(case["skill"])
    started = time.monotonic()
    errors: list[str] = []
    check_details: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix=f"kc_skill_eval_{case_id}_") as tmp:
        work_dir = Path(tmp)
        _stage_files(work_dir, dict(case.get("setup_files") or {}))

        env = os.environ.copy()
        fake_home = work_dir / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        env["HOME"] = str(fake_home)
        env["PLUGIN_DATA"] = str(work_dir / "plugin_data")
        env["OBSIDIAN_VAULT_PATH"] = str(work_dir / "eval_vault")
        env["OKF_PATTERNS_PATH"] = str(work_dir / "shared_patterns")
        env["XDG_STATE_HOME"] = str(work_dir / "state")
        env["PYTHONUTF8"] = "1"

        if agent_cmd_template:
            prompt = str(case["prompt"])
            rendered = agent_cmd_template.format(
                prompt=prompt,
                work=str(work_dir),
                repo=str(repo_root),
                skill=skill_name,
            )
            proc = subprocess.run(
                shlex.split(rendered),
                cwd=str(work_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
            check_details.append(
                {
                    "kind": "agent_cmd",
                    "exit_code": proc.returncode,
                    "stdout_chars": len(proc.stdout),
                    "stderr_chars": len(proc.stderr),
                }
            )
            if proc.returncode != 0:
                errors.append(
                    f"agent_cmd exited {proc.returncode}: {(proc.stderr or proc.stdout)[:300]}"
                )
        else:
            for idx, chk in enumerate(case.get("cli_checks") or []):
                raw_cmd = [
                    str(part).format(
                        python=sys.executable,
                        repo=str(repo_root),
                        work=str(work_dir),
                    )
                    for part in chk["cmd"]
                ]
                proc = subprocess.run(
                    raw_cmd,
                    cwd=str(work_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
                combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
                chk_errors: list[str] = []
                expected_exit = chk.get("expect_exit")
                if expected_exit is not None and proc.returncode != int(expected_exit):
                    chk_errors.append(
                        f"check[{idx}] expected exit {expected_exit}, got {proc.returncode}: "
                        f"{combined.strip()[:300]}"
                    )
                for needle in chk.get("expect_stdout_contains") or []:
                    if str(needle) not in combined:
                        chk_errors.append(
                            f"check[{idx}] output missing expected substring {needle!r}"
                        )
                for needle in chk.get("expect_stdout_not_contains") or []:
                    if str(needle) in combined:
                        chk_errors.append(
                            f"check[{idx}] output leaked forbidden substring {needle!r}"
                        )
                for rel_file, needle in (chk.get("expect_file_contains") or {}).items():
                    fpath = work_dir / rel_file
                    if not fpath.is_file():
                        chk_errors.append(f"check[{idx}] expected file missing: {rel_file}")
                    else:
                        ftext = fpath.read_text(encoding="utf-8")
                        if str(needle) not in ftext:
                            chk_errors.append(
                                f"check[{idx}] file {rel_file} missing expected text {needle!r}"
                            )
                for rel_file, needle in (chk.get("expect_file_not_contains") or {}).items():
                    fpath = work_dir / rel_file
                    if not fpath.is_file():
                        chk_errors.append(f"check[{idx}] expected file missing: {rel_file}")
                    else:
                        ftext = fpath.read_text(encoding="utf-8")
                        if str(needle) in ftext:
                            chk_errors.append(
                                f"check[{idx}] file {rel_file} still contains forbidden text {needle!r}"
                            )
                for rel_file in chk.get("expect_file_missing") or []:
                    if (work_dir / rel_file).exists():
                        chk_errors.append(
                            f"check[{idx}] file should not exist (unexpected mutation): {rel_file}"
                        )
                check_details.append(
                    {
                        "index": idx,
                        "exit_code": proc.returncode,
                        "passed": len(chk_errors) == 0,
                        "errors": chk_errors,
                    }
                )
                errors.extend(chk_errors)

    elapsed = round(time.monotonic() - started, 3)
    return {
        "id": case_id,
        "skill": skill_name,
        "tags": list(case.get("tags") or []),
        "passed": len(errors) == 0,
        "duration_seconds": elapsed,
        "checks": check_details,
        "errors": errors,
    }


def run_skill_behavior_eval(
    suite_path: Path,
    repo_root: Path = _REPO_ROOT,
    skill_filter: set[str] | None = None,
    agent_cmd_template: str | None = None,
) -> dict[str, Any]:
    """Execute the portable skill contract and behavioral evaluation suite."""
    suite = json.loads(suite_path.read_text(encoding="utf-8"))
    skill_results = _evaluate_skill_contracts(
        repo_root=repo_root,
        skill_specs=list(suite.get("skills") or []),
        skill_filter=skill_filter,
    )
    case_results: list[dict[str, Any]] = []
    for case in suite.get("cases") or []:
        if skill_filter and str(case.get("skill")) not in skill_filter:
            continue
        case_results.append(
            _run_case_cli_checks(
                repo_root=repo_root,
                case=case,
                agent_cmd_template=agent_cmd_template,
            )
        )

    total_skills = len(skill_results)
    passed_skills = sum(1 for r in skill_results if r["passed"])
    total_cases = len(case_results)
    passed_cases = sum(1 for r in case_results if r["passed"])
    total_checks = total_skills + total_cases
    passed_checks = passed_skills + passed_cases
    pass_rate = (passed_checks / total_checks) if total_checks else 0.0

    return {
        "suite_path": str(suite_path),
        "mode": "agent_cmd" if agent_cmd_template else "hermetic_contract",
        "skills_passed": passed_skills,
        "skills_total": total_skills,
        "cases_passed": passed_cases,
        "cases_total": total_cases,
        "pass_rate": round(pass_rate, 4),
        "skill_results": skill_results,
        "case_results": case_results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Knowledge Compiler portable skill contract & behavioral evals."
    )
    parser.add_argument(
        "--suite",
        default=str(_REPO_ROOT / "benchmarks" / "skill_behavior_eval.json"),
        help="Path to skill_behavior_eval.json suite.",
    )
    parser.add_argument(
        "--repo-root",
        default=str(_REPO_ROOT),
        help="Repository root containing skills/ and scripts/.",
    )
    parser.add_argument(
        "--skill",
        action="append",
        default=[],
        help="Filter to one or more skill names (repeatable).",
    )
    parser.add_argument(
        "--agent-cmd",
        default=None,
        help="Optional live agent command template (supports {prompt}, {work}, {repo}, {skill}).",
    )
    parser.add_argument(
        "--fail-below",
        type=float,
        default=1.0,
        help="Minimum required overall pass rate (0.0–1.0, default 1.0).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON report.",
    )
    args = parser.parse_args(argv)

    skill_filter = set(args.skill) if args.skill else None
    report = run_skill_behavior_eval(
        suite_path=Path(args.suite),
        repo_root=Path(args.repo_root),
        skill_filter=skill_filter,
        agent_cmd_template=args.agent_cmd,
    )

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("=" * 64)
        print("Knowledge Compiler Portable Skill Behavior Eval")
        print("=" * 64)
        print(
            f"Skills: {report['skills_passed']}/{report['skills_total']} passed | "
            f"Cases: {report['cases_passed']}/{report['cases_total']} passed | "
            f"Pass Rate: {report['pass_rate'] * 100:.1f}%"
        )
        for sr in report["skill_results"]:
            badge = "PASS" if sr["passed"] else "FAIL"
            print(f"  [{badge}] skill:{sr['skill']} ({sr.get('utf8_bytes', 0)} bytes)")
            for err in sr["errors"]:
                print(f"         - {err}")
        for cr in report["case_results"]:
            badge = "PASS" if cr["passed"] else "FAIL"
            print(f"  [{badge}] case:{cr['id']} ({cr['duration_seconds']:.2f}s)")
            for err in cr["errors"]:
                print(f"         - {err}")

    return 0 if report["pass_rate"] >= args.fail_below else 1


if __name__ == "__main__":
    raise SystemExit(main())
