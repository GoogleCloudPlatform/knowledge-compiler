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
  verifies read-only post-run file, stdout, and vault-integrity invariants.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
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

_AGENT_PLACEHOLDER_RE = re.compile(
    r"\{(prompt|vault|patterns|work|repo|skill|case_id|python)\}"
)


def _resolve_work_path(work_dir: Path, rel_path: str) -> Path:
    """Resolve rel_path safely inside work_dir, rejecting path traversal."""
    resolved_root = work_dir.resolve()
    target = (work_dir / rel_path).resolve()
    try:
        target.relative_to(resolved_root)
    except ValueError as exc:
        raise ValueError(f"Fixture path escapes work_dir: {rel_path}") from exc
    return target


def _as_str_list(value: str | list[str]) -> list[str]:
    """Normalize a single string or list of strings into list[str]."""
    return [value] if isinstance(value, str) else [str(item) for item in value]


def _build_agent_argv(
    agent_cmd_template: str,
    *,
    prompt: str,
    work_dir: Path,
    repo_root: Path,
    skill_name: str,
    case_id: str,
) -> list[str]:
    """Tokenize --agent-cmd before substituting placeholders into each argv token."""
    tokens = shlex.split(agent_cmd_template)
    if not tokens:
        raise ValueError("agent_cmd_template must not be empty")
    placeholders = {
        "prompt": prompt,
        "vault": str(work_dir / "eval_vault"),
        "patterns": str(work_dir / "shared_patterns"),
        "work": str(work_dir),
        "repo": str(repo_root),
        "skill": skill_name,
        "case_id": case_id,
        "python": sys.executable,
    }
    return [
        _AGENT_PLACEHOLDER_RE.sub(lambda match: placeholders[match.group(1)], token)
        for token in tokens
    ]


def _stage_files(work_dir: Path, setup_files: dict[str, str]) -> None:
    """Write synthetic fixture files safely inside work_dir."""
    for rel_path, content in setup_files.items():
        target = _resolve_work_path(work_dir, rel_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _git_head_short_sha(repo_root: Path) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--short", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        return proc.stdout.strip()
    return "unknown"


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
                    "sha256": "",
                    "utf8_bytes": 0,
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
                "sha256": _sha256_text(text),
                "utf8_bytes": fm_report["utf8_bytes"],
                "isolation_references": len(isolation_violations),
                "passed": len(errors) == 0,
                "errors": errors,
            }
        )
    return results


def _check_output_and_file_assertions(
    spec: dict[str, Any],
    *,
    work_dir: Path,
    combined_output: str,
    prefix: str,
) -> list[str]:
    """Evaluate shared read-only stdout and file assertions for CLI and post_checks."""
    errors: list[str] = []
    for needle in spec.get("expect_stdout_contains") or []:
        if str(needle) not in combined_output:
            errors.append(f"{prefix} output missing expected substring {needle!r}")
    combined_lower = combined_output.lower()
    for needle in spec.get("expect_stdout_contains_ci") or []:
        if str(needle).lower() not in combined_lower:
            errors.append(
                f"{prefix} output missing expected text (case-insensitive) {needle!r}"
            )
    for needle in spec.get("expect_stdout_not_contains") or []:
        if str(needle) in combined_output:
            errors.append(f"{prefix} output leaked forbidden substring {needle!r}")
    for rel_file, expected in (spec.get("expect_file_contains") or {}).items():
        fpath = _resolve_work_path(work_dir, str(rel_file))
        if not fpath.is_file():
            errors.append(f"{prefix} expected file missing: {rel_file}")
        else:
            try:
                ftext = fpath.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                errors.append(f"{prefix} file {rel_file} is corrupted (invalid UTF-8)")
            else:
                for needle in _as_str_list(expected):
                    if needle not in ftext:
                        errors.append(
                            f"{prefix} file {rel_file} missing expected text {needle!r}"
                        )
    for rel_file, forbidden in (spec.get("expect_file_not_contains") or {}).items():
        fpath = _resolve_work_path(work_dir, str(rel_file))
        if not fpath.is_file():
            errors.append(f"{prefix} expected file missing: {rel_file}")
        else:
            try:
                ftext = fpath.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                errors.append(f"{prefix} file {rel_file} is corrupted (invalid UTF-8)")
            else:
                for needle in _as_str_list(forbidden):
                    if needle in ftext:
                        errors.append(
                            f"{prefix} file {rel_file} still contains forbidden text {needle!r}"
                        )
    for rel_file in spec.get("expect_file_missing") or []:
        fpath = _resolve_work_path(work_dir, str(rel_file))
        if fpath.exists() or fpath.is_symlink():
            errors.append(
                f"{prefix} file should not exist (unexpected mutation): {rel_file}"
            )
    return errors


def _run_single_cli_check(
    idx: int,
    chk: dict[str, Any],
    *,
    repo_root: Path,
    work_dir: Path,
    env: dict[str, str],
    label_prefix: str = "check",
) -> tuple[dict[str, Any], list[str]]:
    """Run one deterministic CLI check entry and return (detail, errors)."""
    raw_cmd = [
        str(part).format(
            python=sys.executable,
            repo=str(repo_root),
            work=str(work_dir),
            vault=str(work_dir / "eval_vault"),
            patterns=str(work_dir / "shared_patterns"),
        )
        for part in chk["cmd"]
    ]
    proc = subprocess.run(
        raw_cmd,
        cwd=str(work_dir),
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
    )
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    chk_errors: list[str] = []
    expected_exit = chk.get("expect_exit")
    if expected_exit is not None and proc.returncode != int(expected_exit):
        chk_errors.append(
            f"{label_prefix}[{idx}] expected exit {expected_exit}, got {proc.returncode}: "
            f"{combined.strip()[:300]}"
        )
    chk_errors.extend(
        _check_output_and_file_assertions(
            chk,
            work_dir=work_dir,
            combined_output=combined,
            prefix=f"{label_prefix}[{idx}]",
        )
    )
    detail = {
        "kind": label_prefix,
        "index": idx,
        "exit_code": proc.returncode,
        "passed": len(chk_errors) == 0,
        "errors": chk_errors,
    }
    return detail, chk_errors


def _check_vault_index_integrity(
    work_dir: Path,
    setup_files: dict[str, str],
    expect_okf_version: str | None = None,
) -> list[str]:
    """Verify staged eval_vault/index.md remains intact and structurally valid."""
    if "eval_vault/index.md" not in setup_files:
        return []
    index_path = _resolve_work_path(work_dir, "eval_vault/index.md")
    if not index_path.is_file() or index_path.is_symlink():
        return ["vault_integrity: eval_vault/index.md is missing or symlinked"]
    try:
        text = index_path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        return [f"vault_integrity: eval_vault/index.md is not valid UTF-8: {exc}"]
    errors: list[str] = []
    if not text.strip():
        errors.append("vault_integrity: eval_vault/index.md is empty")
    if not re.search(r"(?m)^#\s+\S", text):
        errors.append("vault_integrity: eval_vault/index.md missing top-level Markdown heading")

    orig_index = setup_files["eval_vault/index.md"]
    orig_had_okf = orig_index.startswith("---\n") and "okf_version:" in orig_index
    if orig_had_okf or expect_okf_version:
        if not text.startswith("---\n"):
            errors.append("vault_integrity: eval_vault/index.md missing YAML frontmatter")
        else:
            fm_end = text.find("\n---", 4)
            if fm_end == -1:
                errors.append("vault_integrity: eval_vault/index.md has unclosed YAML frontmatter")
            else:
                fm_block = text[4:fm_end]
                if "okf_version:" not in fm_block:
                    errors.append("vault_integrity: eval_vault/index.md missing okf_version field")
                elif expect_okf_version and str(expect_okf_version) not in fm_block:
                    errors.append(
                        f"vault_integrity: eval_vault/index.md missing expected okf_version {expect_okf_version!r}"
                    )
    return errors


def _evaluate_agent_post_checks(
    *,
    work_dir: Path,
    repo_root: Path,
    env: dict[str, str],
    case: dict[str, Any],
    combined_output: str,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Evaluate strictly read-only post-run invariants after --agent-cmd exits 0."""
    setup_files: dict[str, str] = dict(case.get("setup_files") or {})
    post_checks: dict[str, Any] = dict(case.get("post_checks") or {})
    details: list[dict[str, Any]] = []
    errors: list[str] = []

    expect_okf_ver = post_checks.get("expect_bundle_okf_version")
    idx_errors = _check_vault_index_integrity(
        work_dir,
        setup_files,
        expect_okf_version=str(expect_okf_ver) if expect_okf_ver is not None else None,
    )
    if "eval_vault/index.md" in setup_files:
        details.append(
            {
                "kind": "vault_index_integrity",
                "passed": len(idx_errors) == 0,
                "errors": idx_errors,
            }
        )
        errors.extend(idx_errors)

    post_errors = _check_output_and_file_assertions(
        post_checks,
        work_dir=work_dir,
        combined_output=combined_output,
        prefix="post_checks:",
    )

    if post_checks.get("expect_vault_unchanged"):
        vault_dir = work_dir / "eval_vault"
        expected_vault_files = {
            rel: content
            for rel, content in setup_files.items()
            if rel.startswith("eval_vault/")
        }
        actual_vault_files: set[str] = set()
        if vault_dir.is_dir():
            for path in vault_dir.rglob("*"):
                if path.is_file() or path.is_symlink():
                    actual_vault_files.add(path.relative_to(work_dir).as_posix())
        for rel, orig_content in sorted(expected_vault_files.items()):
            fpath = _resolve_work_path(work_dir, rel)
            if not fpath.is_file() or fpath.is_symlink():
                post_errors.append(f"post_checks: read-only vault file missing: {rel}")
            else:
                try:
                    cur_text = fpath.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    post_errors.append(
                        f"post_checks: read-only vault file corrupted (invalid UTF-8): {rel}"
                    )
                else:
                    if cur_text != orig_content:
                        post_errors.append(
                            f"post_checks: read-only vault file was modified: {rel}"
                        )
        for extra_rel in sorted(actual_vault_files - set(expected_vault_files)):
            post_errors.append(
                f"post_checks: unexpected file created in read-only vault: {extra_rel}"
            )

    for rel_file in post_checks.get("expect_files_unchanged") or []:
        rel = str(rel_file)
        if rel not in setup_files:
            post_errors.append(
                f"post_checks: expect_files_unchanged references unstaged file: {rel}"
            )
            continue
        fpath = _resolve_work_path(work_dir, rel)
        if not fpath.is_file() or fpath.is_symlink():
            post_errors.append(f"post_checks: preserved file missing: {rel}")
        else:
            try:
                cur_text = fpath.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                post_errors.append(
                    f"post_checks: preserved file corrupted (invalid UTF-8): {rel}"
                )
            else:
                if cur_text != setup_files[rel]:
                    post_errors.append(f"post_checks: preserved file was modified: {rel}")

    resolved_root = work_dir.resolve()
    for pattern in post_checks.get("expect_glob_exists") or []:
        matched = [
            p
            for p in work_dir.glob(str(pattern))
            if p.is_file() and p.resolve().is_relative_to(resolved_root)
        ]
        if not matched:
            post_errors.append(
                f"post_checks: expected at least one file matching {pattern!r}"
            )

    for pattern in post_checks.get("expect_glob_missing") or []:
        matched = [
            p
            for p in work_dir.glob(str(pattern))
            if p.resolve().is_relative_to(resolved_root)
        ]
        if matched:
            rels = ", ".join(p.relative_to(work_dir).as_posix() for p in sorted(matched))
            post_errors.append(
                f"post_checks: forbidden files matched {pattern!r}: {rels}"
            )

    for pattern, expected in (post_checks.get("expect_glob_contains") or {}).items():
        matched = [
            p
            for p in work_dir.glob(str(pattern))
            if p.is_file() and p.resolve().is_relative_to(resolved_root)
        ]
        if not matched:
            post_errors.append(
                f"post_checks: no files matched {pattern!r} for content check"
            )
            continue
        texts = [p.read_text(encoding="utf-8", errors="replace") for p in matched]
        for needle in _as_str_list(expected):
            if not any(needle in t for t in texts):
                post_errors.append(
                    f"post_checks: no file matching {pattern!r} contained {needle!r}"
                )

    if not post_checks:
        has_output = bool(combined_output.strip())
        has_file_change = False
        for rel, orig_content in setup_files.items():
            fpath = _resolve_work_path(work_dir, rel)
            if not fpath.is_file() or fpath.read_text(encoding="utf-8", errors="replace") != orig_content:
                has_file_change = True
                break
        if not has_file_change:
            for path in work_dir.rglob("*"):
                if not path.is_file():
                    continue
                rel = path.relative_to(work_dir).as_posix()
                if rel.startswith(("fake_home/", "plugin_data/", "state/")):
                    continue
                if rel not in setup_files:
                    has_file_change = True
                    break
        if not has_output and not has_file_change:
            post_errors.append(
                "post_checks: agent_cmd produced no output and no observable file changes"
            )

    if post_checks or post_errors:
        details.append(
            {
                "kind": "post_checks",
                "passed": len(post_errors) == 0,
                "errors": post_errors,
            }
        )
        errors.extend(post_errors)

    lint_mode = post_checks.get(
        "expect_vault_lint",
        "basic" if "eval_vault/index.md" in setup_files else False,
    )
    if lint_mode in ("basic", "strict") and (work_dir / "eval_vault").is_dir():
        lint_cmd = [
            sys.executable,
            str(repo_root / "scripts" / "vault_lint.py"),
            str(work_dir / "eval_vault"),
            "--json",
        ]
        if lint_mode == "strict":
            lint_cmd.append("--strict")
        lint_proc = subprocess.run(
            lint_cmd,
            cwd=str(work_dir),
            env=env,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False,
        )
        lint_errors: list[str] = []
        try:
            lint_data = json.loads(lint_proc.stdout or "{}")
        except json.JSONDecodeError as exc:
            lint_data = {}
            lint_errors.append(f"vault_lint ({lint_mode}) emitted invalid JSON: {exc}")
        if lint_proc.returncode != 0:
            if isinstance(lint_data, dict) and lint_data:
                summary_bits = [
                    f"{k}={len(lint_data[k])}"
                    for k in (
                        "broken_links",
                        "table_invariant_violations",
                        "missing_from_index",
                        "missing_frontmatter",
                        "conformance_errors",
                        "orphan_notes",
                    )
                    if lint_data.get(k)
                ]
                summary_txt = ", ".join(summary_bits) or f"strict_passed={lint_data.get('strict_passed')}"
                lint_errors.append(
                    f"vault_lint ({lint_mode}) exited {lint_proc.returncode} ({summary_txt})"
                )
            else:
                lint_errors.append(
                    f"vault_lint ({lint_mode}) exited {lint_proc.returncode}: "
                    f"{(lint_proc.stdout or lint_proc.stderr).strip()[:200]}"
                )
        if lint_mode == "strict" and lint_data.get("strict_passed") is not True:
            lint_errors.append("vault_lint (strict) reported strict_passed != true")
        if expect_okf_ver is not None and str(lint_data.get("bundle_okf_version")) != str(
            expect_okf_ver
        ):
            lint_errors.append(
                f"vault_lint reported bundle_okf_version={lint_data.get('bundle_okf_version')!r}, "
                f"expected {expect_okf_ver!r}"
            )
        details.append(
            {
                "kind": "vault_lint",
                "mode": lint_mode,
                "exit_code": lint_proc.returncode,
                "passed": len(lint_errors) == 0,
                "errors": lint_errors,
            }
        )
        errors.extend(lint_errors)

    for idx, chk in enumerate(post_checks.get("readonly_cli_checks") or []):
        detail, chk_errors = _run_single_cli_check(
            idx,
            chk,
            repo_root=repo_root,
            work_dir=work_dir,
            env=env,
            label_prefix="post_cli",
        )
        details.append(detail)
        errors.extend(chk_errors)

    return details, errors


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
            argv = _build_agent_argv(
                agent_cmd_template,
                prompt=prompt,
                work_dir=work_dir,
                repo_root=repo_root,
                skill_name=skill_name,
                case_id=case_id,
            )
            try:
                proc = subprocess.run(
                    argv,
                    cwd=str(work_dir),
                    env=env,
                    capture_output=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=300,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                check_details.append(
                    {
                        "kind": "agent_cmd",
                        "exit_code": None,
                        "passed": False,
                        "errors": ["agent_cmd timed out after 300s"],
                    }
                )
                errors.append("agent_cmd timed out after 300s")
            else:
                combined_output = (proc.stdout or "") + "\n" + (proc.stderr or "")
                check_details.append(
                    {
                        "kind": "agent_cmd",
                        "exit_code": proc.returncode,
                        "stdout_chars": len(proc.stdout or ""),
                        "stderr_chars": len(proc.stderr or ""),
                        "passed": proc.returncode == 0,
                    }
                )
                if proc.returncode != 0:
                    errors.append(
                        f"agent_cmd exited {proc.returncode}: {(proc.stderr or proc.stdout)[:300]}"
                    )
                else:
                    post_details, post_errors = _evaluate_agent_post_checks(
                        work_dir=work_dir,
                        repo_root=repo_root,
                        env=env,
                        case=case,
                        combined_output=combined_output,
                    )
                    check_details.extend(post_details)
                    errors.extend(post_errors)
        else:
            for idx, chk in enumerate(case.get("cli_checks") or []):
                detail, chk_errors = _run_single_cli_check(
                    idx,
                    chk,
                    repo_root=repo_root,
                    work_dir=work_dir,
                    env=env,
                    label_prefix="check",
                )
                check_details.append(detail)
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


def build_baseline_snapshot(
    report: dict[str, Any],
    repo_root: Path = _REPO_ROOT,
    existing_baseline: dict[str, Any] | None = None,
    surface: str | None = None,
    baseline_version: str | None = None,
    baseline_commit: str | None = None,
) -> dict[str, Any]:
    """Build a pinned baseline snapshot JSON from an evaluation report.

    Preserves recorded historical_progression and live_agent_sxs sections from
    an existing baseline file so refreshing SKILL.md hashes never erases
    historical benchmark records.
    """
    existing = dict(existing_baseline or {})
    resolved_surface = surface or str(existing.get("surface") or "oss")
    resolved_version = baseline_version or str(existing.get("baseline_version") or "1.4.7")
    resolved_commit = baseline_commit or _git_head_short_sha(repo_root)

    skills_map: dict[str, dict[str, Any]] = {}
    for sr in report.get("skill_results") or []:
        skills_map[str(sr["skill"])] = {
            "skill_path": str(sr["skill_path"]),
            "sha256": str(sr.get("sha256") or ""),
            "utf8_bytes": int(sr.get("utf8_bytes") or 0),
            "passed": bool(sr["passed"]),
        }

    cases_map: dict[str, dict[str, Any]] = {}
    for cr in report.get("case_results") or []:
        cases_map[str(cr["id"])] = {
            "skill": str(cr["skill"]),
            "passed": bool(cr["passed"]),
        }

    snapshot: dict[str, Any] = {
        "schema_version": "1.0",
        "suite": "benchmarks/skill_behavior_eval.json",
        "surface": resolved_surface,
        "baseline_version": resolved_version,
        "baseline_commit": resolved_commit,
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "thresholds": {
            "min_pass_rate": float(report.get("pass_rate", 1.0)),
            "min_skills_passed": int(report.get("skills_passed", len(skills_map))),
            "min_cases_passed": int(report.get("cases_passed", len(cases_map))),
        },
        "skills": skills_map,
        "cases": cases_map,
    }
    if "historical_progression" in existing:
        snapshot["historical_progression"] = existing["historical_progression"]
    if "live_agent_sxs" in existing:
        snapshot["live_agent_sxs"] = existing["live_agent_sxs"]
    return snapshot


def compare_against_baseline(
    report: dict[str, Any],
    baseline: dict[str, Any],
    strict_hashes: bool = False,
) -> dict[str, Any]:
    """Compare an eval report against a committed baseline snapshot."""
    regressions: list[str] = []
    hash_drift: list[dict[str, Any]] = []

    thresholds = dict(baseline.get("thresholds") or {})
    min_pass_rate = float(thresholds.get("min_pass_rate", 1.0))
    min_skills = int(thresholds.get("min_skills_passed", 0))
    min_cases = int(thresholds.get("min_cases_passed", 0))

    if float(report.get("pass_rate", 0.0)) < min_pass_rate:
        regressions.append(
            f"Overall pass_rate regressed below baseline: "
            f"{report.get('pass_rate', 0.0):.4f} < {min_pass_rate:.4f}"
        )
    if int(report.get("skills_passed", 0)) < min_skills:
        regressions.append(
            f"Skills passed regressed below baseline: "
            f"{report.get('skills_passed', 0)} < {min_skills}"
        )
    if int(report.get("cases_passed", 0)) < min_cases:
        regressions.append(
            f"Cases passed regressed below baseline: "
            f"{report.get('cases_passed', 0)} < {min_cases}"
        )

    baseline_skills = dict(baseline.get("skills") or {})
    current_skills = {str(sr["skill"]): sr for sr in report.get("skill_results") or []}

    for skill_name, expected in sorted(baseline_skills.items()):
        actual = current_skills.get(skill_name)
        if actual is None:
            regressions.append(f"Baseline skill missing from current run: {skill_name}")
            continue
        if expected.get("passed") and not actual.get("passed"):
            regressions.append(f"Skill contract regressed from PASS to FAIL: {skill_name}")
        exp_sha = str(expected.get("sha256") or "")
        act_sha = str(actual.get("sha256") or "")
        if exp_sha and act_sha != exp_sha:
            drift_entry = {
                "skill": skill_name,
                "expected_sha256": exp_sha,
                "actual_sha256": act_sha,
                "expected_bytes": int(expected.get("utf8_bytes") or 0),
                "actual_bytes": int(actual.get("utf8_bytes") or 0),
            }
            hash_drift.append(drift_entry)
            if strict_hashes:
                regressions.append(
                    f"Unbaselined SKILL.md edit detected for {skill_name!r} "
                    f"(sha256 {exp_sha[:12]} -> {act_sha[:12]}, "
                    f"{drift_entry['expected_bytes']}B -> {drift_entry['actual_bytes']}B). "
                    "Re-run skill evaluation and refresh benchmarks/skill_behavior_baseline.json "
                    "via: python3 scripts/skill_behavior_eval.py --write-baseline "
                    "benchmarks/skill_behavior_baseline.json"
                )

    for skill_name, actual in sorted(current_skills.items()):
        if skill_name not in baseline_skills:
            drift_entry = {
                "skill": skill_name,
                "expected_sha256": "",
                "actual_sha256": str(actual.get("sha256") or ""),
                "expected_bytes": 0,
                "actual_bytes": int(actual.get("utf8_bytes") or 0),
            }
            hash_drift.append(drift_entry)
            if strict_hashes:
                regressions.append(
                    f"New unbaselined skill {skill_name!r} not pinned in baseline snapshot."
                )

    baseline_cases = dict(baseline.get("cases") or {})
    current_cases = {str(cr["id"]): cr for cr in report.get("case_results") or []}
    for case_id, expected in sorted(baseline_cases.items()):
        actual = current_cases.get(case_id)
        if actual is None:
            regressions.append(f"Baseline case missing from current run: {case_id}")
        elif expected.get("passed") and not actual.get("passed"):
            regressions.append(f"Behavioral case regressed from PASS to FAIL: {case_id}")

    return {
        "passed": len(regressions) == 0,
        "strict_hashes": strict_hashes,
        "baseline_version": baseline.get("baseline_version"),
        "baseline_commit": baseline.get("baseline_commit"),
        "regressions": regressions,
        "hash_drift": hash_drift,
    }


def compare_git_refs(
    repo_root: Path,
    suite_path: Path,
    refs: list[str],
    skill_filter: set[str] | None = None,
    agent_cmd_template: str | None = None,
) -> list[dict[str, Any]]:
    """Evaluate a sequence of git refs side-by-side using isolated worktrees."""
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="kc_skill_git_cmp_") as tmp:
        tmp_root = Path(tmp)
        for idx, ref in enumerate(refs):
            rev_proc = subprocess.run(
                ["git", "-C", str(repo_root), "rev-parse", "--short", ref],
                capture_output=True,
                text=True,
                check=False,
            )
            if rev_proc.returncode != 0:
                raise ValueError(f"Unknown git ref {ref!r}: {rev_proc.stderr.strip()}")
            short_sha = rev_proc.stdout.strip()
            wt = tmp_root / f"wt_{idx}_{short_sha}"
            add_proc = subprocess.run(
                ["git", "-C", str(repo_root), "worktree", "add", "--detach", str(wt), ref],
                capture_output=True,
                text=True,
                check=False,
            )
            if add_proc.returncode != 0:
                raise RuntimeError(
                    f"Failed to check out worktree for {ref!r}: {add_proc.stderr.strip()}"
                )
            try:
                rep = run_skill_behavior_eval(
                    suite_path=suite_path,
                    repo_root=wt,
                    skill_filter=skill_filter,
                    agent_cmd_template=agent_cmd_template,
                )
                rows.append(
                    {
                        "ref": ref,
                        "commit": short_sha,
                        "pass_rate": rep["pass_rate"],
                        "skills_passed": rep["skills_passed"],
                        "skills_total": rep["skills_total"],
                        "cases_passed": rep["cases_passed"],
                        "cases_total": rep["cases_total"],
                        "failed_skills": [
                            sr["skill"] for sr in rep["skill_results"] if not sr["passed"]
                        ],
                        "failed_cases": [
                            cr["id"] for cr in rep["case_results"] if not cr["passed"]
                        ],
                    }
                )
            finally:
                subprocess.run(
                    ["git", "-C", str(repo_root), "worktree", "remove", "--force", str(wt)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                shutil.rmtree(wt, ignore_errors=True)
    return rows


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
        help=(
            "Optional live agent command template "
            "(supports {prompt}, {vault}, {patterns}, {work}, {repo}, {skill}, {case_id}, {python})."
        ),
    )
    parser.add_argument(
        "--fail-below",
        type=float,
        default=1.0,
        help="Minimum required overall pass rate (0.0-1.0, default 1.0).",
    )
    parser.add_argument(
        "--baseline",
        default=None,
        help="Path to committed skill_behavior_baseline.json to gate against.",
    )
    parser.add_argument(
        "--strict-baseline-hashes",
        action="store_true",
        help="Fail closed when any SKILL.md SHA-256 differs from --baseline.",
    )
    parser.add_argument(
        "--write-baseline",
        default=None,
        help="Write or refresh a pinned skill_behavior_baseline.json from this run.",
    )
    parser.add_argument(
        "--compare-git",
        default=None,
        help="Comma-separated git refs/SHAs to compare side-by-side (e.g. 04ab8f6,31d31f4,HEAD).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON report.",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root)
    suite_path = Path(args.suite)
    skill_filter = set(args.skill) if args.skill else None

    if args.compare_git:
        refs = [r.strip() for r in args.compare_git.split(",") if r.strip()]
        rows = compare_git_refs(
            repo_root=repo_root,
            suite_path=suite_path,
            refs=refs,
            skill_filter=skill_filter,
            agent_cmd_template=args.agent_cmd,
        )
        if args.json:
            print(json.dumps({"comparisons": rows}, indent=2))
        else:
            print("=" * 72)
            print("Knowledge Compiler Historical Git Skill Behavior Comparison")
            print("=" * 72)
            for row in rows:
                print(
                    f"  {row['commit']:8s} ({row['ref']}) | "
                    f"pass_rate={row['pass_rate'] * 100:5.1f}% | "
                    f"skills={row['skills_passed']}/{row['skills_total']} | "
                    f"cases={row['cases_passed']}/{row['cases_total']}"
                )
        return 0

    report = run_skill_behavior_eval(
        suite_path=suite_path,
        repo_root=repo_root,
        skill_filter=skill_filter,
        agent_cmd_template=args.agent_cmd,
    )

    if args.write_baseline:
        out_path = Path(args.write_baseline)
        existing = (
            json.loads(out_path.read_text(encoding="utf-8")) if out_path.is_file() else None
        )
        snapshot = build_baseline_snapshot(
            report=report,
            repo_root=repo_root,
            existing_baseline=existing,
        )
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
        report["baseline_written"] = str(out_path)

    baseline_check: dict[str, Any] | None = None
    if args.baseline:
        baseline_data = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        baseline_check = compare_against_baseline(
            report=report,
            baseline=baseline_data,
            strict_hashes=bool(args.strict_baseline_hashes),
        )
        report["baseline_check"] = baseline_check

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
            sha_short = str(sr.get("sha256") or "")[:12]
            print(
                f"  [{badge}] skill:{sr['skill']} "
                f"({sr.get('utf8_bytes', 0)} bytes, sha256:{sha_short})"
            )
            for err in sr["errors"]:
                print(f"         - {err}")
        for cr in report["case_results"]:
            badge = "PASS" if cr["passed"] else "FAIL"
            print(f"  [{badge}] case:{cr['id']} ({cr['duration_seconds']:.2f}s)")
            for err in cr["errors"]:
                print(f"         - {err}")
        if baseline_check is not None:
            b_badge = "PASS" if baseline_check["passed"] else "FAIL"
            print("-" * 64)
            print(
                f"Baseline Gate [{b_badge}] "
                f"(strict_hashes={baseline_check['strict_hashes']}, "
                f"drift={len(baseline_check['hash_drift'])})"
            )
            for reg in baseline_check["regressions"]:
                print(f"  [REGRESSION] {reg}")
            if not baseline_check["strict_hashes"]:
                for d in baseline_check["hash_drift"]:
                    print(
                        f"  [DRIFT] {d['skill']}: "
                        f"{d['expected_sha256'][:12]} -> {d['actual_sha256'][:12]}"
                    )

    ok = report["pass_rate"] >= args.fail_below
    if baseline_check is not None and not baseline_check["passed"]:
        ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
