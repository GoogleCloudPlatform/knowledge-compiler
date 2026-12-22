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
"""Open Source License, Leakr, & Clean-Room Compliance Gate."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

IS_3P_BUNDLE = (REPO_ROOT / ".kc_oss_release").exists() or not (
    REPO_ROOT / "scripts" / "build_oss_release.py"
).exists()

_SKIP_DIR_NAMES = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "build",
    "dist",
}
_HEADER_REQUIRED_SUFFIXES = {".py", ".js", ".mjs", ".sh", ".yml", ".yaml"}
_HEADER_REQUIRED_NAMES = {"Makefile"}
_LEAKR_WORDS_RE = re.compile(
    r"\b(" + "wh" + "itelist" + r"|" + "bl" + "acklist" + r")\b",
    re.IGNORECASE,
)
_SENSITIVE_TERM_RE = re.compile(r"\b" + "confid" + "ential" + r"\b", re.IGNORECASE)
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    re.compile(r"\bgh[pousr]_[0-9A-Za-z]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
)
_STRICT_1P_PRIVACY_PREFIXES = (
    "scripts/",
    "sidecars/",
    ".github/",
    "STABILITY.md",
    "SECURITY.md",
)
_ALLOWED_BINARY_IMAGE_SIGNATURES: dict[str, tuple[bytes, ...]] = {
    ".gif": (b"GIF87a", b"GIF89a"),
    ".png": (b"\x89PNG\r\n\x1a\n",),
}
_ALLOWED_BINARY_IMAGE_PREFIXES = ("assets/", ".github/assets/", "docs/assets/")


def _iter_repo_files(root_dir: Path) -> list[Path]:
    """Return tracked files when git is present, otherwise walk clean source files."""
    if (root_dir / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "-C", str(root_dir), "ls-files"],
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )
            paths = []
            for rel in proc.stdout.splitlines():
                rel = rel.strip()
                if rel:
                    p = root_dir / rel
                    if p.exists() or p.is_symlink():
                        paths.append(p)
            return sorted(paths)
        except Exception:
            pass

    collected: list[Path] = []
    for cur_root, dirs, files in os.walk(root_dir, topdown=True):
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in _SKIP_DIR_NAMES and not d.endswith(".egg-info")
        )
        cur_p = Path(cur_root)
        for fname in sorted(files):
            if fname == ".kc_oss_release" or fname.endswith(".pyc"):
                continue
            collected.append(cur_p / fname)
    return collected


def audit_tree_compliance(root_dir: Path, *, strict_mode: bool) -> list[str]:
    """Run Apache-2.0 header, encoding, symlink, disclaimer, and secret checks."""
    violations: list[str] = []

    license_path = root_dir / "LICENSE"
    if not license_path.is_file() or "Apache License" not in license_path.read_text(
        encoding="utf-8"
    ):
        violations.append("Missing or invalid Apache-2.0 LICENSE file.")

    sec_path = root_dir / "SECURITY.md"
    sec_txt = sec_path.read_text(encoding="utf-8") if sec_path.is_file() else ""
    if "g.co/vulnz" not in sec_txt and "bughunters.google.com" not in sec_txt:
        violations.append("Missing SECURITY.md or Google VRP reporting link.")

    contrib_path = root_dir / "CONTRIBUTING.md"
    if not contrib_path.is_file():
        violations.append("Missing CONTRIBUTING.md.")
    elif strict_mode:
        contrib_txt = contrib_path.read_text(encoding="utf-8")
        if "cla.developers.google.com" not in contrib_txt:
            violations.append("CONTRIBUTING.md must reference cla.developers.google.com.")
        if "This is not an officially supported Google product" not in contrib_txt:
            violations.append("CONTRIBUTING.md must include Google OSS disclaimer.")

    ci_path = root_dir / ".github" / "workflows" / "ci.yml"
    if not ci_path.is_file():
        violations.append("Missing .github/workflows/ci.yml.")
    else:
        ci_txt = ci_path.read_text(encoding="utf-8")
        if "tests/test_oss_cross_compliance.py" not in ci_txt:
            violations.append(
                ".github/workflows/ci.yml must run tests/test_oss_cross_compliance.py."
            )
        if "Run Open Source License & Clean-Room Compliance Gate" not in ci_txt:
            violations.append(
                ".github/workflows/ci.yml must name the Compliance Gate step."
            )
        if "permissions:" not in ci_txt:
            violations.append(
                ".github/workflows/ci.yml must declare explicit permissions."
            )
        for ci_line_no, raw_ci_line in enumerate(ci_txt.splitlines(), start=1):
            stripped_ci = raw_ci_line.split("#", 1)[0].strip()
            m_uses = re.search(
                r"(?:^|-\s+)uses:\s*(['\"]?)([^'\"\s]+)\1", stripped_ci
            )
            if m_uses:
                action_ref = m_uses.group(2)
                if not re.search(r"@[0-9a-f]{40}$", action_ref):
                    violations.append(
                        f".github/workflows/ci.yml:{ci_line_no}: action {action_ref!r} must be pinned to a 40-char commit SHA."
                    )

    if strict_mode:
        readme_path = root_dir / "README.md"
        if not readme_path.is_file() or (
            "This is not an officially supported Google product"
            not in readme_path.read_text(encoding="utf-8")
        ):
            violations.append(
                "3P README.md must include 'This is not an officially supported Google product'."
            )

    for fpath in _iter_repo_files(root_dir):
        rel = fpath.relative_to(root_dir).as_posix()
        if fpath.is_symlink():
            violations.append(f"{rel}: symlinks are forbidden in open-source tree.")
            continue
        if not fpath.is_file():
            continue

        raw = fpath.read_bytes()
        img_sigs = _ALLOWED_BINARY_IMAGE_SIGNATURES.get(fpath.suffix.lower())
        if img_sigs and rel.startswith(_ALLOWED_BINARY_IMAGE_PREFIXES):
            if not any(raw.startswith(sig) for sig in img_sigs):
                violations.append(
                    f"{rel}: invalid image magic bytes for {fpath.suffix.lower()}."
                )
            continue

        if b"\r\n" in raw:
            violations.append(f"{rel}: CRLF line endings found (LF required).")

        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            violations.append(f"{rel}: invalid UTF-8 encoding: {exc}")
            continue

        if fpath.suffix in _HEADER_REQUIRED_SUFFIXES or fpath.name in _HEADER_REQUIRED_NAMES:
            head = text[:800]
            if "Copyright 2026 Google LLC" not in head or "Apache License, Version 2.0" not in head:
                violations.append(
                    f"{rel}: missing 13-line Google LLC Apache-2.0 license header."
                )

        m_leakr = _LEAKR_WORDS_RE.search(text)
        if m_leakr:
            line_no = text[: m_leakr.start()].count("\n") + 1
            violations.append(
                f"{rel}:{line_no}: non-inclusive term {m_leakr.group(0)!r} found."
            )

        if strict_mode or rel.startswith(_STRICT_1P_PRIVACY_PREFIXES):
            m_conf = _SENSITIVE_TERM_RE.search(text)
            if m_conf:
                line_no = text[: m_conf.start()].count("\n") + 1
                violations.append(
                    f"{rel}:{line_no}: forbidden term {m_conf.group(0)!r} found."
                )

        for sec_re in _SECRET_PATTERNS:
            if (
                rel == "tests/test_p0_correct_and_hooks.py"
                and "PRIVATE KEY" in sec_re.pattern
                and "MIIEowIBAAKCAQEA" in text
            ):
                continue
            m_sec = sec_re.search(text)
            if m_sec:
                line_no = text[: m_sec.start()].count("\n") + 1
                violations.append(
                    f"{rel}:{line_no}: potential credential/secret pattern found."
                )

    return violations


class TestOssCrossCompliance(unittest.TestCase):
    """Verify Open Source licensing, Clean-Room compliance, and CI gate invariants."""

    def test_release_version_and_changelog_parity(self) -> None:
        """Fail closed when version bumps omit matching Release History notes."""
        import json

        plugin_data = json.loads(
            (REPO_ROOT / "plugin.json").read_text(encoding="utf-8")
        )
        plugin_version = str(plugin_data.get("version", "")).strip()
        self.assertRegex(plugin_version, r"^\d+\.\d+\.\d+$")

        pyproject_txt = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        m_pyver = re.search(
            r'^version\s*=\s*"([^"]+)"', pyproject_txt, flags=re.MULTILINE
        )
        self.assertIsNotNone(m_pyver, "pyproject.toml missing project version")
        self.assertEqual(
            m_pyver.group(1),
            plugin_version,
            "plugin.json version and pyproject.toml version must match",
        )

        readme_txt = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        m_rel_hdr = re.search(
            r"^##\s+.*Release History\s*$", readme_txt, flags=re.MULTILINE
        )
        self.assertIsNotNone(
            m_rel_hdr,
            "README.md must include a Release History section",
        )
        release_tail = readme_txt[m_rel_hdr.end() :]
        heading_re = re.compile(
            r"^### \*\*v(\d+\.\d+\.\d+)\*\*", flags=re.MULTILINE
        )
        headings = list(heading_re.finditer(release_tail))
        self.assertTrue(headings, "README.md Release History has no version headings")
        self.assertEqual(
            headings[0].group(1),
            plugin_version,
            f"Top README.md Release History heading must match plugin.json version v{plugin_version}",
        )
        seen_versions = [m.group(1) for m in headings]
        self.assertEqual(
            len(seen_versions),
            len(set(seen_versions)),
            f"Duplicate version headings found in README.md Release History: {seen_versions}",
        )
        end_idx = headings[1].start() if len(headings) > 1 else len(release_tail)
        latest_block = release_tail[headings[0].end() : end_idx].strip()
        self.assertGreater(
            len(latest_block),
            40,
            f"README.md Release History entry for v{plugin_version} must include substantive release notes",
        )

        if not IS_3P_BUNDLE:
            import build_oss_release

            self.assertEqual(
                build_oss_release.DEFAULT_VERSION,
                plugin_version,
                "build_oss_release.DEFAULT_VERSION must match plugin.json version",
            )
            oss_versions = [v for v, _ in build_oss_release._OSS_RELEASE_NOTES]
            self.assertEqual(
                oss_versions[0],
                plugin_version,
                f"Top _OSS_RELEASE_NOTES entry must match v{plugin_version}",
            )
            self.assertEqual(
                len(oss_versions),
                len(set(oss_versions)),
                f"Duplicate versions in _OSS_RELEASE_NOTES: {oss_versions}",
            )
            with self.assertRaises(ValueError):
                build_oss_release._render_3p_readme(
                    "knowledge-compiler", "Knowledge Compiler", "9.9.9"
                )

    def test_repository_open_source_compliance(self) -> None:
        import json

        violations = audit_tree_compliance(
            REPO_ROOT,
            strict_mode=IS_3P_BUNDLE,
        )
        self.assertEqual(violations, [], msg="\n".join(violations))

        if not IS_3P_BUNDLE:
            import build_oss_release

            current_version = str(
                json.loads((REPO_ROOT / "plugin.json").read_text(encoding="utf-8"))[
                    "version"
                ]
            )
            readme_3p = build_oss_release._render_3p_readme(
                "knowledge-compiler", "Knowledge Compiler", current_version
            )
            self.assertIn("This is not an officially supported Google product", readme_3p)
            self.assertIn(f"### **v{current_version}**", readme_3p)
            contrib_3p = build_oss_release._render_3p_contributing(
                "knowledge-compiler", "Knowledge Compiler"
            )
            self.assertIn("cla.developers.google.com", contrib_3p)
            self.assertIn("This is not an officially supported Google product", contrib_3p)

    def test_iter_repo_files_ignores_editable_install_egg_info(self) -> None:
        """Editable installs (e.g., Windows pip install -e .) emit *.egg-info/PKG-INFO with CRLF and must be skipped."""
        import tempfile

        with tempfile.TemporaryDirectory(prefix="kc_egg_info_") as td:
            root = Path(td)
            egg_dir = root / "knowledge_compiler.egg-info"
            egg_dir.mkdir()
            (egg_dir / "PKG-INFO").write_bytes(b"Metadata-Version: 2.1\r\nName: kc\r\n")
            (root / "README.md").write_text("# Clean\n", encoding="utf-8")

            rels = [p.relative_to(root).as_posix() for p in _iter_repo_files(root)]
            self.assertEqual(rels, ["README.md"])


if __name__ == "__main__":
    unittest.main()
