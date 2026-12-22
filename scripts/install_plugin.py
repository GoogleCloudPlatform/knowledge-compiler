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
"""install_plugin.py - Universal Global Plugin & Skill Installer for AI Coding Agents.

Auto-detects installed AI coding harnesses on the workstation (Antigravity,
Cursor, Gemini CLI, Claude Code, Codex, Copilot, OpenCode, Hermes Agent, and
OpenClaw), installs the canonical Knowledge
Compiler plugin (`plugin.json`, `hooks.json`, `rules/AGENTS.md`, `skills/`,
`scripts/`, and `sidecars/`) into the global plugin directory, and links
portable `SKILL.md` bundles into detected cross-agent skill directories
(`~/.agents/skills/`, `~/.claude/skills/`, `~/.hermes/skills/`,
`~/.openclaw/skills/`).
"""
from __future__ import annotations

import argparse
import copy
import importlib
import json
import os
import shutil
import stat
import sys
from pathlib import Path
from typing import Any

_GLOBAL_PLUGIN_REL = ".gemini/config/plugins/knowledge-compiler"
_LEGACY_HARNESS_KEY = "antigravity_cli"

PLUGIN_MANIFEST = {
    "$schema": "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
    "name": "knowledge-compiler",
    "displayName": "Knowledge Compiler",
    "version": "1.4.6",
    "description": (
        "Compile PDFs, slides, docs, and agent sessions into a local Open Knowledge Format "
        "(OKF v0.3) Markdown wiki with a 2D/3D WebGL graph and linter."
    ),
    "category": "productivity",
    "logo": "assets/logo.svg",
    "author": {"name": "Google LLC"},
    "license": "Apache-2.0",
    "homepage": "https://github.com/GoogleCloudPlatform/knowledge-compiler",
    "repository": "https://github.com/GoogleCloudPlatform/knowledge-compiler",
    "keywords": [
        "knowledge-compiler",
        "open-knowledge-format",
        "okf",
        "llm-wiki",
        "context-engineering",
        "knowledge-graph",
        "obsidian",
        "wikiskill",
        "agent-memory",
        "markdown",
        "google-cloud",
    ],
    "suggestedPrompts": [
        "Initialize an OKF v0.3 knowledge vault in ./vault and compile the current session into it",
        "Ingest a PDF, slide deck, or markdown folder into my knowledge vault and update index.md",
        "Audit my knowledge vault for broken wikilinks, frontmatter errors, and orphan notes",
    ],
}

MARKETPLACE_PLUGIN_MANIFEST = dict(PLUGIN_MANIFEST)

LOGO_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64" fill="none">
  <rect width="64" height="64" rx="14" fill="#0B1120"/>
  <g stroke="#334155" stroke-width="2" stroke-linecap="round">
    <line x1="32" y1="32" x2="16" y2="18"/>
    <line x1="32" y1="32" x2="48" y2="18"/>
    <line x1="32" y1="32" x2="16" y2="46"/>
    <line x1="32" y1="32" x2="48" y2="46"/>
    <line x1="16" y1="18" x2="48" y2="18" stroke-dasharray="3 3"/>
    <line x1="16" y1="46" x2="48" y2="46" stroke-dasharray="3 3"/>
  </g>
  <circle cx="16" cy="18" r="6" fill="#4285F4"/>
  <circle cx="48" cy="18" r="6" fill="#10B981"/>
  <circle cx="16" cy="46" r="6" fill="#F59E0B"/>
  <circle cx="48" cy="46" r="6" fill="#A855F7"/>
  <circle cx="32" cy="32" r="9" fill="#38BDF8" stroke="#0B1120" stroke-width="2.5"/>
</svg>
"""

def _cross_platform_hook_cmd(script_rel: str) -> str:
    """Build a POSIX + Windows cmd.exe compatible command for a hook script."""
    return (
        f"python3 -X utf8 -B {script_rel} "
        f"|| py -3 -X utf8 -B {script_rel} "
        f"|| python -X utf8 -B {script_rel} || exit 0"
    )


REPO_HOOKS_CONFIG = {
    "vault-session-start": {
        "enabled": False,
        "SessionStart": [
            {
                "type": "command",
                "command": _cross_platform_hook_cmd("scripts/hooks/session_sync.py"),
                "timeout": 15,
            }
        ],
        "PreInvocation": [
            {
                "type": "command",
                "command": _cross_platform_hook_cmd("scripts/hooks/session_sync.py"),
                "timeout": 15,
            }
        ],
    },
    "vault-stop-hook": {
        "enabled": False,
        "Stop": [
            {
                "type": "command",
                "command": _cross_platform_hook_cmd("scripts/hooks/auto_sync_vault.py"),
                "timeout": 15,
            }
        ],
    },
    "wikiskill-error-recorder": {
        "enabled": False,
        "PostToolUse": [
            {
                "matcher": ".*",
                "hooks": [
                    {
                        "type": "command",
                        "command": _cross_platform_hook_cmd("scripts/hooks/log_tool_failure.py"),
                        "timeout": 10,
                    }
                ],
            }
        ],
    },
}

GLOBAL_HOOKS_CONFIG = {
    "vault-session-start": {
        "enabled": False,
        "SessionStart": [
            {
                "type": "command",
                "command": f"python3 -X utf8 -B ~/{_GLOBAL_PLUGIN_REL}/scripts/hooks/session_sync.py || exit 0",
                "timeout": 15,
            }
        ],
        "PreInvocation": [
            {
                "type": "command",
                "command": f"python3 -X utf8 -B ~/{_GLOBAL_PLUGIN_REL}/scripts/hooks/session_sync.py || exit 0",
                "timeout": 15,
            }
        ],
    },
    "vault-stop-hook": {
        "enabled": False,
        "Stop": [
            {
                "type": "command",
                "command": f"python3 -X utf8 -B ~/{_GLOBAL_PLUGIN_REL}/scripts/hooks/auto_sync_vault.py || exit 0",
                "timeout": 15,
            }
        ],
    },
    "wikiskill-error-recorder": {
        "enabled": False,
        "PostToolUse": [
            {
                "matcher": ".*",
                "hooks": [
                    {
                        "type": "command",
                        "command": f"python3 -X utf8 -B ~/{_GLOBAL_PLUGIN_REL}/scripts/hooks/log_tool_failure.py || exit 0",
                        "timeout": 10,
                    }
                ],
            }
        ],
    },
}


_KC_SKILL_MARKERS: tuple[str, ...] = (
    "knowledge compiler",
    "knowledge-compiler",
    "vault_lint",
    "vault-lint",
    "vault_query",
    "vault-query",
    "vault_correct",
    "vault-correct",
    "vault_graph",
    "vault-graph",
    "sync_patterns",
    "extract_source",
    "wikiskill",
    "okf v0.",
    "open knowledge format",
)

_AGENT_TARGET_ALIASES: dict[str, str] = {
    "agents": "agents",
    "cursor": "agents",
    "codex": "agents",
    "gemini": "agents",
    "gemini_cli": "agents",
    "gemini-cli": "agents",
    "copilot": "agents",
    "opencode": "agents",
    "claude": "claude",
    "claude_code": "claude",
    "claude-code": "claude",
    "hermes": "hermes",
    "openclaw": "openclaw",
    "antigravity": "antigravity",
    "agy": "antigravity",
    "none": "none",
}


def detect_installed_harnesses(home_dir: Path | None = None) -> dict[str, Any]:
    """Detect which AI coding agent harnesses are installed on the machine."""
    home = (home_dir or Path.home()).expanduser().resolve()

    legacy_candidates = [
        home / ".gemini" / _LEGACY_HARNESS_KEY,
        home / f".{_LEGACY_HARNESS_KEY}",
        home / ".config" / _LEGACY_HARNESS_KEY,
        home / f".{_LEGACY_HARNESS_KEY}-server",
    ]
    antigravity_candidates = [
        home / ".gemini" / "antigravity",
        home / ".antigravitycli",
        home / ".local" / "bin" / "agy",
    ]
    cursor_candidates = [
        home / ".cursor",
    ]
    gemini_cli_candidates = [
        home / ".gemini" / "extensions",
        home / ".gemini" / "skills",
        home / ".gemini" / "settings.json",
    ]
    claude_code_candidates = [
        home / ".claude",
    ]
    codex_candidates = [
        home / ".codex",
    ]
    copilot_candidates = [
        home / ".copilot",
    ]
    opencode_candidates = [
        home / ".config" / "opencode",
        home / ".opencode",
    ]
    hermes_candidates = [
        home / ".hermes",
    ]
    openclaw_candidates = [
        home / ".openclaw",
    ]
    agents_std_candidates = [
        home / ".agents" / "skills",
    ]

    legacy_found = [str(p) for p in legacy_candidates if p.exists()]
    antigravity_found = [str(p) for p in antigravity_candidates if p.exists()]
    cursor_found = [str(p) for p in cursor_candidates if p.exists()]
    gemini_cli_found = [str(p) for p in gemini_cli_candidates if p.exists()]
    claude_code_found = [str(p) for p in claude_code_candidates if p.exists()]
    codex_found = [str(p) for p in codex_candidates if p.exists()]
    copilot_found = [str(p) for p in copilot_candidates if p.exists()]
    opencode_found = [str(p) for p in opencode_candidates if p.exists()]
    hermes_found = [str(p) for p in hermes_candidates if p.exists()]
    openclaw_found = [str(p) for p in openclaw_candidates if p.exists()]
    agents_std_found = [str(p) for p in agents_std_candidates if p.exists()]

    detected_agents: list[str] = []
    for key, found in (
        ("antigravity", antigravity_found),
        ("cursor", cursor_found),
        ("gemini_cli", gemini_cli_found),
        ("claude_code", claude_code_found),
        ("codex", codex_found),
        ("copilot", copilot_found),
        ("opencode", opencode_found),
        ("hermes", hermes_found),
        ("openclaw", openclaw_found),
    ):
        if found:
            detected_agents.append(key)

    return {
        _LEGACY_HARNESS_KEY: len(legacy_found) > 0,
        "antigravity": len(antigravity_found) > 0,
        "cursor": len(cursor_found) > 0,
        "gemini_cli": len(gemini_cli_found) > 0,
        "claude_code": len(claude_code_found) > 0,
        "codex": len(codex_found) > 0,
        "copilot": len(copilot_found) > 0,
        "opencode": len(opencode_found) > 0,
        "hermes": len(hermes_found) > 0,
        "openclaw": len(openclaw_found) > 0,
        "agents_standard": len(agents_std_found) > 0,
        f"{_LEGACY_HARNESS_KEY}_paths": legacy_found,
        "antigravity_paths": antigravity_found,
        "cursor_paths": cursor_found,
        "gemini_cli_paths": gemini_cli_found,
        "claude_code_paths": claude_code_found,
        "codex_paths": codex_found,
        "copilot_paths": copilot_found,
        "opencode_paths": opencode_found,
        "hermes_paths": hermes_found,
        "openclaw_paths": openclaw_found,
        "agents_standard_paths": agents_std_found,
        "detected_agents": detected_agents,
        "global_plugin_root": str(home / _GLOBAL_PLUGIN_REL),
    }


def _is_kc_managed_skill_dir(skill_dir: Path) -> bool:
    """Return True if an existing skill dir belongs to Knowledge Compiler."""
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file() or skill_md.is_symlink():
        return False
    try:
        lower_text = skill_md.read_text(encoding="utf-8", errors="ignore").lower()
    except OSError:
        return False
    return any(marker in lower_text for marker in _KC_SKILL_MARKERS)


def _discover_skill_folders(skills_src: Path) -> list[Path]:
    """Return valid skill directories under skills_src containing SKILL.md."""
    if not skills_src.is_dir():
        return []
    folders: list[Path] = []
    for skill_folder in sorted(skills_src.iterdir()):
        if not skill_folder.is_dir() or not (skill_folder / "SKILL.md").is_file():
            continue
        # Skip internal duplicate wrapper if 'ingest' is already present
        if (
            skill_folder.name == "knowledge-compiler"
            and (skills_src / "ingest").is_dir()
        ):
            continue
        folders.append(skill_folder)
    return folders


def _resolve_agent_skill_dirs(
    home_resolved: Path,
    detection: dict[str, Any],
    agents: str | list[str] | tuple[str, ...] | None,
) -> list[Path]:
    """Determine cross-agent global skill directories to populate alongside the plugin dir."""
    if agents is None:
        tokens = ["auto"]
    elif isinstance(agents, str):
        tokens = [tok.strip().lower() for tok in agents.split(",") if tok.strip()]
        if not tokens:
            tokens = ["auto"]
    else:
        tokens = [str(tok).strip().lower() for tok in agents if str(tok).strip()]
        if not tokens:
            tokens = ["auto"]

    buckets: list[str] = []
    for tok in tokens:
        if tok == "all":
            for b in ("agents", "claude", "hermes", "openclaw"):
                if b not in buckets:
                    buckets.append(b)
            continue
        if tok == "auto":
            if any(
                detection.get(k)
                for k in (
                    "cursor",
                    "gemini_cli",
                    "codex",
                    "copilot",
                    "opencode",
                    "agents_standard",
                )
            ):
                if "agents" not in buckets:
                    buckets.append("agents")
            if detection.get("claude_code") and "claude" not in buckets:
                buckets.append("claude")
            if detection.get("hermes") and "hermes" not in buckets:
                buckets.append("hermes")
            if detection.get("openclaw") and "openclaw" not in buckets:
                buckets.append("openclaw")
            continue
        mapped = _AGENT_TARGET_ALIASES.get(tok)
        if mapped is None:
            valid = ", ".join(sorted({"auto", "all", *_AGENT_TARGET_ALIASES.keys()}))
            raise ValueError(f"Unsupported --agents target {tok!r}. Expected one of: {valid}")
        if mapped in ("agents", "claude", "hermes", "openclaw") and mapped not in buckets:
            buckets.append(mapped)

    dir_map = {
        "agents": home_resolved / ".agents" / "skills",
        "claude": home_resolved / ".claude" / "skills",
        "hermes": home_resolved / ".hermes" / "skills",
        "openclaw": home_resolved / ".openclaw" / "skills",
    }
    return [dir_map[b] for b in buckets]


def _is_junction(path: Path) -> bool:
    """Return True if path is a Windows NTFS directory junction."""
    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction):
        try:
            return bool(isjunction(path))
        except OSError:
            return False
    if sys.platform != "win32":
        return False
    try:
        st = os.lstat(path)
        reparse_tag = getattr(st, "st_reparse_tag", 0)
        mount_tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
        if reparse_tag:
            return bool(reparse_tag == mount_tag)
        file_attrs = getattr(st, "st_file_attributes", 0)
        reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        return bool(file_attrs & reparse_attr) and not path.is_symlink()
    except OSError:
        return False


def _unlink_link_or_junction(path: Path) -> None:
    """Remove a symlink or Windows NTFS directory junction without touching its target."""
    if _is_junction(path):
        os.rmdir(path)
        return
    try:
        path.unlink()
    except (PermissionError, IsADirectoryError):
        if sys.platform == "win32":
            os.rmdir(path)
        else:
            raise


def _create_windows_junction(src: Path, dst: Path) -> bool:
    """Create an unprivileged NTFS directory junction on Windows via _winapi."""
    if sys.platform != "win32":
        return False
    try:
        winapi_mod = importlib.import_module("_winapi")
        create_fn: Any = getattr(winapi_mod, "CreateJunction", None)
        if not callable(create_fn):
            return False
        create_fn(str(src), str(dst))
        return True
    except (ImportError, OSError):
        return False


def _sync_skills_to_agent_dir(
    plugin_skills_dir: Path,
    target_skills_dir: Path,
    skill_names: list[str],
    *,
    prefer_symlink: bool = True,
) -> dict[str, Any]:
    """Link (symlink, Windows NTFS junction, or copy fallback) skills into an agent skills dir.

    On POSIX (and Windows with Developer Mode), symlinks keep a single source of truth
    inside `plugin_skills_dir` and allow Antigravity to deduplicate `~/.agents/skills/<name>`
    against the canonical plugin skill via canonical path resolution (`sameFile`). On
    Windows without symlink privileges, falls back to an unprivileged NTFS directory
    junction (`_winapi.CreateJunction`) before copying, keeping one source of truth on
    disk while avoiding duplicate skill entries in Antigravity. Unrelated user-owned
    directories, symlinks, and junctions with matching names are preserved.
    """
    target_skills_dir.mkdir(parents=True, exist_ok=True)
    synced: list[str] = []
    skipped_conflicts: list[str] = []
    modes_used: set[str] = set()

    for skill_name in skill_names:
        src_skill = (plugin_skills_dir / skill_name).resolve()
        if not src_skill.is_dir():
            continue
        dst_skill = target_skills_dir / skill_name

        is_junc = _is_junction(dst_skill)
        if dst_skill.is_symlink() or is_junc:
            try:
                if is_junc:
                    raw_link = os.readlink(dst_skill)
                    for pfx in ("\\\\?\\", "\\??\\"):
                        if raw_link.startswith(pfx):
                            raw_link = raw_link[len(pfx):]
                    resolved = Path(raw_link).resolve()
                else:
                    resolved = dst_skill.resolve()
            except (OSError, RuntimeError):
                try:
                    resolved = dst_skill.resolve()
                except (OSError, RuntimeError):
                    resolved = None
            if resolved is not None and resolved == src_skill:
                if prefer_symlink:
                    synced.append(skill_name)
                    modes_used.add("junction" if is_junc else "symlink")
                    continue
                _unlink_link_or_junction(dst_skill)
            elif resolved is not None and resolved.exists():
                if resolved.is_dir() and _is_kc_managed_skill_dir(resolved):
                    _unlink_link_or_junction(dst_skill)
                else:
                    skipped_conflicts.append(skill_name)
                    continue
            else:
                try:
                    raw_link = os.readlink(dst_skill)
                except OSError:
                    raw_link = ""
                for pfx in ("\\\\?\\", "\\??\\"):
                    if raw_link.startswith(pfx):
                        raw_link = raw_link[len(pfx):]
                raw_target = raw_link.replace("\\", "/").lower()
                plugin_rel_lower = _GLOBAL_PLUGIN_REL.replace("\\", "/").lower()
                plugin_slug = Path(plugin_rel_lower).name
                if (
                    "knowledge-compiler" in raw_target
                    or plugin_rel_lower in raw_target
                    or (plugin_slug and plugin_slug in raw_target)
                ):
                    _unlink_link_or_junction(dst_skill)
                else:
                    skipped_conflicts.append(skill_name)
                    continue
        elif dst_skill.exists():
            if dst_skill.is_dir() and _is_kc_managed_skill_dir(dst_skill):
                if dst_skill.resolve() == src_skill:
                    synced.append(skill_name)
                    modes_used.add("in-place")
                    continue
                shutil.rmtree(dst_skill)
            else:
                skipped_conflicts.append(skill_name)
                continue

        linked = False
        if prefer_symlink:
            try:
                os.symlink(str(src_skill), str(dst_skill), target_is_directory=True)
                linked = True
                modes_used.add("symlink")
            except OSError:
                if sys.platform == "win32" and _create_windows_junction(
                    src_skill, dst_skill
                ):
                    linked = True
                    modes_used.add("junction")
                else:
                    linked = False
        if not linked:
            shutil.copytree(src_skill, dst_skill)
            modes_used.add("copy")
        synced.append(skill_name)

    mode_label = (
        sorted(modes_used)[0]
        if len(modes_used) == 1
        else ("+".join(sorted(modes_used)) if modes_used else "none")
    )
    return {
        "mode": mode_label,
        "skills": synced,
        "skipped_conflicts": skipped_conflicts,
    }


def _ensure_owner_writable(path: Path) -> None:
    """Ensure a copied destination file or directory has owner write bits."""
    if path.is_symlink():
        return
    try:
        mode = path.stat().st_mode
        wanted = stat.S_IWUSR | (stat.S_IXUSR if path.is_dir() else 0)
        if (mode & wanted) != wanted:
            path.chmod(mode | wanted)
    except OSError:
        # Non-POSIX filesystems or restricted environments may not support chmod.
        pass


def _ensure_tree_owner_writable(root_dir: Path) -> None:
    """Ensure all copied directories and files under root_dir are owner-writable."""
    for cur_root, dirnames, filenames in os.walk(root_dir):
        cur_path = Path(cur_root)
        _ensure_owner_writable(cur_path)
        for dname in dirnames:
            _ensure_owner_writable(cur_path / dname)
        for fname in filenames:
            _ensure_owner_writable(cur_path / fname)


def _copy_file_writable(src: Path, dst: Path) -> None:
    """Copy src to dst while ensuring dst stays owner-writable for future upgrades."""
    if dst.exists() and not dst.is_symlink():
        _ensure_owner_writable(dst)
    shutil.copy2(src, dst)
    _ensure_owner_writable(dst)


def _sync_embedded_skill_scripts(scripts_src: Path, skills_dst: Path) -> None:
    """Sync embedded helper scripts from scripts_src into skills_dst only."""
    embedded_pairs = (
        ("extract_source.py", Path("ingest") / "scripts" / "extract_source.py"),
        ("analyze_trace.py", Path("wikiskill") / "scripts" / "analyze_trace.py"),
    )
    for src_name, rel_dst in embedded_pairs:
        src_path = scripts_src / src_name
        dst_path = skills_dst / rel_dst
        if src_path.is_file() and dst_path.parent.is_dir():
            _ensure_owner_writable(dst_path.parent)
            _copy_file_writable(src_path, dst_path)
            dst_path.chmod(0o750)


def install_global_plugin(
    repo_root: Path | None = None,
    target_plugin_dir: Path | None = None,
    home_dir: Path | None = None,
    preserve_existing_hooks: bool = True,
    enable_hooks: str | bool | None = None,
    disable_hooks: str | bool | None = None,
    agents: str | list[str] | tuple[str, ...] | None = None,
) -> dict:
    """Install or update the global Knowledge Compiler plugin and cross-agent skills."""
    root = (repo_root or Path(__file__).resolve().parent.parent).resolve()
    detection = detect_installed_harnesses(home_dir=home_dir)

    if target_plugin_dir is None:
        plugin_dir = Path(detection["global_plugin_root"])
    else:
        plugin_dir = target_plugin_dir.expanduser().resolve()

    skills_src = root / "skills"
    skill_folders = _discover_skill_folders(skills_src)
    if not skill_folders and (root / ".agents" / "skills").is_dir():
        skills_src = root / ".agents" / "skills"
        skill_folders = _discover_skill_folders(skills_src)
    if not skill_folders:
        return {
            "success": False,
            "error": (
                f"Knowledge Compiler plugin assets were not found under {root} "
                "(expected skills/<name>/SKILL.md). Non-editable pip installs only "
                "install the vault-* CLI tools; run kc-install-plugin from a local "
                'editable git clone (git clone ... && python3 -m pip install -e ".[extract]" '
                "— or py -3 on Windows) "
                "or pass --repo-root <path-to-clone>."
            ),
            "plugin_dir": str(plugin_dir),
            "detection": detection,
            "copied_scripts": [],
            "copied_skills": [],
            "sidecar_installed": False,
            "synced_agent_skill_dirs": {},
            "hooks_status": None,
        }

    plugin_dir.mkdir(parents=True, exist_ok=True)
    (plugin_dir / "logs").mkdir(parents=True, exist_ok=True)

    # 1. Write plugin.json at manifest locations checked by plugins.go
    manifest_paths = [
        plugin_dir / "plugin.json",
        plugin_dir / ".antigravity-plugin" / "plugin.json",
        plugin_dir / ".gemini-plugin" / "plugin.json",
    ]
    manifest_json = json.dumps(PLUGIN_MANIFEST, indent=2) + "\n"
    for mp in manifest_paths:
        mp.parent.mkdir(parents=True, exist_ok=True)
        mp.write_text(manifest_json, encoding="utf-8")

    # 1b. Write assets/logo.svg (prefer repo animated crystal SVG if present)
    assets_dir = plugin_dir / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    repo_logo = root / "assets" / "logo.svg"
    if repo_logo.is_file():
        _copy_file_writable(repo_logo, assets_dir / "logo.svg")
    else:
        (assets_dir / "logo.svg").write_text(LOGO_SVG, encoding="utf-8")

    # 2. Write hooks.json at plugin root (preserving user-enabled hook states across upgrades)
    hooks_path = plugin_dir / "hooks.json"
    hooks_cfg = copy.deepcopy(GLOBAL_HOOKS_CONFIG)
    if sys.platform == "win32":
        py_exe = sys.executable or "python"
        for hook_name, script_file in (
            ("vault-session-start", "session_sync.py"),
            ("vault-stop-hook", "auto_sync_vault.py"),
            ("wikiskill-error-recorder", "log_tool_failure.py"),
        ):
            abs_hook = str((plugin_dir / "scripts" / "hooks" / script_file).resolve())
            win_cmd = f'"{py_exe}" -X utf8 -B "{abs_hook}" || exit 0'
            entry = hooks_cfg[hook_name]
            for ev_key, ev_list in entry.items():
                if not isinstance(ev_list, list):
                    continue
                for item in ev_list:
                    if isinstance(item, dict) and "command" in item:
                        item["command"] = win_cmd
                    elif isinstance(item, dict) and isinstance(item.get("hooks"), list):
                        for sub in item["hooks"]:
                            if isinstance(sub, dict) and "command" in sub:
                                sub["command"] = win_cmd
    if preserve_existing_hooks and hooks_path.is_file() and not hooks_path.is_symlink():
        try:
            prev_hooks = json.loads(hooks_path.read_text(encoding="utf-8"))
            if isinstance(prev_hooks, dict):
                for h_id, h_entry in hooks_cfg.items():
                    prev_entry = prev_hooks.get(h_id)
                    if isinstance(prev_entry, dict) and isinstance(
                        prev_entry.get("enabled"), bool
                    ):
                        h_entry["enabled"] = prev_entry["enabled"]
        except Exception:
            pass
    hooks_path.write_text(
        json.dumps(hooks_cfg, indent=2) + "\n", encoding="utf-8"
    )

    # 2b. Copy root STABILITY.md if present
    stability_src = root / "STABILITY.md"
    if stability_src.is_file():
        _copy_file_writable(stability_src, plugin_dir / "STABILITY.md")

    # 3. Sync rules/AGENTS.md
    rules_src = (
        root / "rules" / "AGENTS.md"
        if (root / "rules" / "AGENTS.md").is_file()
        else root / ".agents" / "rules" / "AGENTS.md"
    )
    rules_dst_dir = plugin_dir / "rules"
    rules_dst_dir.mkdir(parents=True, exist_ok=True)
    if rules_src.is_file():
        _copy_file_writable(rules_src, rules_dst_dir / "AGENTS.md")

    # 4. Sync scripts/ and scripts/hooks/
    scripts_src = root / "scripts"
    scripts_dst = plugin_dir / "scripts"
    scripts_dst.mkdir(parents=True, exist_ok=True)
    (scripts_dst / "hooks").mkdir(parents=True, exist_ok=True)

    copied_scripts: list[str] = []
    for py_file in scripts_src.glob("*.py"):
        dst_file = scripts_dst / py_file.name
        _copy_file_writable(py_file, dst_file)
        dst_file.chmod(0o750)
        copied_scripts.append(py_file.name)

    hooks_src = scripts_src / "hooks"
    if hooks_src.is_dir():
        for hook_file in hooks_src.glob("*.py"):
            dst_hook = scripts_dst / "hooks" / hook_file.name
            _copy_file_writable(hook_file, dst_hook)
            dst_hook.chmod(0o750)
            copied_scripts.append(f"hooks/{hook_file.name}")

    # Maintain backward-compatible script shims in scripts/ root
    if (scripts_dst / "hooks" / "auto_sync_vault.py").is_file():
        _copy_file_writable(
            scripts_dst / "hooks" / "auto_sync_vault.py",
            scripts_dst / "on_stop_suggest_compounding.py",
        )
    if (scripts_dst / "hooks" / "log_tool_failure.py").is_file():
        _copy_file_writable(
            scripts_dst / "hooks" / "log_tool_failure.py",
            scripts_dst / "on_error_capture_wikiskill.py",
        )

    # 5. Sync skills/
    skills_dst = plugin_dir / "skills"
    skills_dst.mkdir(parents=True, exist_ok=True)
    copied_skills: list[str] = []

    for skill_folder in skill_folders:
        target_skill = skills_dst / skill_folder.name
        if target_skill.exists():
            _ensure_tree_owner_writable(target_skill)
            shutil.rmtree(target_skill)
        shutil.copytree(skill_folder, target_skill)
        _ensure_tree_owner_writable(target_skill)
        copied_skills.append(skill_folder.name)

    # 5a. Keep installed embedded skill scripts byte-for-byte synced with scripts/
    # strictly inside plugin_dir (never write back into repo_root).
    _sync_embedded_skill_scripts(scripts_src, skills_dst)

    # 5b. Sync bundled clean-room starter vault (examples/starter-vault/) for read-only graph preview
    starter_src = root / "examples" / "starter-vault"
    if starter_src.is_dir() and not starter_src.is_symlink():
        starter_dst = plugin_dir / "examples" / "starter-vault"
        if starter_dst.exists():
            _ensure_tree_owner_writable(starter_dst)
            shutil.rmtree(starter_dst)
        starter_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(starter_src, starter_dst)
        _ensure_tree_owner_writable(starter_dst)

    # 6. Install WebGL Graph UI Sidecar for AuxPane (cross-platform Node launcher)
    sidecar_manifest = {
        "command": "node",
        "args": ["launcher.mjs"],
        "restart_policy": "always",
        "display_name": "Knowledge Graph",
        "description": "Interactive 2D/3D graph of your Open Knowledge Format wiki with a 21-note sample preview, search, and Markdown reader (v1.4.6).",
        "has_web_ui": True,
        "ui_config": {
            "display_name": "Vault WebGL Graph",
            "views": [
                {
                    "path": "/",
                    "entrypoint": "SIDECAR_UI_ENTRYPOINT_AUX_PANE",
                    "title": "Vault WebGL Graph",
                }
            ],
        },
    }
    sidecar_server_code = (
        "#!/usr/bin/env python3\n"
        "# Copyright 2026 Google LLC\n"
        "#\n"
        '# Licensed under the Apache License, Version 2.0 (the "License");\n'
        "# you may not use this file except in compliance with the License.\n"
        "# You may obtain a copy of the License at\n"
        "#\n"
        "#     http://www.apache.org/licenses/LICENSE-2.0\n"
        "#\n"
        "# Unless required by applicable law or agreed to in writing, software\n"
        '# distributed under the License is distributed on an "AS IS" BASIS,\n'
        "# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.\n"
        "# See the License for the specific language governing permissions and\n"
        "# limitations under the License.\n"
        '"""UI Sidecar entrypoint for the Knowledge Compiler WebGL Graph Visualizer."""\n'
        "from __future__ import annotations\n"
        "import os\n"
        "import sys\n"
        "from pathlib import Path\n\n"
        "_plugin_scripts = Path(os.path.abspath(__file__)).parents[2] / 'scripts'\n"
        "if _plugin_scripts.is_dir() and str(_plugin_scripts) not in sys.path:\n"
        "    sys.path.insert(0, str(_plugin_scripts))\n\n"
        "import vault_graph  # noqa: E402\n\n"
        "if __name__ == '__main__':\n"
        "    for _stream in (sys.stdout, sys.stderr):\n"
        "        if hasattr(_stream, 'reconfigure'):\n"
        "            try:\n"
        "                _stream.reconfigure(encoding='utf-8', errors='replace')\n"
        "            except Exception:\n"
        "                pass\n"
        "    port = int(os.environ.get('ANTIGRAVITY_SIDECAR_WEB_PORT', '8765'))\n"
        "    vault = vault_graph.resolve_default_vault(None)\n"
        "    vault_graph.serve_vault_graph(vault, port=port, sidecar_mode=True)\n"
    )

    sidecar_dir = plugin_dir / "sidecars" / "vault_graph"
    src_sidecar_dir = root / "sidecars" / "vault_graph"
    src_launcher = src_sidecar_dir / "launcher.mjs"
    sidecar_installed = False
    if src_launcher.is_file():
        sidecar_dir.mkdir(parents=True, exist_ok=True)
        (sidecar_dir / "sidecar.json").write_text(
            json.dumps(sidecar_manifest, indent=2) + "\n", encoding="utf-8"
        )
        src_server_py = src_sidecar_dir / "server.py"
        srv_file = sidecar_dir / "server.py"
        if src_server_py.is_file() and src_server_py.resolve() != srv_file.resolve():
            _copy_file_writable(src_server_py, srv_file)
        else:
            srv_file.write_text(sidecar_server_code, encoding="utf-8")
        srv_file.chmod(0o750)
        for sc_asset in ("launcher.mjs", "preload.js"):
            src_asset = src_sidecar_dir / sc_asset
            dst_asset = sidecar_dir / sc_asset
            if src_asset.is_file() and src_asset.resolve() != dst_asset.resolve():
                _copy_file_writable(src_asset, dst_asset)
            elif sc_asset == "preload.js" and not dst_asset.is_file():
                dst_asset.write_text("window.sidecar = window.sidecar || {};\n", encoding="utf-8")
        sidecar_installed = True

    # Remove legacy standalone global sidecar copy so the host does not list duplicate
    # "Vault WebGL Graph" extensions (`knowledge-compiler/vault_graph` + `vault_graph`).
    home_resolved = (home_dir or Path.home()).expanduser().resolve()
    legacy_sidecar_dir = home_resolved / ".gemini" / "config" / "sidecars" / "vault_graph"
    if legacy_sidecar_dir.exists() and legacy_sidecar_dir.resolve() != sidecar_dir.resolve():
        shutil.rmtree(legacy_sidecar_dir)

    # 6b. Sync portable SKILL.md bundles into cross-agent skill directories
    # (Cursor, Gemini CLI, Codex, Copilot, OpenCode -> ~/.agents/skills;
    # Claude Code -> ~/.claude/skills; Hermes -> ~/.hermes/skills;
    # OpenClaw -> ~/.openclaw/skills). Skipped when --target-dir is passed without --agents.
    synced_agent_skill_dirs: dict[str, dict[str, Any]] = {}
    if target_plugin_dir is None or agents is not None:
        agent_skill_dirs = _resolve_agent_skill_dirs(home_resolved, detection, agents)
        for agent_skills_dir in agent_skill_dirs:
            if agent_skills_dir.resolve() == skills_dst.resolve():
                continue
            synced_agent_skill_dirs[str(agent_skills_dir)] = _sync_skills_to_agent_dir(
                skills_dst,
                agent_skills_dir,
                copied_skills,
                prefer_symlink=True,
            )

    # 7. Apply optional --enable-hooks / --disable-hooks toggle via vault_hooks
    hooks_result: dict | None = None
    _scripts_parent = str(Path(__file__).resolve().parent)
    if _scripts_parent not in sys.path:
        sys.path.insert(0, _scripts_parent)
    try:
        from . import vault_hooks  # type: ignore[import-not-found]
    except ImportError:
        try:
            import vault_hooks  # type: ignore[import-not-found,no-redef]
        except ImportError:
            from scripts import vault_hooks  # type: ignore[no-redef]

    if enable_hooks:
        grp = enable_hooks if isinstance(enable_hooks, str) else "all"
        hooks_result = vault_hooks.set_hooks_state(
            "enable",
            hooks_group=grp,
            scope="auto",
            plugin_dir=plugin_dir,
            home_dir=home_resolved,
        )
    elif disable_hooks:
        grp = disable_hooks if isinstance(disable_hooks, str) else "all"
        hooks_result = vault_hooks.set_hooks_state(
            "disable",
            hooks_group=grp,
            scope="auto",
            plugin_dir=plugin_dir,
            home_dir=home_resolved,
        )
    else:
        hooks_result = vault_hooks.get_hooks_status(
            plugin_dir=plugin_dir,
            home_dir=home_resolved,
        )

    return {
        "success": True,
        "plugin_dir": str(plugin_dir),
        "detection": detection,
        "copied_scripts": sorted(copied_scripts),
        "copied_skills": copied_skills,
        "sidecar_installed": sidecar_installed,
        "synced_agent_skill_dirs": synced_agent_skill_dirs,
        "hooks_status": hooks_result,
    }


def sync_repo_marketplace_bundle(repo_root: Path | None = None) -> dict:
    """Populate root-level Marketplace plugin layout (`plugin.json`, `hooks.json`, `assets/`, `sidecars/`, `skills/`)."""
    root = (repo_root or Path(__file__).resolve().parent.parent).resolve()

    # 1. Root plugin.json & .agents/hooks.json + root hooks.json
    (root / "plugin.json").write_text(
        json.dumps(MARKETPLACE_PLUGIN_MANIFEST, indent=2) + "\n", encoding="utf-8"
    )
    (root / "hooks.json").write_text(
        json.dumps(REPO_HOOKS_CONFIG, indent=2) + "\n", encoding="utf-8"
    )
    if (root / ".agents").is_dir():
        (root / ".agents" / "hooks.json").write_text(
            json.dumps(REPO_HOOKS_CONFIG, indent=2) + "\n", encoding="utf-8"
        )

    # 2. Root assets/logo.svg (keep existing animated crystal SVG if present)
    assets_dir = root / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    if not (assets_dir / "logo.svg").is_file():
        (assets_dir / "logo.svg").write_text(LOGO_SVG, encoding="utf-8")

    # 3. Root sidecars/vault_graph/
    sidecar_manifest = {
        "command": "node",
        "args": ["launcher.mjs"],
        "restart_policy": "always",
        "display_name": "Knowledge Graph",
        "description": "Interactive 2D/3D graph of your Open Knowledge Format wiki with a 21-note sample preview, search, and Markdown reader (v1.4.6).",
        "has_web_ui": True,
        "ui_config": {
            "display_name": "Vault WebGL Graph",
            "views": [
                {
                    "path": "/",
                    "entrypoint": "SIDECAR_UI_ENTRYPOINT_AUX_PANE",
                    "title": "Vault WebGL Graph",
                }
            ],
        },
    }
    sidecar_server_code = (
        "#!/usr/bin/env python3\n"
        "# Copyright 2026 Google LLC\n"
        "#\n"
        '# Licensed under the Apache License, Version 2.0 (the "License");\n'
        "# you may not use this file except in compliance with the License.\n"
        "# You may obtain a copy of the License at\n"
        "#\n"
        "#     http://www.apache.org/licenses/LICENSE-2.0\n"
        "#\n"
        "# Unless required by applicable law or agreed to in writing, software\n"
        '# distributed under the License is distributed on an "AS IS" BASIS,\n'
        "# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.\n"
        "# See the License for the specific language governing permissions and\n"
        "# limitations under the License.\n"
        '"""UI Sidecar entrypoint for the Knowledge Compiler WebGL Graph Visualizer."""\n'
        "from __future__ import annotations\n"
        "import os\n"
        "import sys\n"
        "from pathlib import Path\n\n"
        "_plugin_scripts = Path(os.path.abspath(__file__)).parents[2] / 'scripts'\n"
        "if _plugin_scripts.is_dir() and str(_plugin_scripts) not in sys.path:\n"
        "    sys.path.insert(0, str(_plugin_scripts))\n\n"
        "import vault_graph  # noqa: E402\n\n"
        "if __name__ == '__main__':\n"
        "    for _stream in (sys.stdout, sys.stderr):\n"
        "        if hasattr(_stream, 'reconfigure'):\n"
        "            try:\n"
        "                _stream.reconfigure(encoding='utf-8', errors='replace')\n"
        "            except Exception:\n"
        "                pass\n"
        "    port = int(os.environ.get('ANTIGRAVITY_SIDECAR_WEB_PORT', '8765'))\n"
        "    vault = vault_graph.resolve_default_vault(None)\n"
        "    vault_graph.serve_vault_graph(vault, port=port, sidecar_mode=True)\n"
    )
    sc_dir = root / "sidecars" / "vault_graph"
    sc_dir.mkdir(parents=True, exist_ok=True)
    (sc_dir / "sidecar.json").write_text(
        json.dumps(sidecar_manifest, indent=2) + "\n", encoding="utf-8"
    )
    sc_srv = sc_dir / "server.py"
    sc_srv.write_text(sidecar_server_code, encoding="utf-8")
    sc_srv.chmod(0o750)

    # 4. Treat root skills/ as canonical; never overwrite it from legacy .agents/skills/.
    skills_dst = root / "skills"
    skills_dst.mkdir(parents=True, exist_ok=True)
    canonical_folders = _discover_skill_folders(skills_dst)
    synced_skills: list[str] = []
    if canonical_folders:
        synced_skills = [folder.name for folder in canonical_folders]
    else:
        legacy_skills_src = root / ".agents" / "skills"
        for skill_folder in _discover_skill_folders(legacy_skills_src):
            target_skill = skills_dst / skill_folder.name
            if not target_skill.exists():
                shutil.copytree(skill_folder, target_skill)
                _ensure_tree_owner_writable(target_skill)
                synced_skills.append(skill_folder.name)
    _sync_embedded_skill_scripts(root / "scripts", skills_dst)

    return {"root": str(root), "synced_skills": synced_skills}


def main(argv: list[str] | None = None) -> int:
    for _stream in (sys.stdout, sys.stderr):
        _reconf = getattr(_stream, "reconfigure", None)
        if callable(_reconf):
            try:
                _reconf(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass
    parser = argparse.ArgumentParser(
        description=(
            "Install Knowledge Compiler global plugin and portable skills across "
            "Antigravity, Cursor, Gemini CLI, Claude Code, Codex, Copilot, "
            "OpenCode, Hermes Agent, and OpenClaw."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=str,
        default=None,
        help=(
            "Optional path to a local Knowledge Compiler repository clone "
            "containing skills/ and sidecars/."
        ),
    )
    parser.add_argument(
        "--target-dir",
        type=str,
        default=None,
        help="Optional override directory for canonical plugin installation.",
    )
    parser.add_argument(
        "--agents",
        type=str,
        default=None,
        help=(
            "Cross-agent skill targets: 'auto' (default, installs for detected harnesses), "
            "'all' (~/.agents/skills, ~/.claude/skills, ~/.hermes/skills, ~/.openclaw/skills), "
            "'antigravity'/'none', or comma-separated list "
            "(e.g. cursor,gemini,claude,codex,copilot,opencode,hermes,openclaw)."
        ),
    )
    parser.add_argument(
        "--sync-repo-bundle",
        action="store_true",
        help="Also populate root-level Marketplace bundle files (plugin.json, hooks.json, assets/, sidecars/, skills/).",
    )
    hook_toggle = parser.add_mutually_exclusive_group()
    hook_toggle.add_argument(
        "--enable-hooks",
        nargs="?",
        const="all",
        default=None,
        choices=("all", "sync", "wikiskill"),
        help="Enable lifecycle hooks after installing (all, sync, or wikiskill).",
    )
    hook_toggle.add_argument(
        "--disable-hooks",
        nargs="?",
        const="all",
        default=None,
        choices=("all", "sync", "wikiskill"),
        help="Disable lifecycle hooks after installing (all, sync, or wikiskill).",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root) if args.repo_root else None
    target = Path(args.target_dir) if args.target_dir else None
    result = install_global_plugin(
        repo_root=repo_root,
        target_plugin_dir=target,
        enable_hooks=args.enable_hooks,
        disable_hooks=args.disable_hooks,
        agents=args.agents,
    )
    if not result.get("success"):
        print(
            f"Error: {result.get('error', 'Plugin installation failed.')}",
            file=sys.stderr,
        )
        return 2
    if args.sync_repo_bundle:
        sync_repo_marketplace_bundle(repo_root=repo_root)
    det = result["detection"]

    harnesses = []
    if det.get(_LEGACY_HARNESS_KEY):
        harnesses.append("Host CLI")
    for key, label in (
        ("antigravity", "Antigravity"),
        ("cursor", "Cursor"),
        ("gemini_cli", "Gemini CLI"),
        ("claude_code", "Claude Code"),
        ("codex", "Codex"),
        ("copilot", "Copilot"),
        ("opencode", "OpenCode"),
        ("hermes", "Hermes"),
        ("openclaw", "OpenClaw"),
    ):
        if det.get(key):
            harnesses.append(label)
    if not harnesses:
        harnesses.append("Default (~/.gemini/config)")

    print("============================================================")
    print(" Knowledge Compiler — Universal Plugin Installer (v1.4.6)")
    print("============================================================")
    print(f" Detected Harnesses : {', '.join(harnesses)}")
    print(f" Plugin Directory   : {result['plugin_dir']}")
    print(f" Installed Skills   : {', '.join(result['copied_skills'])}")
    print(f" Installed Scripts  : {', '.join(result['copied_scripts'])}")
    synced_dirs = result.get("synced_agent_skill_dirs") or {}
    if synced_dirs:
        formatted = ", ".join(
            f"{d} ({info['mode']})" for d, info in synced_dirs.items()
        )
        print(f" Agent Skill Dirs   : {formatted}")
    print("============================================================")
    return 0


if __name__ == "__main__":
    sys.exit(main())
