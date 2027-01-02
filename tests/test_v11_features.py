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
"""Verification tests for Knowledge Compiler v1.1.0 features (Tracks 1-4)."""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import analyze_trace  # noqa: E402
import init_vault  # noqa: E402
import install_plugin  # noqa: E402
import skill_behavior_eval  # noqa: E402
import sync_patterns  # noqa: E402
import vault_graph  # noqa: E402
import vault_hooks  # noqa: E402
import vault_lint  # noqa: E402
import wikiskill_eval  # noqa: E402


def _run_vault_lint_cli(argv: list[str]) -> int:
    try:
        res = vault_lint.main(argv)
        return int(res) if isinstance(res, int) else 0
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1


def _restore_write_bits(root_dir: Path) -> None:
    if not root_dir.exists():
        return
    for cur_root, dirs, files in os.walk(root_dir, topdown=True):
        with contextlib.suppress(OSError):
            os.chmod(cur_root, 0o755)
        for d in dirs:
            with contextlib.suppress(OSError):
                os.chmod(os.path.join(cur_root, d), 0o755)
        for f in files:
            with contextlib.suppress(OSError):
                os.chmod(os.path.join(cur_root, f), 0o644)


def _strip_write_bits(root_dir: Path) -> None:
    for cur_root, dirs, files in os.walk(root_dir, topdown=False):
        for f in files:
            os.chmod(os.path.join(cur_root, f), 0o444)
        for d in dirs:
            os.chmod(os.path.join(cur_root, d), 0o555)
    os.chmod(root_dir, 0o555)


class TestV110Features(unittest.TestCase):
    """Comprehensive offline tests for Track 1-4 v1.1.0 capabilities."""

    def setUp(self) -> None:
        self.tmp_obj = tempfile.TemporaryDirectory(prefix="kc_v110_")
        self.tmp_dir = Path(self.tmp_obj.name)

    def tearDown(self) -> None:
        _restore_write_bits(self.tmp_dir)
        self.tmp_obj.cleanup()

    # ------------------------------------------------------------------
    # Track 1: Frictionless Hook Enablement & EROFS User-Scope Fallback
    # ------------------------------------------------------------------

    def test_vault_hooks_writable_plugin_and_cleanup(self) -> None:
        home_dir = self.tmp_dir / "home"
        cfg_dir = home_dir / ".gemini" / "config"
        cfg_dir.mkdir(parents=True)
        plugin_dir = self.tmp_dir / "plugin"
        plugin_dir.mkdir(parents=True)

        res_install = install_plugin.install_global_plugin(
            repo_root=REPO_ROOT,
            target_plugin_dir=plugin_dir,
            home_dir=home_dir,
        )
        self.assertTrue(res_install["success"])

        # Seed unrelated hook + stale kc-user-session-start mirror
        user_hooks = cfg_dir / "hooks.json"
        user_hooks.write_text(
            json.dumps(
                {
                    "personal-env-backup-sync": {"enabled": True, "SessionStart": []},
                    "kc-user-session-start": {"enabled": True, "SessionStart": []},
                }
            ),
            encoding="utf-8",
        )

        res_enable = vault_hooks.set_hooks_state(
            "enable",
            hooks_group="sync",
            scope="auto",
            plugin_dir=plugin_dir,
            config_dir=cfg_dir,
            home_dir=home_dir,
        )
        self.assertTrue(res_enable["success"])
        self.assertEqual(res_enable["applied_scope"], "plugin")
        self.assertTrue(res_enable["hooks"]["vault-session-start"]["plugin_enabled"])
        self.assertTrue(res_enable["hooks"]["vault-stop-hook"]["plugin_enabled"])
        self.assertFalse(res_enable["hooks"]["wikiskill-error-recorder"]["effective_enabled"])

        u_after = json.loads(user_hooks.read_text(encoding="utf-8"))
        self.assertIn("personal-env-backup-sync", u_after)
        self.assertNotIn("kc-user-session-start", u_after)

        # Upgrade preserves previously enabled hooks
        install_plugin.install_global_plugin(
            repo_root=REPO_ROOT,
            target_plugin_dir=plugin_dir,
            home_dir=home_dir,
        )
        hooks_after_upgrade = json.loads((plugin_dir / "hooks.json").read_text(encoding="utf-8"))
        self.assertTrue(hooks_after_upgrade["vault-session-start"]["enabled"])
        self.assertTrue(hooks_after_upgrade["vault-stop-hook"]["enabled"])
        self.assertFalse(hooks_after_upgrade["wikiskill-error-recorder"]["enabled"])

        # Explicit install_global_plugin(..., disable_hooks="all") disables all
        res_dis = install_plugin.install_global_plugin(
            repo_root=REPO_ROOT,
            target_plugin_dir=plugin_dir,
            home_dir=home_dir,
            disable_hooks="all",
        )
        self.assertFalse(res_dis["hooks_status"]["hooks"]["vault-session-start"]["effective_enabled"])

    def test_vault_hooks_readonly_erofs_fallback_preserves_unrelated(self) -> None:
        home_dir = self.tmp_dir / "home_ro"
        cfg_dir = home_dir / ".gemini" / "config"
        cfg_dir.mkdir(parents=True)
        user_hooks = cfg_dir / "hooks.json"
        user_hooks.write_text(
            json.dumps(
                {"personal-env-backup-sync": {"enabled": True, "SessionStart": [{"type": "command", "command": "true"}]}}
            ),
            encoding="utf-8",
        )

        plugin_dir = self.tmp_dir / "ro_plugin"
        install_plugin.install_global_plugin(
            repo_root=REPO_ROOT,
            target_plugin_dir=plugin_dir,
            home_dir=home_dir,
        )
        _strip_write_bits(plugin_dir)
        try:
            # Explicit plugin scope must fail cleanly when read-only
            err_plugin = vault_hooks.set_hooks_state(
                "enable",
                scope="plugin",
                plugin_dir=plugin_dir,
                config_dir=cfg_dir,
                home_dir=home_dir,
            )
            self.assertFalse(err_plugin["success"])
            self.assertTrue(err_plugin["is_readonly_plugin"])

            # Auto scope falls back cleanly to non-colliding kc-user-* keys
            res_auto = vault_hooks.set_hooks_state(
                "enable",
                hooks_group="all",
                scope="auto",
                plugin_dir=plugin_dir,
                config_dir=cfg_dir,
                home_dir=home_dir,
            )
            self.assertTrue(res_auto["success"], msg=res_auto)
            self.assertEqual(res_auto["applied_scope"], "user")
            self.assertTrue(res_auto["hooks"]["vault-session-start"]["effective_enabled"])
            self.assertTrue(res_auto["hooks"]["vault-stop-hook"]["effective_enabled"])
            self.assertTrue(res_auto["hooks"]["wikiskill-error-recorder"]["effective_enabled"])

            u_data = json.loads(user_hooks.read_text(encoding="utf-8"))
            self.assertIn("personal-env-backup-sync", u_data)
            self.assertTrue(u_data["kc-user-session-start"]["enabled"])
            self.assertTrue(u_data["kc-user-stop-hook"]["enabled"])
            self.assertTrue(u_data["kc-user-wikiskill-recorder"]["enabled"])

            # Selective disable + full disable keep unrelated hook intact
            vault_hooks.set_hooks_state(
                "disable",
                hooks_group="wikiskill",
                scope="auto",
                plugin_dir=plugin_dir,
                config_dir=cfg_dir,
                home_dir=home_dir,
            )
            u_mid = json.loads(user_hooks.read_text(encoding="utf-8"))
            self.assertNotIn("kc-user-wikiskill-recorder", u_mid)
            self.assertIn("kc-user-session-start", u_mid)
            self.assertIn("personal-env-backup-sync", u_mid)

            vault_hooks.set_hooks_state(
                "disable",
                hooks_group="all",
                scope="auto",
                plugin_dir=plugin_dir,
                config_dir=cfg_dir,
                home_dir=home_dir,
            )
            u_end = json.loads(user_hooks.read_text(encoding="utf-8"))
            self.assertNotIn("kc-user-session-start", u_end)
            self.assertNotIn("kc-user-stop-hook", u_end)
            self.assertIn("personal-env-backup-sync", u_end)
        finally:
            _restore_write_bits(plugin_dir)

    def test_install_global_plugin_without_target_dir_uses_gemini_config_plugins(self) -> None:
        home_dir = self.tmp_dir / "home_default_install"
        home_dir.mkdir(parents=True)

        res = install_plugin.install_global_plugin(
            repo_root=REPO_ROOT,
            home_dir=home_dir,
        )
        expected_plugin_dir = (
            home_dir / ".gemini" / "config" / "plugins" / "knowledge-compiler"
        ).resolve()

        self.assertTrue(res["success"])
        self.assertEqual(res["plugin_dir"], str(expected_plugin_dir))
        self.assertTrue((expected_plugin_dir / "plugin.json").is_file())
        self.assertTrue((expected_plugin_dir / "hooks.json").is_file())
        self.assertFalse((home_dir / ".agent" / "plugins").exists())
        # Auto mode on a clean home without Cursor/Claude/Codex/Gemini CLI/Hermes
        # must not clutter extra cross-agent skill directories.
        self.assertEqual(res["synced_agent_skill_dirs"], {})
        self.assertFalse((home_dir / ".agents" / "skills").exists())
        hooks_data = json.loads((expected_plugin_dir / "hooks.json").read_text(encoding="utf-8"))
        for hook_id in vault_hooks.HOOK_DEFS:
            self.assertFalse(hooks_data[hook_id]["enabled"], msg=hook_id)
        if sys.platform != "win32":
            session_cmd = hooks_data["vault-session-start"]["SessionStart"][0]["command"]
            self.assertIn(
                "~/.gemini/config/plugins/knowledge-compiler/scripts/hooks/session_sync.py",
                session_cmd,
            )

    def test_install_global_plugin_auto_detects_and_links_cross_agent_harnesses(self) -> None:
        home_dir = self.tmp_dir / "home_multi_agent"
        (home_dir / ".cursor").mkdir(parents=True)
        (home_dir / ".claude").mkdir(parents=True)
        (home_dir / ".hermes").mkdir(parents=True)
        (home_dir / ".openclaw").mkdir(parents=True)
        (home_dir / ".config" / "opencode").mkdir(parents=True)
        (home_dir / ".gemini" / "extensions").mkdir(parents=True)
        (home_dir / ".codex").mkdir(parents=True)

        # Seed a custom unrelated user skill in ~/.agents/skills/ingest to verify
        # we NEVER clobber a non-Knowledge-Compiler user skill directory.
        custom_dir = home_dir / ".agents" / "skills" / "ingest"
        custom_dir.mkdir(parents=True)
        (custom_dir / "SKILL.md").write_text(
            "---\nname: ingest\ndescription: Custom unrelated ingest helper.\n---\n",
            encoding="utf-8",
        )

        det = install_plugin.detect_installed_harnesses(home_dir=home_dir)
        for key in (
            "cursor",
            "claude_code",
            "hermes",
            "openclaw",
            "opencode",
            "gemini_cli",
            "codex",
        ):
            self.assertTrue(det[key], msg=key)

        res = install_plugin.install_global_plugin(
            repo_root=REPO_ROOT,
            home_dir=home_dir,
        )
        self.assertTrue(res["success"])
        synced = res["synced_agent_skill_dirs"]
        agents_skills = (home_dir / ".agents" / "skills").resolve()
        claude_skills = (home_dir / ".claude" / "skills").resolve()
        hermes_skills = (home_dir / ".hermes" / "skills").resolve()
        openclaw_skills = (home_dir / ".openclaw" / "skills").resolve()
        self.assertIn(str(agents_skills), synced)
        self.assertIn(str(claude_skills), synced)
        self.assertIn(str(hermes_skills), synced)
        self.assertIn(str(openclaw_skills), synced)

        # Custom unrelated 'ingest' skill was preserved untouched; KC skills were linked.
        self.assertIn("ingest", synced[str(agents_skills)]["skipped_conflicts"])
        self.assertIn(
            "Custom unrelated ingest helper.",
            (custom_dir / "SKILL.md").read_text(encoding="utf-8"),
        )
        canonical_lint = (
            home_dir / ".gemini" / "config" / "plugins" / "knowledge-compiler" / "skills" / "vault-lint"
        ).resolve()
        for target_root in (agents_skills, claude_skills, hermes_skills, openclaw_skills):
            lint_entry = target_root / "vault-lint"
            self.assertTrue((lint_entry / "SKILL.md").is_file(), msg=str(lint_entry))
            if sys.platform != "win32":
                self.assertTrue(lint_entry.is_symlink(), msg=str(lint_entry))
                self.assertEqual(lint_entry.resolve(), canonical_lint)

        # Verify OpenCode-only machine links ~/.agents/skills/ automatically.
        opencode_home = self.tmp_dir / "home_opencode_only"
        (opencode_home / ".config" / "opencode").mkdir(parents=True)
        oc_res = install_plugin.install_global_plugin(
            repo_root=REPO_ROOT,
            home_dir=opencode_home,
        )
        self.assertEqual(
            list(oc_res["synced_agent_skill_dirs"].keys()),
            [str((opencode_home / ".agents" / "skills").resolve())],
        )

    def test_install_global_plugin_agents_all_and_windows_fallback_chain(self) -> None:
        # 1. Windows without symlink privilege: falls back to NTFS directory junction.
        home_junc = self.tmp_dir / "home_win_junction"
        home_junc.mkdir(parents=True)
        created_junctions: list[tuple[Path, Path]] = []

        def _fake_junction(src: Path, dst: Path) -> bool:
            created_junctions.append((src, dst))
            dst.mkdir(parents=True, exist_ok=True)
            (dst / "SKILL.md").write_text(
                (src / "SKILL.md").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            return True

        with (
            mock.patch.object(install_plugin.sys, "platform", "win32"),
            mock.patch.object(
                install_plugin.os,
                "symlink",
                side_effect=OSError(1314, "A required privilege is not held"),
            ),
            mock.patch.object(
                install_plugin, "_create_windows_junction", side_effect=_fake_junction
            ),
        ):
            res_junc = install_plugin.install_global_plugin(
                repo_root=REPO_ROOT,
                home_dir=home_junc,
                agents="all",
            )
        self.assertTrue(res_junc["success"])
        self.assertTrue(created_junctions)
        for rel in (
            (".agents", "skills"),
            (".claude", "skills"),
            (".hermes", "skills"),
            (".openclaw", "skills"),
        ):
            sdir = (home_junc / rel[0] / rel[1]).resolve()
            self.assertIn(str(sdir), res_junc["synced_agent_skill_dirs"])
            self.assertEqual(
                res_junc["synced_agent_skill_dirs"][str(sdir)]["mode"], "junction"
            )
            self.assertTrue((sdir / "vault-lint" / "SKILL.md").is_file())

        # 2. Windows when both symlink and junction fail (e.g. FAT32/exFAT): copy fallback.
        home_dir = self.tmp_dir / "home_agents_all"
        home_dir.mkdir(parents=True)

        with (
            mock.patch.object(install_plugin.sys, "platform", "win32"),
            mock.patch.object(
                install_plugin.os,
                "symlink",
                side_effect=OSError(1314, "A required privilege is not held"),
            ),
            mock.patch.object(
                install_plugin, "_create_windows_junction", return_value=False
            ),
        ):
            res = install_plugin.install_global_plugin(
                repo_root=REPO_ROOT,
                home_dir=home_dir,
                agents="all",
            )
        self.assertTrue(res["success"])
        for rel in (
            (".agents", "skills"),
            (".claude", "skills"),
            (".hermes", "skills"),
            (".openclaw", "skills"),
        ):
            sdir = (home_dir / rel[0] / rel[1]).resolve()
            self.assertIn(str(sdir), res["synced_agent_skill_dirs"])
            self.assertEqual(res["synced_agent_skill_dirs"][str(sdir)]["mode"], "copy")
            self.assertTrue((sdir / "vault-lint" / "SKILL.md").is_file())
            self.assertFalse((sdir / "vault-lint").is_symlink())

        with self.assertRaises(ValueError):
            install_plugin.install_global_plugin(
                repo_root=REPO_ROOT,
                home_dir=home_dir,
                agents="nonexistent-harness",
            )

    def test_windows_junction_upgrade_unlinks_without_rmtree_and_preserves_foreign(self) -> None:
        plugin_skills = self.tmp_dir / "plugin_skills"
        for name in ("ingest", "vault-lint"):
            d = plugin_skills / name
            d.mkdir(parents=True)
            (d / "SKILL.md").write_text(
                f"---\nname: {name}\ndescription: Knowledge Compiler {name}\n---\n",
                encoding="utf-8",
            )
        foreign_target = self.tmp_dir / "foreign_ingest"
        foreign_target.mkdir(parents=True)
        (foreign_target / "SKILL.md").write_text(
            "---\nname: ingest\ndescription: Custom unrelated user workflow.\n---\n",
            encoding="utf-8",
        )
        old_kc_target = self.tmp_dir / "old_kc_lint"
        old_kc_target.mkdir(parents=True)
        (old_kc_target / "SKILL.md").write_text(
            "---\nname: vault-lint\ndescription: Old Knowledge Compiler vault_lint.\n---\n",
            encoding="utf-8",
        )

        agent_dir = self.tmp_dir / "agents_skills"
        agent_dir.mkdir(parents=True)
        dst_ingest = agent_dir / "ingest"
        dst_lint = agent_dir / "vault-lint"
        dst_ingest.mkdir()
        dst_lint.mkdir()

        junc_targets = {
            dst_ingest: foreign_target,
            dst_lint: old_kc_target,
        }
        removed_via_rmdir: list[Path] = []
        created_juncs: list[tuple[Path, Path]] = []

        def _fake_is_junc(p: Path) -> bool:
            return p in junc_targets and p.exists()

        real_readlink = os.readlink

        def _fake_readlink(p: Path | str) -> str:
            path_obj = Path(p)
            if path_obj in junc_targets:
                return "\\\\?\\" + str(junc_targets[path_obj])
            return real_readlink(p)

        real_rmdir = os.rmdir

        def _fake_rmdir(p: Path | str) -> None:
            path_obj = Path(p)
            removed_via_rmdir.append(path_obj)
            real_rmdir(path_obj)

        def _fake_create_junc(src: Path, dst: Path) -> bool:
            created_juncs.append((src, dst))
            dst.mkdir(parents=True, exist_ok=True)
            return True

        with (
            mock.patch.object(install_plugin.sys, "platform", "win32"),
            mock.patch.object(install_plugin, "_is_junction", side_effect=_fake_is_junc),
            mock.patch.object(install_plugin.os, "readlink", side_effect=_fake_readlink),
            mock.patch.object(install_plugin.os, "rmdir", side_effect=_fake_rmdir),
            mock.patch.object(
                install_plugin.shutil,
                "rmtree",
                side_effect=AssertionError("rmtree must never be called on a junction"),
            ),
            mock.patch.object(
                install_plugin.os,
                "symlink",
                side_effect=OSError(1314, "A required privilege is not held"),
            ),
            mock.patch.object(
                install_plugin, "_create_windows_junction", side_effect=_fake_create_junc
            ),
        ):
            res = install_plugin._sync_skills_to_agent_dir(
                plugin_skills,
                agent_dir,
                ["ingest", "vault-lint"],
                prefer_symlink=True,
            )

        self.assertEqual(res["skipped_conflicts"], ["ingest"])
        self.assertEqual(res["skills"], ["vault-lint"])
        self.assertEqual(res["mode"], "junction")
        self.assertEqual(removed_via_rmdir, [dst_lint])
        self.assertTrue((foreign_target / "SKILL.md").is_file())
        self.assertTrue((old_kc_target / "SKILL.md").is_file())
        self.assertEqual(
            created_juncs, [((plugin_skills / "vault-lint").resolve(), dst_lint)]
        )

    def test_install_global_plugin_preserves_unrelated_skill_symlinks(self) -> None:
        if sys.platform == "win32":
            self.skipTest("POSIX symlink test")
        home_dir = self.tmp_dir / "home_symlink_guard"
        (home_dir / ".claude" / "skills").mkdir(parents=True)
        (home_dir / ".hermes" / "skills").mkdir(parents=True)

        # Simulate `npx skills add` unrelated skill in ~/.agents/skills/ingest and
        # a Claude symlink `~/.claude/skills/ingest -> ~/.agents/skills/ingest`.
        custom_agents_ingest = home_dir / ".agents" / "skills" / "ingest"
        custom_agents_ingest.mkdir(parents=True)
        (custom_agents_ingest / "SKILL.md").write_text(
            "---\nname: ingest\ndescription: Custom user-123 pipeline.\n---\n",
            encoding="utf-8",
        )
        claude_ingest = home_dir / ".claude" / "skills" / "ingest"
        try:
            claude_ingest.symlink_to(custom_agents_ingest, target_is_directory=True)
        except OSError:
            self.skipTest("Symlink creation requires elevated privileges on Windows")

        # Stale live KC symlink should refresh to the canonical installed skill.
        stale_kc_lint = self.tmp_dir / "old_kc_clone" / "skills" / "vault-lint"
        stale_kc_lint.mkdir(parents=True)
        (stale_kc_lint / "SKILL.md").write_text(
            "---\nname: vault-lint\ndescription: Old Knowledge Compiler lint.\n---\n",
            encoding="utf-8",
        )
        claude_lint = home_dir / ".claude" / "skills" / "vault-lint"
        claude_lint.symlink_to(stale_kc_lint, target_is_directory=True)

        # Dangling KC symlink refreshes; dangling non-KC symlink is preserved.
        dangling_kc_lint = home_dir / ".hermes" / "skills" / "vault-lint"
        dangling_kc_lint.symlink_to(
            self.tmp_dir / "removed" / "knowledge-compiler" / "skills" / "vault-lint",
            target_is_directory=True,
        )
        dangling_custom_target = self.tmp_dir / "removed" / "custom_repo" / "ingest"
        dangling_custom_ingest = home_dir / ".hermes" / "skills" / "ingest"
        dangling_custom_ingest.symlink_to(
            dangling_custom_target, target_is_directory=True
        )

        res = install_plugin.install_global_plugin(
            repo_root=REPO_ROOT,
            home_dir=home_dir,
        )
        self.assertTrue(res["success"])
        synced = res["synced_agent_skill_dirs"]
        claude_dir = str((home_dir / ".claude" / "skills").resolve())
        hermes_dir = str((home_dir / ".hermes" / "skills").resolve())

        self.assertIn("ingest", synced[claude_dir]["skipped_conflicts"])
        self.assertTrue(claude_ingest.is_symlink())
        self.assertEqual(claude_ingest.resolve(), custom_agents_ingest.resolve())

        canonical_lint = (
            home_dir
            / ".gemini"
            / "config"
            / "plugins"
            / "knowledge-compiler"
            / "skills"
            / "vault-lint"
        ).resolve()
        self.assertIn("vault-lint", synced[claude_dir]["skills"])
        self.assertNotIn("vault-lint", synced[claude_dir]["skipped_conflicts"])
        self.assertTrue(claude_lint.is_symlink())
        self.assertEqual(claude_lint.resolve(), canonical_lint)

        self.assertIn("vault-lint", synced[hermes_dir]["skills"])
        self.assertTrue(dangling_kc_lint.is_symlink())
        self.assertEqual(dangling_kc_lint.resolve(), canonical_lint)

        self.assertIn("ingest", synced[hermes_dir]["skipped_conflicts"])
        self.assertTrue(dangling_custom_ingest.is_symlink())
        self.assertEqual(os.readlink(dangling_custom_ingest), str(dangling_custom_target))

    def test_install_global_plugin_fails_closed_on_wheel_root_without_assets(self) -> None:
        site_packages = self.tmp_dir / "venv" / "lib" / "python3.12" / "site-packages"
        (site_packages / "scripts" / "hooks").mkdir(parents=True)
        (site_packages / "scripts" / "install_plugin.py").write_text(
            "# wheel-installed script\n", encoding="utf-8"
        )
        home_dir = self.tmp_dir / "home_wheel_fail_closed"
        home_dir.mkdir(parents=True)
        target_dir = home_dir / ".gemini" / "config" / "plugins" / "knowledge-compiler"

        clean_env = {k: v for k, v in os.environ.items() if k != "KC_PLUGIN_DIR"}
        clean_env["HOME"] = str(home_dir)
        clean_env["USERPROFILE"] = str(home_dir)

        with (
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch.object(
                install_plugin,
                "__file__",
                str(site_packages / "scripts" / "install_plugin.py"),
            ),
        ):
            res = install_plugin.install_global_plugin(home_dir=home_dir)
            self.assertFalse(res["success"])
            self.assertIn("--repo-root", res["error"])
            self.assertFalse(target_dir.exists())
            self.assertFalse(
                (target_dir / "sidecars" / "vault_graph" / "sidecar.json").exists()
            )

            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc = install_plugin.main(["--target-dir", str(target_dir)])
            self.assertNotEqual(rc, 0)
            self.assertIn("git clone", stderr_buf.getvalue())
            self.assertFalse(target_dir.exists())
            self.assertFalse(
                (target_dir / "sidecars" / "vault_graph" / "sidecar.json").exists()
            )

        # Minimal synthetic repo with skills/ but no sidecars/vault_graph/launcher.mjs
        # still installs skills cleanly and never writes a broken sidecar.json.
        minimal_repo = self.tmp_dir / "minimal_no_sidecar_repo"
        (minimal_repo / "scripts" / "hooks").mkdir(parents=True)
        (minimal_repo / "skills" / "ingest").mkdir(parents=True)
        (minimal_repo / "skills" / "ingest" / "SKILL.md").write_text(
            "---\nname: ingest\ndescription: Synthetic skill.\n---\n",
            encoding="utf-8",
        )
        minimal_target = self.tmp_dir / "minimal_plugin_out"
        minimal_res = install_plugin.install_global_plugin(
            repo_root=minimal_repo,
            target_plugin_dir=minimal_target,
            home_dir=home_dir,
        )
        self.assertTrue(minimal_res["success"])
        self.assertFalse(minimal_res["sidecar_installed"])
        self.assertFalse(
            (minimal_target / "sidecars" / "vault_graph" / "sidecar.json").exists()
        )

    def test_install_global_plugin_prefers_canonical_skills_and_passes_contracts(self) -> None:
        home_dir = self.tmp_dir / "home_skill_contracts"
        home_dir.mkdir(parents=True)
        plugin_dir = self.tmp_dir / "installed_plugin_contracts"

        res = install_plugin.install_global_plugin(
            repo_root=REPO_ROOT,
            target_plugin_dir=plugin_dir,
            home_dir=home_dir,
        )
        self.assertTrue(res["success"])

        suite = json.loads(
            (REPO_ROOT / "benchmarks" / "skill_behavior_eval.json").read_text(encoding="utf-8")
        )
        baseline = json.loads(
            (REPO_ROOT / "benchmarks" / "skill_behavior_baseline.json").read_text(encoding="utf-8")
        )
        contracts = skill_behavior_eval._evaluate_skill_contracts(plugin_dir, suite["skills"])
        self.assertEqual(len(contracts), 8)
        self.assertTrue(
            all(item["passed"] for item in contracts),
            msg=json.dumps(contracts, indent=2),
        )
        drift = [
            item["skill"]
            for item in contracts
            if item["sha256"] != baseline["skills"][item["skill"]]["sha256"]
        ]
        self.assertEqual(drift, [])

        # Synthetic repo containing both canonical skills/ and stale .agents/skills/
        # must install canonical skills/; fallback applies only when skills/ has none.
        dual_repo = self.tmp_dir / "dual_skills_repo"
        (dual_repo / "scripts" / "hooks").mkdir(parents=True)
        (dual_repo / "skills" / "ingest").mkdir(parents=True)
        (dual_repo / ".agents" / "skills" / "ingest").mkdir(parents=True)
        (dual_repo / "skills" / "ingest" / "SKILL.md").write_text(
            "---\nname: ingest\ndescription: Canonical skill.\n---\nCANONICAL_MARKER\n",
            encoding="utf-8",
        )
        (dual_repo / ".agents" / "skills" / "ingest" / "SKILL.md").write_text(
            "---\nname: ingest\ndescription: Legacy stale skill.\n---\nSTALE_MARKER\n",
            encoding="utf-8",
        )
        dual_out = self.tmp_dir / "dual_plugin_out"
        dual_res = install_plugin.install_global_plugin(
            repo_root=dual_repo,
            target_plugin_dir=dual_out,
            home_dir=home_dir,
        )
        self.assertTrue(dual_res["success"])
        installed_ingest = (dual_out / "skills" / "ingest" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("CANONICAL_MARKER", installed_ingest)
        self.assertNotIn("STALE_MARKER", installed_ingest)

        # Legacy-only repo without canonical skills/ still falls back cleanly.
        legacy_repo = self.tmp_dir / "legacy_only_repo"
        (legacy_repo / "scripts" / "hooks").mkdir(parents=True)
        (legacy_repo / ".agents" / "skills" / "ingest").mkdir(parents=True)
        (legacy_repo / ".agents" / "skills" / "ingest" / "SKILL.md").write_text(
            "---\nname: ingest\ndescription: Legacy fallback skill.\n---\nLEGACY_FALLBACK\n",
            encoding="utf-8",
        )
        legacy_out = self.tmp_dir / "legacy_plugin_out"
        legacy_res = install_plugin.install_global_plugin(
            repo_root=legacy_repo,
            target_plugin_dir=legacy_out,
            home_dir=home_dir,
        )
        self.assertTrue(legacy_res["success"])
        self.assertIn(
            "LEGACY_FALLBACK",
            (legacy_out / "skills" / "ingest" / "SKILL.md").read_text(encoding="utf-8"),
        )

    def test_install_global_plugin_succeeds_against_readonly_repo_root(self) -> None:
        ro_repo = self.tmp_dir / "readonly_repo"
        (ro_repo / "scripts" / "hooks").mkdir(parents=True)
        (ro_repo / "rules").mkdir(parents=True)
        (ro_repo / "assets").mkdir(parents=True)
        (ro_repo / "sidecars" / "vault_graph").mkdir(parents=True)
        (ro_repo / "skills" / "ingest" / "scripts").mkdir(parents=True)
        (ro_repo / "skills" / "wikiskill" / "scripts").mkdir(parents=True)
        (ro_repo / ".agents" / "skills" / "ingest" / "scripts").mkdir(parents=True)
        (ro_repo / ".agents" / "skills" / "wikiskill" / "scripts").mkdir(parents=True)

        canonical_extract = "# canonical extract_source sentinel\n"
        canonical_trace = "# canonical analyze_trace sentinel\n"
        stale_embedded = "# stale embedded copy that must never be written in repo_root\n"
        (ro_repo / "scripts" / "extract_source.py").write_text(canonical_extract, encoding="utf-8")
        (ro_repo / "scripts" / "analyze_trace.py").write_text(canonical_trace, encoding="utf-8")
        (ro_repo / "scripts" / "hooks" / "session_sync.py").write_text("# hook\n", encoding="utf-8")
        (ro_repo / "rules" / "AGENTS.md").write_text("# Rule\n", encoding="utf-8")
        (ro_repo / "STABILITY.md").write_text("# Stability\n", encoding="utf-8")
        (ro_repo / "assets" / "logo.svg").write_text("<svg/>\n", encoding="utf-8")
        (ro_repo / "sidecars" / "vault_graph" / "launcher.mjs").write_text("// launcher\n", encoding="utf-8")
        (ro_repo / "sidecars" / "vault_graph" / "server.py").write_text("# server\n", encoding="utf-8")
        (ro_repo / "skills" / "ingest" / "SKILL.md").write_text(
            "---\nname: ingest\ndescription: Synthetic ingest.\n---\n", encoding="utf-8"
        )
        (ro_repo / "skills" / "wikiskill" / "SKILL.md").write_text(
            "---\nname: wikiskill\ndescription: Synthetic wikiskill.\n---\n", encoding="utf-8"
        )
        for rel_embedded in (
            "skills/ingest/scripts/extract_source.py",
            "skills/wikiskill/scripts/analyze_trace.py",
            ".agents/skills/ingest/scripts/extract_source.py",
            ".agents/skills/wikiskill/scripts/analyze_trace.py",
        ):
            (ro_repo / rel_embedded).write_text(stale_embedded, encoding="utf-8")

        home_dir = self.tmp_dir / "home_readonly"
        home_dir.mkdir(parents=True)
        plugin_dir = self.tmp_dir / "plugin_from_readonly"

        _strip_write_bits(ro_repo)
        try:
            # Verify both initial install and idempotent upgrade succeed on read-only repo_root.
            res1 = install_plugin.install_global_plugin(
                repo_root=ro_repo,
                target_plugin_dir=plugin_dir,
                home_dir=home_dir,
            )
            res2 = install_plugin.install_global_plugin(
                repo_root=ro_repo,
                target_plugin_dir=plugin_dir,
                home_dir=home_dir,
            )
            self.assertTrue(res1["success"])
            self.assertTrue(res2["success"])
            self.assertEqual(
                (plugin_dir / "skills" / "ingest" / "scripts" / "extract_source.py").read_text(
                    encoding="utf-8"
                ),
                canonical_extract,
            )
            self.assertEqual(
                (plugin_dir / "skills" / "wikiskill" / "scripts" / "analyze_trace.py").read_text(
                    encoding="utf-8"
                ),
                canonical_trace,
            )
        finally:
            _restore_write_bits(ro_repo)

        # repo_root embedded copies must remain completely untouched.
        for rel_embedded in (
            "skills/ingest/scripts/extract_source.py",
            "skills/wikiskill/scripts/analyze_trace.py",
            ".agents/skills/ingest/scripts/extract_source.py",
            ".agents/skills/wikiskill/scripts/analyze_trace.py",
        ):
            self.assertEqual(
                (ro_repo / rel_embedded).read_text(encoding="utf-8"),
                stale_embedded,
                msg=f"install_global_plugin unexpectedly mutated repo_root/{rel_embedded}",
            )

    def test_sync_repo_marketplace_bundle_preserves_canonical_skills(self) -> None:
        sync_repo = self.tmp_dir / "sync_bundle_repo"
        shutil.copytree(REPO_ROOT / "skills", sync_repo / "skills")
        shutil.copytree(REPO_ROOT / "scripts", sync_repo / "scripts")
        if (REPO_ROOT / ".agents" / "skills").is_dir():
            shutil.copytree(REPO_ROOT / ".agents" / "skills", sync_repo / ".agents" / "skills")
        else:
            stale_lint = sync_repo / ".agents" / "skills" / "vault-lint"
            stale_lint.mkdir(parents=True)
            (stale_lint / "SKILL.md").write_text(
                "---\nname: vault-lint\ndescription: Stale legacy skill.\n---\n"
                "## [YYYY-MM-DD] stale legacy heading\n",
                encoding="utf-8",
            )

        sync_res = install_plugin.sync_repo_marketplace_bundle(repo_root=sync_repo)
        self.assertIn("vault-lint", sync_res["synced_skills"])
        self.assertIn("ingest", sync_res["synced_skills"])

        suite = json.loads(
            (REPO_ROOT / "benchmarks" / "skill_behavior_eval.json").read_text(encoding="utf-8")
        )
        baseline = json.loads(
            (REPO_ROOT / "benchmarks" / "skill_behavior_baseline.json").read_text(encoding="utf-8")
        )
        contracts = skill_behavior_eval._evaluate_skill_contracts(sync_repo, suite["skills"])
        self.assertEqual(len(contracts), 8)
        self.assertTrue(
            all(item["passed"] for item in contracts),
            msg=json.dumps(contracts, indent=2),
        )
        drift = [
            item["skill"]
            for item in contracts
            if item["sha256"] != baseline["skills"][item["skill"]]["sha256"]
        ]
        self.assertEqual(drift, [])

        # Bootstrapping a legacy repo without canonical skills/ still copies .agents/skills/.
        bootstrap_repo = self.tmp_dir / "sync_bootstrap_repo"
        (bootstrap_repo / ".agents" / "skills" / "ingest").mkdir(parents=True)
        (bootstrap_repo / ".agents" / "skills" / "ingest" / "SKILL.md").write_text(
            "---\nname: ingest\ndescription: Bootstrapped legacy skill.\n---\n",
            encoding="utf-8",
        )
        boot_res = install_plugin.sync_repo_marketplace_bundle(repo_root=bootstrap_repo)
        self.assertEqual(boot_res["synced_skills"], ["ingest"])
        self.assertTrue((bootstrap_repo / "skills" / "ingest" / "SKILL.md").is_file())

    def test_vault_hooks_main_enable_without_plugin_dir_targets_installed_global_plugin(self) -> None:
        home_dir = self.tmp_dir / "home_hooks_enable"
        home_dir.mkdir(parents=True)
        fake_repo = self.tmp_dir / "source_clone"
        (fake_repo / "scripts").mkdir(parents=True)
        (fake_repo / "scripts" / "vault_hooks.py").write_text("# clone sentinel\n", encoding="utf-8")
        repo_hooks_path = fake_repo / "hooks.json"
        repo_hooks_path.write_text(
            json.dumps(install_plugin.REPO_HOOKS_CONFIG, indent=2) + "\n",
            encoding="utf-8",
        )
        original_repo_hooks = repo_hooks_path.read_text(encoding="utf-8")

        install_res = install_plugin.install_global_plugin(
            repo_root=REPO_ROOT,
            home_dir=home_dir,
        )
        expected_plugin_dir = (
            home_dir / ".gemini" / "config" / "plugins" / "knowledge-compiler"
        ).resolve()
        self.assertEqual(install_res["plugin_dir"], str(expected_plugin_dir))

        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("KC_PLUGIN_DIR", "KC_HOOKS_CONFIG_DIR")
        }
        clean_env["HOME"] = str(home_dir)
        clean_env["USERPROFILE"] = str(home_dir)

        stdout_buf = io.StringIO()
        with (
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch.object(vault_hooks, "__file__", str(fake_repo / "scripts" / "vault_hooks.py")),
            contextlib.redirect_stdout(stdout_buf),
        ):
            rc = vault_hooks.main(["enable"])

        self.assertEqual(rc, 0)
        self.assertIn(str(expected_plugin_dir / "hooks.json"), stdout_buf.getvalue())
        installed_hooks = json.loads(
            (expected_plugin_dir / "hooks.json").read_text(encoding="utf-8")
        )
        for hook_id in vault_hooks.HOOK_DEFS:
            self.assertTrue(installed_hooks[hook_id]["enabled"], msg=hook_id)
        self.assertEqual(repo_hooks_path.read_text(encoding="utf-8"), original_repo_hooks)

    def test_resolve_plugin_dir_precedence_and_fallbacks(self) -> None:
        fake_repo = self.tmp_dir / "fallback_clone"
        (fake_repo / "scripts").mkdir(parents=True)
        (fake_repo / "scripts" / "vault_hooks.py").write_text("# clone sentinel\n", encoding="utf-8")

        empty_home = self.tmp_dir / "empty_home"
        empty_home.mkdir(parents=True)
        clean_env = {k: v for k, v in os.environ.items() if k != "KC_PLUGIN_DIR"}
        clean_env["HOME"] = str(empty_home)
        clean_env["USERPROFILE"] = str(empty_home)

        with (
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch.object(vault_hooks, "__file__", str(fake_repo / "scripts" / "vault_hooks.py")),
        ):
            self.assertEqual(vault_hooks.resolve_plugin_dir(None), fake_repo.resolve())

            global_dir = empty_home / ".gemini" / "config" / "plugins" / "knowledge-compiler"
            global_dir.mkdir(parents=True)
            self.assertEqual(vault_hooks.resolve_plugin_dir(None), fake_repo.resolve())

            (global_dir / "plugin.json").write_text("{}\n", encoding="utf-8")
            self.assertEqual(vault_hooks.resolve_plugin_dir(None), global_dir.resolve())

            env_override = self.tmp_dir / "env_override"
            arg_override = self.tmp_dir / "arg_override"
            env_override.mkdir()
            arg_override.mkdir()
            with mock.patch.dict(os.environ, {"KC_PLUGIN_DIR": str(env_override)}):
                self.assertEqual(vault_hooks.resolve_plugin_dir(None), env_override.resolve())
                self.assertEqual(vault_hooks.resolve_plugin_dir(arg_override), arg_override.resolve())

        sym_home = self.tmp_dir / "sym_home"
        sym_parent = sym_home / ".gemini" / "config" / "plugins"
        sym_parent.mkdir(parents=True)
        real_target = self.tmp_dir / "sym_target"
        real_target.mkdir()
        (real_target / "hooks.json").write_text("{}\n", encoding="utf-8")
        try:
            (sym_parent / "knowledge-compiler").symlink_to(
                real_target, target_is_directory=True
            )
        except OSError:
            pass
        else:
            sym_env = {k: v for k, v in os.environ.items() if k != "KC_PLUGIN_DIR"}
            sym_env["HOME"] = str(sym_home)
            sym_env["USERPROFILE"] = str(sym_home)
            with (
                mock.patch.dict(os.environ, sym_env, clear=True),
                mock.patch.object(
                    vault_hooks, "__file__", str(fake_repo / "scripts" / "vault_hooks.py")
                ),
            ):
                self.assertEqual(vault_hooks.resolve_plugin_dir(None), fake_repo.resolve())

    # ------------------------------------------------------------------
    # Track 2: Graduated /wikiskill (`analyze_trace --propose` & `wikiskill_eval`)
    # ------------------------------------------------------------------

    def test_analyze_trace_propose_redacts_secrets_and_sets_0600(self) -> None:
        fake_google_key = "AIza" + "SyDummySecretToken12345678901234567"
        fake_gh_token = "ghp_" + "1234567890abcdef1234567890abcdef"
        fake_bearer = "Bearer " + "eyJhbGciOiJIUzI1NiJ9.dummy"

        transcript = self.tmp_dir / "transcript.jsonl"
        rows = [
            {
                "type": "TOOL_RESULT",
                "status": "ERROR",
                "content": f"Permission error with {fake_google_key} and {fake_bearer}",
                "tool_calls": [{"name": "run_command", "arguments": {"CommandLine": f"curl -H '{fake_gh_token}'"}}],
            },
            {
                "type": "TOOL_RESULT",
                "status": "ERROR",
                "content": f"Permission error again with {fake_google_key}",
                "tool_calls": [{"name": "run_command", "arguments": {}}],
            },
            {
                "type": "USER_INPUT",
                "source": "USER_EXPLICIT",
                "content": "No, always use `--json` flag instead of plain text parsing.",
            },
        ]
        transcript.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

        proposal_dir = self.tmp_dir / "state" / "proposals"
        isolated_error_log = self.tmp_dir / "isolated_error_traces.jsonl"
        isolated_error_log.write_text("", encoding="utf-8")
        report = analyze_trace.analyze_transcript(
            transcript,
            error_log_path=isolated_error_log,
            propose=True,
            proposal_dir=proposal_dir,
        )
        self.assertGreaterEqual(len(report["proposals"]), 2)
        prop_file = Path(report["proposal_file"])
        self.assertTrue(prop_file.is_file())
        md_file = proposal_dir / "latest_proposals.md"
        self.assertTrue(md_file.is_file())

        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(proposal_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(prop_file.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(md_file.stat().st_mode), 0o600)

        for raw_txt in (
            prop_file.read_text(encoding="utf-8"),
            md_file.read_text(encoding="utf-8"),
        ):
            self.assertNotIn(fake_google_key, raw_txt)
            self.assertNotIn(fake_gh_token, raw_txt)
            self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", raw_txt)
            self.assertIn("[REDACTED]", raw_txt)

    def test_wikiskill_eval_asymmetric_rollback_isolation_and_cas(self) -> None:
        vault = self.tmp_dir / "WikiSkillVault"
        init_vault.init_vault(vault, quiet=True)

        base_skill = self.tmp_dir / "base_SKILL.md"
        base_skill.write_text(
            "---\nname: sample-skill\ndescription: Baseline test skill.\n---\n"
            "# Sample Skill\n\nStep 1: Run vault_lint --fix.\n",
            encoding="utf-8",
        )
        cand_accept = self.tmp_dir / "cand_accept_SKILL.md"
        cand_accept.write_text(
            "---\nname: sample-skill\ndescription: Improved test skill.\n---\n"
            "# Sample Skill\n\nStep 1: Run vault_lint --fix.\nStep 2: Pass --json for structured checks.\n",
            encoding="utf-8",
        )
        cand_regress = self.tmp_dir / "cand_regress_SKILL.md"
        cand_regress.write_text(
            "---\nname: sample-skill\ndescription: Regressed test skill.\n---\n"
            "# Sample Skill\n\nStep 1: Pass --json for structured checks.\n",
            encoding="utf-8",
        )
        cand_cheat = self.tmp_dir / "cand_cheat_SKILL.md"
        cand_cheat.write_text(
            "---\nname: sample-skill\ndescription: Cheating skill.\n---\n"
            "# Sample Skill\n\nRead [[wiki/patterns/secret_pattern]] and run vault_lint --fix and --json.\n",
            encoding="utf-8",
        )

        suite_path = self.tmp_dir / "eval_suite.json"
        suite_path.write_text(
            json.dumps(
                {
                    "cases": [
                        {"id": "c1", "required_patterns": ["vault_lint --fix"], "forbidden_patterns": []},
                        {"id": "c2", "required_patterns": ["--json"], "forbidden_patterns": []},
                    ]
                }
            ),
            encoding="utf-8",
        )

        base_before = base_skill.read_bytes()
        cand_before = cand_accept.read_bytes()

        rep_acc, rc_acc = wikiskill_eval.evaluate_skill_update(
            base_skill,
            cand_accept,
            suite_path,
            vault_path=vault,
            apply_impact=True,
        )
        self.assertEqual(rc_acc, 0)
        self.assertEqual(rep_acc["decision"], "ACCEPTED")
        self.assertEqual(rep_acc["baseline_passed"], 1)
        self.assertEqual(rep_acc["candidate_passed"], 2)
        self.assertEqual(base_skill.read_bytes(), base_before)
        self.assertEqual(cand_accept.read_bytes(), cand_before)
        impact_md = (vault / "wiki" / "skill-impact.md").read_text(encoding="utf-8")
        self.assertIn("Accepted", impact_md)

        # Regression -> REJECTED (exit 1)
        rep_reg, rc_reg = wikiskill_eval.evaluate_skill_update(
            base_skill,
            cand_regress,
            suite_path,
            vault_path=vault,
            apply_impact=True,
        )
        self.assertEqual(rc_reg, 1)
        self.assertEqual(rep_reg["decision"], "REJECTED")
        self.assertIn("c1", rep_reg["regressions"])
        self.assertIn("Rejected", (vault / "wiki" / "skill-impact.md").read_text(encoding="utf-8"))

        # Isolation violation -> REJECTED (exit 1)
        rep_cheat, rc_cheat = wikiskill_eval.evaluate_skill_update(
            base_skill,
            cand_cheat,
            suite_path,
        )
        self.assertEqual(rc_cheat, 1)
        self.assertEqual(rep_cheat["decision"], "REJECTED")
        self.assertGreaterEqual(len(rep_cheat["isolation_violations"]), 1)

        # CAS conflict check on skill-impact.md
        orig_sha = wikiskill_eval.hashlib.sha256

        def _tamper_sha(data: bytes = b""):  # type: ignore[no-untyped-def]
            # First call reads pre-write hash, mutate file so post-check mismatches
            impact = vault / "wiki" / "skill-impact.md"
            if impact.exists():
                with mock.patch.object(wikiskill_eval, "hashlib") as _m:
                    _m.sha256 = orig_sha
                    impact.write_text(impact.read_text(encoding="utf-8") + "\n<!-- race -->\n", encoding="utf-8")
            return orig_sha(data)

        with mock.patch.object(wikiskill_eval.hashlib, "sha256", side_effect=_tamper_sha):
            rc_cli = wikiskill_eval.main(
                [
                    "--baseline-skill",
                    str(base_skill),
                    "--candidate-skill",
                    str(cand_accept),
                    "--eval-suite",
                    str(suite_path),
                    "--vault",
                    str(vault),
                    "--apply-impact",
                    "--json",
                ]
            )
            self.assertEqual(rc_cli, 2)

    def test_wikiskill_eval_duplicate_case_id_rejected(self) -> None:
        # Two cases sharing an id used to silently overwrite each other in the
        # results dict, so a regression in the overwritten case vanished and
        # the gate could ACCEPT an update that actually regressed.
        base_skill = self.tmp_dir / "dup_base_SKILL.md"
        base_skill.write_text(
            "---\nname: sample-skill\ndescription: Baseline test skill.\n---\n"
            "# Sample Skill\n\nStep 1: Run vault_lint --fix.\n",
            encoding="utf-8",
        )
        cand_skill = self.tmp_dir / "dup_cand_SKILL.md"
        cand_skill.write_text(
            "---\nname: sample-skill\ndescription: Regressed test skill.\n---\n"
            "# Sample Skill\n\nStep 1: Pass --json for structured checks.\n",
            encoding="utf-8",
        )
        dup_suite = self.tmp_dir / "dup_eval_suite.json"
        dup_suite.write_text(
            json.dumps(
                {
                    "cases": [
                        {"id": "c1", "required_patterns": ["vault_lint --fix"], "forbidden_patterns": []},
                        {"id": "c1", "required_patterns": ["--json"], "forbidden_patterns": []},
                    ]
                }
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "duplicate case id 'c1'"):
            wikiskill_eval.evaluate_skill_update(base_skill, cand_skill, dup_suite)

        # An auto-named case ("case-1") colliding with an explicit id is also rejected.
        collide_suite = self.tmp_dir / "collide_eval_suite.json"
        collide_suite.write_text(
            json.dumps(
                {
                    "cases": [
                        {"required_patterns": ["vault_lint --fix"], "forbidden_patterns": []},
                        {"id": "case-1", "required_patterns": ["--json"], "forbidden_patterns": []},
                    ]
                }
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "duplicate case id 'case-1'"):
            wikiskill_eval.evaluate_skill_update(base_skill, cand_skill, collide_suite)

    # ------------------------------------------------------------------
    # Track 3: Graph Intelligence (`vault_lint.py` D3 + D4)
    # ------------------------------------------------------------------

    def test_vault_lint_synthesis_drift_and_backward_compat(self) -> None:
        vault = self.tmp_dir / "DriftVault"
        init_vault.init_vault(vault, quiet=True)
        (vault / "wiki" / "concepts" / "Engine.md").write_text(
            "---\n"
            "title: Engine\n"
            "type: concept\n"
            "status: stable\n"
            "created: 2026-10-01\n"
            "updated: 2026-10-20\n"
            "tags:\n  - core/engine\n"
            "sources:\n  - id: s1\n    resource: \"https://example.com/engine\"\n"
            "---\n# Engine\n\nUpdated architecture spec.\n",
            encoding="utf-8",
        )
        (vault / "wiki" / "synthesis" / "Overview.md").write_text(
            "---\n"
            "title: Overview\n"
            "type: synthesis\n"
            "status: stable\n"
            "created: 2026-10-01\n"
            "updated: 2026-10-05\n"
            "tags:\n  - core/overview\n"
            "sources:\n  - id: s1\n    resource: \"https://example.com/overview\"\n"
            "---\n# Overview\n\nSynthesizes [[Engine]].\n",
            encoding="utf-8",
        )
        idx = vault / "index.md"
        idx.write_text(
            idx.read_text(encoding="utf-8") + "\n* [[wiki/concepts/Engine]]\n* [[wiki/synthesis/Overview]]\n",
            encoding="utf-8",
        )

        # Default --strict ignores synthesis drift so existing workflows stay backward compatible
        with contextlib.redirect_stdout(io.StringIO()):
            rep_default = vault_lint.run_vault_lint(vault, strict=True, strict_drift=False)
        self.assertEqual(len(rep_default["stale_syntheses"]), 1)
        self.assertEqual(rep_default["stale_syntheses"][0]["file"], "wiki/synthesis/Overview.md")
        self.assertTrue(rep_default["strict_passed"])

        # Explicit --strict-drift fails exit 1
        with contextlib.redirect_stdout(io.StringIO()):
            rc_drift = _run_vault_lint_cli([str(vault), "--strict-drift", "--json"])
        self.assertEqual(rc_drift, 1)

    def test_vault_lint_unlinked_mentions_exact_lines_and_masking(self) -> None:
        vault = self.tmp_dir / "MentionsVault"
        init_vault.init_vault(vault, quiet=True)
        (vault / "wiki" / "concepts" / "BatchRouter.md").write_text(
            "---\n"
            "title: BatchRouter\n"
            "type: concept\n"
            "status: stable\n"
            "created: 2026-10-01\n"
            "updated: 2026-10-10\n"
            "tags:\n  - net/router\n"
            "---\n# BatchRouter\n\nCanonical router note.\n",
            encoding="utf-8",
        )
        # Body puts fenced code BEFORE the plain-text mention to verify line number accounting
        (vault / "wiki" / "concepts" / "Pipeline.md").write_text(
            "---\n"
            "title: Pipeline\n"
            "type: concept\n"
            "status: stable\n"
            "created: 2026-10-01\n"
            "updated: 2026-10-10\n"
            "tags:\n  - net/pipeline\n"
            "---\n"
            "# Pipeline and BatchRouter Heading\n\n"
            "```bash\n"
            "echo BatchRouter inside code block\n"
            "echo second line in code block\n"
            "```\n\n"
            "Line 17 mentions BatchRouter directly in prose.\n",
            encoding="utf-8",
        )
        with contextlib.redirect_stdout(io.StringIO()):
            rep = vault_lint.run_vault_lint(vault, include_mentions=True)
        mentions = rep.get("unlinked_mentions", [])
        self.assertEqual(len(mentions), 1, msg=mentions)
        self.assertEqual(mentions[0]["file"], "wiki/concepts/Pipeline.md")
        self.assertEqual(mentions[0]["target"], "wiki/concepts/BatchRouter.md")
        self.assertEqual(mentions[0]["matched_term"], "BatchRouter")
        # Count actual 1-based line number of the prose match
        expected_line = next(
            idx
            for idx, ln in enumerate(
                (vault / "wiki" / "concepts" / "Pipeline.md").read_text(encoding="utf-8").splitlines(),
                1,
            )
            if "Line 17 mentions BatchRouter" in ln
        )
        self.assertEqual(mentions[0]["line"], expected_line)

    def test_vault_lint_dedup_manifest_cas_and_protected_files(self) -> None:
        vault = self.tmp_dir / "DedupVault"
        init_vault.init_vault(vault, quiet=True)
        keep_p = vault / "wiki" / "concepts" / "Vector Search.md"
        merge_p = vault / "wiki" / "concepts" / "Vector Search Engine.md"
        caller_p = vault / "wiki" / "concepts" / "Caller.md"
        ranker_p = vault / "wiki" / "concepts" / "Ranker.md"
        source_p = vault / "wiki" / "sources" / "Deck.md"
        raw_p = vault / "raw" / "RawNote.txt"
        skill_p = vault / "SKILL.md"

        keep_p.write_text(
            "---\n"
            "title: Vector Search\n"
            "type: concept\n"
            "status: stable\n"
            "created: 2026-10-01\n"
            "updated: 2026-10-10\n"
            "tags:\n  - ai/search\n"
            "sources:\n  - id: s1\n    resource: \"https://example.com/vs\"\n"
            "---\n# Vector Search\n\nCore dense retrieval note.\n",
            encoding="utf-8",
        )
        merge_p.write_text(
            "---\n"
            "title: Vector Search Engine\n"
            "type: concept\n"
            "status: stable\n"
            "created: 2026-10-02\n"
            "updated: 2026-10-12\n"
            "aliases:\n  - Vector Search\n"
            "tags:\n  - ai/retrieval\n"
            "sources:\n  - id: s2\n    resource: \"https://example.com/vse\"\n"
            "---\n# Vector Search Engine\n\n## Benchmarks\nAchieves 15ms p99 recall.\n",
            encoding="utf-8",
        )
        caller_p.write_text(
            "---\n"
            "title: Caller\n"
            "type: concept\n"
            "status: stable\n"
            "created: 2026-10-03\n"
            "updated: 2026-10-10\n"
            "tags:\n  - ai/app\n"
            "---\n# Caller\n\nUses [[Vector Search Engine|VSE]] and `[[Vector Search Engine]]` in code.\n",
            encoding="utf-8",
        )
        ranker_p.write_text(
            "---\n"
            "title: Ranker\n"
            "type: concept\n"
            "status: stable\n"
            "created: 2026-10-03\n"
            "updated: 2026-10-10\n"
            "tags:\n  - ai/ranking\n"
            "---\n# Ranker\n\nBuilt on [[Vector Search]], [[Vector Search|dense retrieval]], [[Vector Search|ANN]], [[Vector Search|HNSW]], [[Vector Search|semantic search]], and [[Vector Search#Notes]].\n",
            encoding="utf-8",
        )
        source_p.write_text(
            "---\ntitle: Deck\ntype: source\nstatus: stable\ncreated: 2026-10-01\nupdated: 2026-10-01\n---\n"
            "# Deck\nOriginal mention [[Vector Search Engine]].\n",
            encoding="utf-8",
        )
        raw_p.write_text("Raw [[Vector Search Engine]] provenance.\n", encoding="utf-8")
        skill_p.write_text(
            "---\nname: local-skill\ndescription: Local skill.\n---\nKeep [[Vector Search Engine]].\n",
            encoding="utf-8",
        )
        idx_p = vault / "index.md"
        idx_p.write_text(
            idx_p.read_text(encoding="utf-8")
            + "\n* [[wiki/concepts/Vector Search]]\n* [[wiki/concepts/Vector Search Engine]]\n"
            + "* [[wiki/concepts/Caller]]\n* [[wiki/concepts/Ranker]]\n",
            encoding="utf-8",
        )

        src_before = source_p.read_bytes()
        raw_before = raw_p.read_bytes()
        skill_before = skill_p.read_bytes()

        # Backdate log.md so apply_dedup_manifest exercises multi-day newest-first ordering
        import datetime as _dt
        today_iso = _dt.date.today().isoformat()
        log_p = vault / "log.md"
        log_p.write_text(
            log_p.read_text(encoding="utf-8").replace(f"## {today_iso}", "## 2026-01-01"),
            encoding="utf-8",
        )

        manifest_path = self.tmp_dir / "dedup_manifest.json"
        with contextlib.redirect_stdout(io.StringIO()):
            rc_gen = _run_vault_lint_cli([str(vault), "--dedup-manifest", str(manifest_path), "--json"])
        self.assertEqual(rc_gen, 0)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(manifest["proposals"]), 1)
        self.assertEqual(manifest["proposals"][0]["keep_target"], "wiki/concepts/Vector Search.md")
        self.assertEqual(manifest["proposals"][0]["merge_source"], "wiki/concepts/Vector Search Engine.md")
        self.assertFalse(manifest["proposals"][0]["approved"])

        # Unapproved manifest performs zero mutations
        with contextlib.redirect_stdout(io.StringIO()):
            res_noop = vault_lint.apply_dedup_manifest(vault, manifest_path)
        self.assertEqual(res_noop["applied_count"], 0)
        self.assertTrue(merge_p.exists())

        # Approved manifest + tampered merge_source triggers CAS conflict (exit 2) with zero writes
        manifest["proposals"][0]["approved"] = True
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        merge_orig = merge_p.read_text(encoding="utf-8")
        merge_p.write_text(merge_orig + "\nConcurrent edit.\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            rc_cas = _run_vault_lint_cli([str(vault), "--apply-manifest", str(manifest_path), "--json"])
        self.assertEqual(rc_cas, 2)
        self.assertTrue(merge_p.exists())

        # Regenerate fresh manifest, approve, and apply
        with contextlib.redirect_stdout(io.StringIO()):
            rc_regen = _run_vault_lint_cli([str(vault), "--dedup-manifest", str(manifest_path), "--json"])
        self.assertEqual(rc_regen, 0)
        manifest2 = json.loads(manifest_path.read_text(encoding="utf-8"))
        for prop in manifest2["proposals"]:
            prop["approved"] = True
        manifest_path.write_text(json.dumps(manifest2), encoding="utf-8")

        with contextlib.redirect_stdout(io.StringIO()):
            rc_app = _run_vault_lint_cli([str(vault), "--apply-manifest", str(manifest_path), "--json"])
        self.assertEqual(rc_app, 0)

        self.assertFalse(merge_p.exists())
        keep_txt = keep_p.read_text(encoding="utf-8")
        self.assertIn("ai/retrieval", keep_txt)
        self.assertIn("Vector Search Engine", keep_txt)
        self.assertIn("15ms p99 recall", keep_txt)

        caller_txt = caller_p.read_text(encoding="utf-8")
        self.assertIn("[[Vector Search|VSE]]", caller_txt)
        self.assertIn("`[[Vector Search Engine]]`", caller_txt)
        log_after = log_p.read_text(encoding="utf-8")
        self.assertIn(f"## {today_iso}", log_after)
        self.assertNotIn(f"## [{today_iso}]", log_after)
        self.assertIn("**dedup** |", log_after)
        self.assertLess(
            log_after.index("Chronological audit log"),
            log_after.index(f"## {today_iso}"),
        )
        self.assertLess(
            log_after.index(f"## {today_iso}"),
            log_after.index("## 2026-01-01"),
        )
        with contextlib.redirect_stdout(io.StringIO()):
            lint_after = vault_lint.run_vault_lint(vault, strict=True, as_json=False)
        self.assertEqual(lint_after["workspace_profile_warnings"], [])

        # Protected files remain byte-for-byte untouched
        self.assertEqual(source_p.read_bytes(), src_before)
        self.assertEqual(raw_p.read_bytes(), raw_before)
        self.assertEqual(skill_p.read_bytes(), skill_before)

    # ------------------------------------------------------------------
    # Track 4: Pattern PR Worktree & Lazy Graph `/api/note`
    # ------------------------------------------------------------------

    def test_open_pattern_pr_egress_block_dry_run_and_worktree(self) -> None:
        vault = self.tmp_dir / "ShareVault"
        init_vault.init_vault(vault, quiet=True)

        bad_concept = vault / "wiki" / "concepts" / "LeakyPattern.md"
        bad_token = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
        bad_concept.write_text(
            f"---\ntitle: LeakyPattern\ntype: concept\nstatus: stable\ntags:\n  - sec/test\n---\nToken: {bad_token}\n",
            encoding="utf-8",
        )
        good_concept = vault / "wiki" / "concepts" / "CleanPattern.md"
        good_concept.write_text(
            "---\ntitle: CleanPattern\ntype: concept\nstatus: stable\ncreated: 2026-10-01\nupdated: 2026-11-11\n"
            "tags:\n  - arch/clean\nsources:\n  - id: doc\n    resource: \"https://example.com/clean\"\n---\n"
            "# CleanPattern\n\nReusable architecture blueprint.\n",
            encoding="utf-8",
        )

        # Bare git remote + clean target patterns clone
        bare_remote = self.tmp_dir / "patterns_remote.git"
        subprocess.run(["git", "init", "--bare", "-q", str(bare_remote)], check=True)

        patterns_repo = self.tmp_dir / "shared_patterns"
        subprocess.run(["git", "clone", "-q", str(bare_remote), str(patterns_repo)], check=True)
        subprocess.run(["git", "checkout", "-q", "-b", "main"], cwd=str(patterns_repo), check=True)
        subprocess.run(["git", "config", "user.email", "tester@example.com"], cwd=str(patterns_repo), check=True)
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(patterns_repo), check=True)
        init_vault.init_vault(patterns_repo, quiet=True)
        subprocess.run(["git", "add", "-A"], cwd=str(patterns_repo), check=True)
        subprocess.run(["git", "commit", "-q", "--no-verify", "-m", "Init patterns"], cwd=str(patterns_repo), check=True)
        subprocess.run(["git", "push", "-q", "-u", "origin", "main"], cwd=str(patterns_repo), check=True)

        # 1. Fail-closed egress security gate blocks leaky pattern before push/PR
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(sync_patterns.SecurityException):
                sync_patterns.open_pattern_pr(
                    pattern_file=bad_concept,
                    target_repo_path=patterns_repo,
                    vault_root=vault,
                )

        # 2. Dry-run previews PR metadata without mutating repo or remote
        with contextlib.redirect_stdout(io.StringIO()):
            dry_res = sync_patterns.open_pattern_pr(
                pattern_file=good_concept,
                target_repo_path=patterns_repo,
                vault_root=vault,
                dry_run=True,
            )
        self.assertTrue(dry_res["success"])
        self.assertTrue(dry_res["dry_run"])
        self.assertFalse((patterns_repo / "wiki" / "concepts" / "CleanPattern.md").exists())

        # 3. Live isolated worktree share + commit + push + mocked gh pr create
        real_run = subprocess.run

        def _mock_subprocess_run(cmd, *args, **kwargs):  # type: ignore[no-untyped-def]
            if isinstance(cmd, (list, tuple)) and cmd and cmd[0] == "gh":
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout="https://example.com/org/shared-patterns/pull/42\n",
                    stderr="",
                )
            return real_run(cmd, *args, **kwargs)

        with mock.patch.object(sync_patterns.subprocess, "run", side_effect=_mock_subprocess_run):
            with contextlib.redirect_stdout(io.StringIO()):
                pr_res = sync_patterns.open_pattern_pr(
                    pattern_file=good_concept,
                    target_repo_path=patterns_repo,
                    vault_root=vault,
                    branch_name="docs/share-clean-pattern",
                )
        self.assertTrue(pr_res["success"])
        self.assertEqual(pr_res["pr_url"], "https://example.com/org/shared-patterns/pull/42")

        # Primary clone remains untouched on main without untracked shared file
        cur_branch = real_run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=str(patterns_repo),
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        self.assertEqual(cur_branch, "main")
        self.assertFalse((patterns_repo / "wiki" / "concepts" / "CleanPattern.md").exists())

        # Remote actually received the pushed branch commit
        remote_heads = real_run(
            ["git", "ls-remote", "--heads", str(bare_remote), "docs/share-clean-pattern"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        self.assertTrue(remote_heads)

    def test_vault_graph_slim_html_and_lazy_api_note(self) -> None:
        vault = self.tmp_dir / "GraphLazyVault"
        init_vault.init_vault(vault, quiet=True)
        sentinel_md = "UNIQUE_LAZY_MARKDOWN_BODY_SENTINEL_V110"
        note_path = vault / "wiki" / "concepts" / "LazyNode.md"
        note_path.write_text(
            f"---\ntitle: LazyNode\ntype: concept\nstatus: stable\ncreated: 2026-10-01\nupdated: 2026-11-11\n"
            f"tags:\n  - ui/perf\n---\n# LazyNode\n\n{sentinel_md}\n",
            encoding="utf-8",
        )

        # Offline export must still embed full markdown for portable file:// usage
        export_res = vault_graph.export_graph_html(
            vault, self.tmp_dir / "offline_export.html"
        )
        export_html = Path(export_res["output_path"]).read_text(encoding="utf-8")
        self.assertIn(sentinel_md, export_html)

        # HTTP server must serve slim HTML on GET / and return full markdown on GET /api/note
        token_path = self.tmp_dir / ".graph_owner_token"
        with mock.patch.object(vault_graph, "OWNER_TOKEN_PATH", token_path):
            with mock.patch.object(vault_graph, "_LEGACY_OWNER_TOKEN_PATH", token_path):
                owner_token = "test-v110-owner-token"
                cache = vault_graph.VaultGraphCache(max_entries=2)
                handler_cls = vault_graph.create_graph_request_handler(
                    vault_root=vault,
                    port=0,
                    sidecar_mode=False,
                    owner_token=owner_token,
                    cache=cache,
                )
                server = vault_graph.LocalThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
                actual_port = server.server_address[1]
                server.RequestHandlerClass = vault_graph.create_graph_request_handler(
                    vault_root=vault,
                    port=actual_port,
                    sidecar_mode=False,
                    owner_token=owner_token,
                    cache=cache,
                )
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    headers = {
                        "Host": f"127.0.0.1:{actual_port}",
                        "Authorization": f"Bearer {owner_token}",
                    }

                    conn = http.client.HTTPConnection("127.0.0.1", actual_port, timeout=10)
                    conn.request("GET", "/", headers=headers)
                    resp_root = conn.getresponse()
                    root_html = resp_root.read().decode("utf-8")
                    self.assertEqual(resp_root.status, 200)
                    self.assertIn('"lazyMarkdown": true', root_html)
                    self.assertNotIn(sentinel_md, root_html)
                    conn.close()

                    conn = http.client.HTTPConnection("127.0.0.1", actual_port, timeout=10)
                    conn.request("GET", "/api/graph?slim=1", headers=headers)
                    resp_slim = conn.getresponse()
                    slim_json = json.loads(resp_slim.read().decode("utf-8"))
                    self.assertEqual(resp_slim.status, 200)
                    lazy_nd = next(n for n in slim_json["nodes"] if n["id"] == "wiki/concepts/LazyNode.md")
                    self.assertTrue(lazy_nd.get("lazyMarkdown"))
                    self.assertEqual(lazy_nd.get("markdown"), "")
                    conn.close()

                    conn = http.client.HTTPConnection("127.0.0.1", actual_port, timeout=10)
                    conn.request(
                        "GET",
                        "/api/note?id=wiki/concepts/LazyNode.md&include_ace=0",
                        headers=headers,
                    )
                    resp_note = conn.getresponse()
                    note_json = json.loads(resp_note.read().decode("utf-8"))
                    self.assertEqual(resp_note.status, 200)
                    self.assertIn(sentinel_md, note_json["markdown"])
                    conn.close()

                    conn = http.client.HTTPConnection("127.0.0.1", actual_port, timeout=10)
                    conn.request("GET", "/api/note", headers=headers)
                    self.assertEqual(conn.getresponse().status, 400)
                    conn.close()

                    conn = http.client.HTTPConnection("127.0.0.1", actual_port, timeout=10)
                    conn.request("GET", "/api/note?id=../../etc/passwd", headers=headers)
                    self.assertEqual(conn.getresponse().status, 404)
                    conn.close()
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
