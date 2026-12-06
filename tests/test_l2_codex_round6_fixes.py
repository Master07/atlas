"""Regression tests for all 11 Codex Round-6 review findings (5 P1, 6 P2)."""
from __future__ import annotations

import json
import os
import sqlite3
import stat
import tarfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from atlas import audit
from atlas.agent.loop import Agent
from atlas.cli import app
from atlas.config import LifecycleConfig, Settings
from atlas.employees.contracts import OffboardHooks
from atlas.lifecycle import offboard_plan
from atlas.lifecycle.identity import candidate_config_and_state_locations
from atlas.lifecycle.offboard import run_offboard
from atlas.lifecycle.offboard_ops import (
    _terminate_pids,
    export_archive,
    verify_nothing_left,
    wipe_targets,
)
from atlas.lifecycle.offboard_plan import (
    OffboardError,
    build_plan,
    freeze_plan,
    target_offboard_lock,
)
from atlas.tools import files as files_tools
from atlas.browser.actions import using_settings


def _settings(tmp_path: Path, *, records_dir: Path | None = None, state_dir: Path | None = None, workspace: Path | None = None) -> Settings:
    ws = workspace or (tmp_path / "ws")
    st = state_dir or (tmp_path / "state")
    rec = records_dir or (tmp_path / "records")
    ws.mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    return Settings(
        workspace=ws,
        state_dir=st,
        lifecycle=LifecycleConfig(records_dir=str(rec)),
    )


# R6-P1-1: Checkout at ~/CommandCode/atlas excluded; genuine legacy workspace keeps user files & wipes only control items
def test_r6_p1_1_legacy_workspace_checkout_excluded_and_user_files_preserved(tmp_path: Path, monkeypatch):
    fake_home = tmp_path / "home"
    checkout_root = fake_home / "CommandCode" / "atlas"
    checkout_ws = checkout_root / "workspace"
    (checkout_root / "src" / "atlas").mkdir(parents=True)
    (checkout_root / "pyproject.toml").write_text("[project]\nname='atlas'\n", encoding="utf-8")
    checkout_ws.mkdir(parents=True)
    (checkout_ws / "SOUL.md").write_text("tracked template", encoding="utf-8")

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    s = _settings(tmp_path)
    locs = candidate_config_and_state_locations(s)
    assert str(checkout_ws.resolve()) not in locs["legacy_dirs"]
    assert str(checkout_ws.resolve()) not in locs["legacy_workspaces"]

    # Non-checkout legacy workspace removes ONLY control items and preserves owner files
    (checkout_root / "pyproject.toml").unlink()
    owner_file = checkout_ws / "owner_notes.txt"
    owner_file.write_text("my personal notes", encoding="utf-8")
    (checkout_ws / "tasks").mkdir(parents=True)
    (checkout_ws / "tasks" / "t1.txt").write_text("legacy atlas task", encoding="utf-8")

    plan = build_plan(s)
    plan["key_names"] = []
    assert str(checkout_ws.resolve()) not in plan["locations"]["legacy_dirs"]
    assert str(checkout_ws.resolve()) in plan["locations"]["legacy_workspaces"]

    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok, res.detail
    assert owner_file.read_text(encoding="utf-8") == "my personal notes"
    assert not (checkout_ws / "SOUL.md").exists()
    assert not (checkout_ws / "tasks").exists()


# R6-P1-2: Bare retry through build_plan() AND freeze_plan() recovers custom-state frozen plan after config wipe
def test_r6_p1_2_custom_state_bare_retry_through_build_plan_and_freeze_plan(tmp_path: Path, monkeypatch):
    platform_recs = tmp_path / "platform_records"
    monkeypatch.setattr(offboard_plan, "_platform_default_records_root", lambda: platform_recs)

    custom_state = tmp_path / "custom_state"
    custom_recs = tmp_path / "custom_records"
    ws = tmp_path / "ws_shared"
    s_custom = Settings(workspace=ws, state_dir=custom_state, lifecycle=LifecycleConfig(records_dir=str(custom_recs)))
    ws.mkdir(parents=True, exist_ok=True)
    custom_state.mkdir(parents=True, exist_ok=True)

    plan = build_plan(s_custom)
    plan["key_names"] = []
    frozen, plan_path = freeze_plan(s_custom, plan)
    assert export_archive(s_custom, frozen, plan_path).ok
    assert wipe_targets(s_custom, frozen, plan_path, hooks=OffboardHooks.noop()).ok
    assert not custom_state.exists()

    # Bare retry with default settings (no config.toml, no --records-dir) via build_plan AND freeze_plan
    s_bare = Settings(workspace=ws, state_dir=tmp_path / "default_state")
    retried_plan = build_plan(s_bare)
    assert retried_plan["install_id"] == frozen["install_id"]
    assert Path(retried_plan["records_root"]) == custom_recs.resolve()

    frozen2, path2 = freeze_plan(s_bare, retried_plan)
    assert path2 == plan_path
    assert frozen2["install_id"] == frozen["install_id"]


# R6-P1-3: Unrelated cwd .env is never stripped; only runtime dotenv files loaded by load_settings() are
def test_r6_p1_3_unrelated_cwd_dotenv_untouched_and_runtime_dotenv_stripped(tmp_path: Path, monkeypatch):
    unrelated_cwd = tmp_path / "unrelated_project"
    unrelated_cwd.mkdir()
    unrelated_env = unrelated_cwd / ".env"
    unrelated_env.write_text("OPENAI_API_KEY=sk-unrelated-project\n", encoding="utf-8")

    runtime_dir = tmp_path / "atlas_runtime_env"
    runtime_dir.mkdir()
    runtime_env = runtime_dir / ".env"
    runtime_env.write_text("DATABASE_URL=postgres://keep\nOPENAI_API_KEY=sk-atlas-real-secret\n", encoding="utf-8")

    monkeypatch.chdir(unrelated_cwd)
    monkeypatch.setattr("atlas.config.runtime_dotenv_files", lambda: [runtime_env])

    s = _settings(tmp_path)
    plan = build_plan(s)
    assert str(unrelated_env.resolve()) not in plan["locations"]["shared_env_files"]
    assert str(runtime_env.resolve()) in plan["locations"]["shared_env_files"]
    plan["key_names"] = ["OPENAI_API_KEY"]

    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        key_tester=lambda _k: (401, "revoked"),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok, res.detail
    assert "OPENAI_API_KEY=sk-unrelated-project" in unrelated_env.read_text(encoding="utf-8")
    assert "OPENAI_API_KEY" not in runtime_env.read_text(encoding="utf-8")
    assert "DATABASE_URL=postgres://keep" in runtime_env.read_text(encoding="utf-8")


# R6-P1-4: Export applies full key-shape masking (`mask_everything`) in both text files and SQLite strings
def test_r6_p1_4_export_masks_unregistered_key_shapes_in_text_and_sqlite(tmp_path: Path):
    s = _settings(tmp_path)
    # An unregistered credential in a labelled key=value or bearer header inside workspace & SQLite
    notes = s.workspace / "MEMORY.md"
    notes.write_text('webhook config: Authorization: Bearer super-unregistered-bearer-token-999\n', encoding="utf-8")

    db_path = s.state_dir / "sessions.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE msgs (body TEXT)")
    conn.execute("INSERT INTO msgs VALUES ('password=my-unregistered-password-value-123')")
    conn.commit()
    conn.close()

    plan = build_plan(s)
    plan["key_names"] = []
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok

    with tarfile.open(frozen["archive"]["path"], "r:gz") as tf:
        mem_txt = tf.extractfile("workspace/MEMORY.md").read().decode("utf-8")
        db_txt = tf.extractfile("state/sessions.db.scrubbed.json").read().decode("utf-8")
    assert "super-unregistered-bearer-token-999" not in mem_txt
    assert "my-unregistered-password-value-123" not in db_txt


# R6-P1-5: Target lock serializes concurrent runs even when they pass DIFFERENT --records-dir paths
def test_r6_p1_5_target_lock_serializes_across_different_records_dirs(tmp_path: Path):
    s = _settings(tmp_path)
    rec1 = tmp_path / "rec_a"
    rec2 = tmp_path / "rec_b"
    events: list[str] = []

    def worker(tag: str, rec_root: Path) -> None:
        with target_offboard_lock(rec_root, state_dir=s.state_dir):
            events.append(f"enter-{tag}")
            time.sleep(0.15)
            events.append(f"exit-{tag}")

    t1 = threading.Thread(target=worker, args=("A", rec1))
    t2 = threading.Thread(target=worker, args=("B", rec2))
    t1.start()
    time.sleep(0.03)
    t2.start()
    t1.join(timeout=5)
    t2.join(timeout=5)

    assert events in (
        ["enter-A", "exit-A", "enter-B", "exit-B"],
        ["enter-B", "exit-B", "enter-A", "exit-A"],
    ), events

    # Also verify a second freeze_plan using rec2 cannot start after rec1 completed offboarding!
    plan1 = build_plan(s, records_root=rec1)
    plan1["key_names"] = []
    plan2 = build_plan(s, records_root=rec2)
    plan2["key_names"] = []
    res1 = run_offboard(
        s, plan1, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
    )
    assert res1.ok, res1.detail
    with pytest.raises(OffboardError, match="(?i)complete"):
        freeze_plan(s, plan2)


# R6-P2-1: psutil.AccessDenied processes are reported as unresolved rather than treated as gone
def test_r6_p2_1_access_denied_process_returned_as_unresolved(monkeypatch):
    import psutil

    class DeniedProc:
        def __init__(self, pid):
            self.pid = pid
        def terminate(self):
            raise psutil.AccessDenied(self.pid)

    monkeypatch.setattr(psutil, "Process", DeniedProc)
    assert _terminate_pids([4242]) == [4242]


# R6-P2-2: Live startup locations (.git/hooks and LaunchAgents) referencing Atlas fail Step 7
def test_r6_p2_2_live_git_hook_and_launch_agent_caught_in_step7(tmp_path: Path):
    s = _settings(tmp_path)
    fake_home = tmp_path / "home"
    la = fake_home / "Library" / "LaunchAgents"
    la.mkdir(parents=True)

    hooks_dir = s.workspace / ".git" / "hooks"
    hooks_dir.mkdir(parents=True)
    hook = hooks_dir / "post-commit"
    hook.write_text("#!/bin/sh\natlas run 'check'\n", encoding="utf-8")

    # Also test a LaunchAgent plist referencing dev.atlas.agent
    plist = la / "com.custom.helper.plist"
    plist.write_text("<plist><string>dev.atlas.agent</string></plist>", encoding="utf-8")

    plan = build_plan(s)
    plan["key_names"] = []
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok
    assert wipe_targets(s, frozen, plan_path, hooks=OffboardHooks.noop()).ok

    v = verify_nothing_left(
        s, frozen, plan_path, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
        startup_home=fake_home, startup_platform="darwin",
    )
    assert v.ok is False
    joined = "\n".join(v.items)
    assert "post-commit" in joined
    assert "com.custom.helper.plist" in joined


# R6-P2-3: CLI --plan shows ALL wipe targets uncapped (including workspace control dirs & temp_paths)
def test_r6_p2_3_cli_plan_shows_all_wipe_targets_uncapped(tmp_path: Path, monkeypatch):
    s = _settings(tmp_path)
    monkeypatch.setattr("atlas.cli.load_settings", lambda: s)
    (s.workspace / "tasks").mkdir(parents=True)
    with using_settings(s):
        for i in range(15):
            files_tools.fs_write(str(s.workspace / f"atlas_item_{i:02d}.md"), f"body {i}")

    shared_tmp = tmp_path / "shared_tmp"
    shared_tmp.mkdir()
    my_tmp = shared_tmp / "atlas-tool-preview-me"
    my_tmp.mkdir()
    monkeypatch.setattr("tempfile.gettempdir", lambda: str(shared_tmp))

    runner = CliRunner()
    res = runner.invoke(app, ["offboard", "--plan"])
    assert res.exit_code == 0, res.output
    flat = "".join(line.strip("│╭╮╰╯─ ") for line in res.output.splitlines())
    assert "and 3 more" not in flat
    assert "atlas_item_14.md" in flat
    assert "tasks" in flat
    assert "atlas-tool-preview-me" in flat


# R6-P2-4: Existing shared --export-dir preserves its POSIX mode instead of being chmodded to 0700
def test_r6_p2_4_existing_export_dir_permissions_preserved(tmp_path: Path):
    s = _settings(tmp_path)
    shared_export = tmp_path / "shared_export"
    shared_export.mkdir()
    os.chmod(shared_export, 0o755)

    plan = build_plan(s, export_dir=shared_export)
    plan["key_names"] = []
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok

    assert stat.S_IMODE(shared_export.stat().st_mode) == 0o755
    assert stat.S_IMODE(Path(frozen["archive"]["path"]).stat().st_mode) == 0o600


# R6-P2-5: Runtime startup creates non-external records_root (for Bubblewrap protection), while --plan does not
def test_r6_p2_5_startup_creates_protected_records_root_not_plan(tmp_path: Path):
    rec_root = tmp_path / "protected_records"
    s = _settings(tmp_path, records_dir=rec_root)
    assert not rec_root.exists()

    # build_plan (--plan) must NOT create records_root
    build_plan(s)
    assert not rec_root.exists()

    # Runtime startup (Agent) DOES create records_root
    Agent(None, s, None, [])  # type: ignore[arg-type]
    assert rec_root.is_dir()


# R6-P2-6: Audit lock/mkdir OSError warns instead of raising and aborting completed tool calls
def test_r6_p2_6_audit_lock_oserror_does_not_abort_write(tmp_path: Path, caplog):
    # Create a regular file at state_dir so state_dir.mkdir(exist_ok=True) raises FileExistsError (OSError)
    blocking_file = tmp_path / "blocked_state"
    blocking_file.write_text("not a dir", encoding="utf-8")
    ws = tmp_path / "ws"
    ws.mkdir()
    s = Settings(workspace=ws, state_dir=blocking_file)

    audit.write(s, {"ts": 1000.0, "tool": "fs_write", "verdict": "allow", "reason": "safe"}, {})
    assert any("audit log write failed" in rec.message for rec in caplog.records)
