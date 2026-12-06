"""Regression tests for all 14 Round-3 Codex E1 review findings (6 P1, 8 P2)."""
from __future__ import annotations

import json
import os
from pathlib import Path

from atlas import audit
from atlas.browser import engine as browser_engine
from atlas.browser.actions import using_settings
from atlas.config import Settings
from atlas.employees.contracts import OffboardHooks
from atlas.lifecycle import suspension
from atlas.lifecycle.file_record import classify_tracked_files, record_file_write
from atlas.lifecycle.offboard import SingleInstallServiceHook, run_offboard
from atlas.lifecycle.offboard_ops import (
    _cmdline_is_atlas_process,
    export_archive,
    purge_expired_records,
    verify_nothing_left,
    wipe_targets,
)
from atlas.lifecycle.offboard_plan import build_plan, find_existing_in_progress_plan, freeze_plan
from atlas.lifecycle.startup_record import diff_and_record_startup_entries, snapshot_startup_entries
from atlas.tools import files as files_tools


def _settings(tmp_path: Path) -> Settings:
    ws = tmp_path / "ws"
    st = tmp_path / "state"
    rec = tmp_path / "records"
    ws.mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    s = Settings(workspace=ws, state_dir=st)
    s.lifecycle.records_dir = str(rec)
    return s


# R3-P1-1: Binary-omitted deliverables are preserved on disk (never deleted without backup)
def test_r3_p1_1_omitted_binary_deliverable_is_preserved_and_passes_step7(tmp_path: Path):
    s = _settings(tmp_path)
    shot = s.workspace / "screenshot.png"
    shot.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00binary-image-data")
    record_file_write(s, shot, existed_before=False)

    plan = build_plan(s)
    plan["key_names"] = []
    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok, res.detail
    assert shot.is_file()
    assert str(shot.resolve()) in res.plan["omitted_binary_files"]


# R3-P1-2: Purge rejects symlinked ancestors under records_root so outside targets are never deleted
def test_r3_p1_2_purge_rejects_symlinked_employee_ancestor(tmp_path: Path):
    outside = tmp_path / "outside_important"
    outside_rec = outside / "emp-1"
    outside_rec.mkdir(parents=True)
    (outside_rec / "offboarding.json").write_text(json.dumps({
        "status": "complete", "target_id": "emp-1", "delete_by": "2020-01-01",
    }), encoding="utf-8")

    rec_root = tmp_path / "records"
    rec_root.mkdir()
    (rec_root / "juno").symlink_to(outside)

    purged = purge_expired_records(rec_root, today="2026-12-06")
    assert purged == []
    assert outside_rec.is_dir()


# R3-P1-3: Process matcher matches invocation/profile flag only — NEVER `vim /path/to/atlas`
def test_r3_p1_3_process_matcher_ignores_unrelated_editors_with_atlas_path_arg():
    assert _cmdline_is_atlas_process(["/usr/bin/vim", "/Users/me/code/atlas"], browser_dir="/tmp/st/browser") is False
    assert _cmdline_is_atlas_process(["/usr/bin/ls", "/tmp/st/browser"], browser_dir="/tmp/st/browser") is False
    assert _cmdline_is_atlas_process(["/usr/local/bin/atlas", "web"], browser_dir="/tmp/st/browser") is True
    assert _cmdline_is_atlas_process(["uv", "run", "atlas", "chat"], browser_dir="/tmp/st/browser") is True
    assert _cmdline_is_atlas_process(
        ["/Applications/Chromium", "--user-data-dir=/tmp/st/browser"],
        browser_dir="/tmp/st/browser",
    ) is True


# R3-P1-4: Durable offboarding marker overrides even a stale suspended=False suspension.json
def test_r3_p1_4_offboarding_overrides_stale_running_suspension_file(tmp_path: Path):
    s = _settings(tmp_path)
    plan = build_plan(s)
    freeze_plan(s, plan)

    # Simulate race writing suspended=False to suspension.json while offboarding is active
    suspension.path(s).write_text(json.dumps({"suspended": False, "count": 1, "history": []}), encoding="utf-8")
    assert suspension.is_suspended(s) is True
    assert suspension.status(s).trigger == "offboarding"


# R3-P1-5: Shared runtime .env strips ONLY Atlas keys and preserves unrelated keys
def test_r3_p1_5_shared_repo_dotenv_strips_only_atlas_keys(tmp_path: Path, monkeypatch):
    repo = tmp_path / "myrepo"
    repo.mkdir()
    shared_env = repo / ".env"
    shared_env.write_text(
        "DATABASE_URL=postgres://keep-me\nOPENAI_API_KEY=sk-atlas-strip-me\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("atlas.config.runtime_dotenv_files", lambda: [shared_env])

    s = _settings(tmp_path)
    plan = build_plan(s)
    assert str(shared_env.resolve()) in plan["locations"]["shared_env_files"]
    plan["key_names"] = ["OPENAI_API_KEY"]

    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        key_tester=lambda _n: (401, "revoked"),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok, res.detail
    remaining = shared_env.read_text(encoding="utf-8")
    assert "DATABASE_URL=postgres://keep-me" in remaining
    assert "OPENAI_API_KEY" not in remaining


# R3-P1-6: Default scheduler scan runs in Step 7 even when scheduler_reader is omitted
def test_r3_p1_6_default_scheduler_scan_runs_and_reports_errors(tmp_path: Path, monkeypatch):
    from atlas.lifecycle import offboard_ops

    s = _settings(tmp_path)
    plan = build_plan(s)
    plan["key_names"] = []
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok
    assert wipe_targets(s, frozen, plan_path, hooks=OffboardHooks.noop()).ok

    monkeypatch.setattr(offboard_ops, "default_scheduler_reader", lambda: {"crontab": "", "crontab_error": "permission denied"})
    v = verify_nothing_left(
        s, frozen, plan_path, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
    )
    assert v.ok is False
    assert any("crontab_error" in item for item in v.items)


# R3-P2-1: SingleInstallServiceHook tears down phone access before wipe
def test_r3_p2_1_service_hook_turns_off_phone_access(tmp_path: Path, monkeypatch):
    from atlas.phone import access as phone_access

    s = _settings(tmp_path)
    state = {"on": True, "called": False}
    monkeypatch.setattr(phone_access, "is_phone_on", lambda _s: state["on"])

    def fake_turn_off(_s, *, runner=None):
        state["called"] = True
        state["on"] = False
        return ["Removed the private network's serving entry for this computer."]

    monkeypatch.setattr(phone_access, "turn_off", fake_turn_off)

    hook = SingleInstallServiceHook(s, runner=lambda _argv: (113, "Could not find service"), home=tmp_path, platform_name="darwin")
    res = hook.stop_and_unload({})
    assert res.ok, res.detail
    assert state["called"] is True
    assert state["on"] is False
    assert hook.verify_removed({}).ok is True

    # If turn_off keeps the manifest behind (e.g. Tailscale serve entry unverifiable), stop_and_unload must fail.
    manifest = phone_access.manifest_path(s)
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text('{"enabled": true}', encoding="utf-8")
    res_kept = hook.stop_and_unload({})
    assert res_kept.ok is False
    assert "phone access" in res_kept.detail.lower()
    assert hook.verify_removed({}).ok is False


# R3-P2-2: Relative --records-dir resolves to absolute path so retry from another cwd succeeds
def test_r3_p2_2_relative_records_dir_persists_absolute_paths(tmp_path: Path, monkeypatch):
    cwd1 = tmp_path / "dir1"
    cwd2 = tmp_path / "dir2"
    cwd1.mkdir()
    cwd2.mkdir()
    monkeypatch.chdir(cwd1)

    s = _settings(tmp_path)
    plan = build_plan(s, records_root=Path("rel_records"))
    assert Path(plan["records_root"]).is_absolute()
    frozen, plan_path = freeze_plan(s, plan)
    assert plan_path.is_absolute()

    monkeypatch.chdir(cwd2)
    recovered = find_existing_in_progress_plan(s)
    assert recovered is not None
    assert recovered[1] == plan_path


# R3-P2-3: Custom-named ATLAS_CONFIG (e.g. pilot.toml) is wiped cleanly in Step 6
def test_r3_p2_3_custom_atlas_config_basename_is_wiped(tmp_path: Path, monkeypatch):
    s = _settings(tmp_path)
    custom_cfg = tmp_path / "pilot.toml"
    custom_cfg.write_text('provider = "ollama"\n', encoding="utf-8")
    monkeypatch.setenv("ATLAS_CONFIG", str(custom_cfg))

    plan = build_plan(s)
    plan["key_names"] = []
    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok, res.detail
    assert not custom_cfg.exists()


# R3-P2-4: Modifying retained audit file after Step 6 fails Step 7 checksum check
def test_r3_p2_4_step7_verifies_retained_audit_file_checksums(tmp_path: Path):
    s = _settings(tmp_path)
    audit.write(s, {"ts": 1000.0, "tool": "fs_read", "verdict": "allow", "reason": "safe"}, {})

    plan = build_plan(s)
    plan["key_names"] = []
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok
    assert wipe_targets(s, frozen, plan_path, hooks=OffboardHooks.noop()).ok

    # Alter retained audit.jsonl after Step 6
    retained = Path(frozen["records_dir"]) / "audit.jsonl"
    retained.write_text(retained.read_text(encoding="utf-8") + "\n", encoding="utf-8")

    v = verify_nothing_left(
        s, frozen, plan_path, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
        scheduler_reader=lambda: {},
    )
    assert v.ok is False
    assert any("checksum" in item.lower() for item in v.items)


# R3-P2-5: Restored modified startup file (.zshrc) passes Step 7 verification
def test_r3_p2_5_restored_modified_startup_file_passes_step7(tmp_path: Path):
    s = _settings(tmp_path)
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    zshrc = fake_home / ".zshrc"
    zshrc.write_text("# original zshrc\n", encoding="utf-8")

    before = snapshot_startup_entries(s, home=fake_home, platform_name="darwin", scheduler_reader=lambda: {})
    zshrc.write_text("# original zshrc\nalias foo=bar\n", encoding="utf-8")
    after = snapshot_startup_entries(s, home=fake_home, platform_name="darwin", scheduler_reader=lambda: {})
    added = diff_and_record_startup_entries(s, before, after)
    assert added[0]["kind"] == "modified"
    assert added[0].get("before_fingerprint")

    plan = build_plan(s)
    plan["key_names"] = []
    plan["recorded_startup_entries"] = added
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok
    assert wipe_targets(s, frozen, plan_path, hooks=OffboardHooks.noop()).ok

    # Still modified -> fails Step 7
    v_mod = verify_nothing_left(
        s, frozen, plan_path, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp", scheduler_reader=lambda: {},
    )
    assert v_mod.ok is False

    # Restored to original content -> passes Step 7 without deleting user's .zshrc!
    zshrc.write_text("# original zshrc\n", encoding="utf-8")
    v_ok = verify_nothing_left(
        s, frozen, plan_path, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp", scheduler_reader=lambda: {},
    )
    assert v_ok.ok is True, v_ok.detail


# R3-P2-6: Moving a directory rebases tracked descendant paths so Atlas-created children stay tracked
def test_r3_p2_6_directory_move_rebases_tracked_descendants(tmp_path: Path):
    s = _settings(tmp_path)
    d1 = s.workspace / "dir_a"
    d2 = s.workspace / "dir_b"
    f = d1 / "child.txt"

    with using_settings(s):
        files_tools.fs_mkdir(str(d1))
        files_tools.fs_write(str(f), "atlas child")
        files_tools.fs_move(str(d1), str(d2))

    classified = classify_tracked_files(s)
    assert str((d2 / "child.txt").resolve()) in classified["atlas_created"]


# R3-P2-7: Suspending keeps cached BrowserEngine reusable (no duplicate engines/callbacks)
def test_r3_p2_7_suspend_keeps_browser_engine_reusable_without_duplicating(tmp_path: Path):
    s = _settings(tmp_path)
    eng1 = browser_engine.engine_for(s)
    suspension.suspend(s, "pause", by="terminal")
    suspension.resume(s, "back", by="terminal")
    eng2 = browser_engine.engine_for(s)
    assert eng2 is eng1
