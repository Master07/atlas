"""Regression tests for all 15 Round-2 Codex E1 review findings (10 P1, 5 P2)."""
from __future__ import annotations

import json
import os
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from atlas import audit, secrets as secrets_mod
from atlas.browser.actions import using_settings
from atlas.config import Settings
from atlas.employees.contracts import OffboardHooks
from atlas.lifecycle.file_record import classify_tracked_files, record_file_write
from atlas.lifecycle.identity import candidate_config_and_state_locations
from atlas.lifecycle.offboard import SingleInstallServiceHook, run_offboard
from atlas.lifecycle.offboard_ops import (
    _default_find_atlas_processes,
    _default_key_tester,
    export_archive,
    purge_expired_records,
    stop_everything,
    verify_nothing_left,
    wipe_targets,
)
from atlas.lifecycle.offboard_plan import build_plan, find_existing_in_progress_plan, freeze_plan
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


# R2-P1-1: Pre-upgrade unhashed audit rows tolerated before first hashed row; tamper after chain still fails before wipe
def test_r2_p1_1_legacy_unhashed_audit_rows_verified_and_tamper_stops_before_wipe(tmp_path: Path):
    s = _settings(tmp_path)
    ap = s.state_dir / "audit.jsonl"
    # Pre-L2 legacy unhashed entries
    ap.write_text(
        json.dumps({"ts": 100.0, "tool": "fs_read", "verdict": "allow", "reason": "safe"}) + "\n",
        encoding="utf-8",
    )
    # Post-L2 hashed entries appended afterwards
    audit.write(s, {"ts": 101.0, "tool": "fs_write", "verdict": "allow", "reason": "confirm"}, {})
    audit.write(s, {"ts": 102.0, "tool": "fs_read", "verdict": "allow", "reason": "safe"}, {})

    ok, detail, count, first_h, last_h = audit.verify_chain(s)
    assert ok is True, detail
    assert count == 3 and first_h and last_h

    # Tamper with hashed entry -> wipe_targets must stop BEFORE deleting state_dir!
    plan = build_plan(s)
    plan["key_names"] = []
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok

    lines = ap.read_text(encoding="utf-8").splitlines()
    bad = json.loads(lines[-1])
    bad["verdict"] = "deny"
    lines[-1] = json.dumps(bad)
    ap.write_text("\n".join(lines) + "\n", encoding="utf-8")

    w = wipe_targets(s, frozen, plan_path, hooks=OffboardHooks.noop())
    assert w.ok is False
    assert "audit" in w.detail.lower()
    assert s.state_dir.exists()


# R2-P1-2: Audit anchor refreshed in Step 2 AFTER suspension & process shutdown (survives rotation during Step 1)
def test_r2_p1_2_audit_anchor_captured_after_stop_survives_suspension_rotation(tmp_path: Path):
    s = _settings(tmp_path)
    s.log_max_bytes = 500
    for i in range(4):
        audit.write(s, {"ts": 1000.0 + i, "tool": "fs_read", "verdict": "allow", "reason": "safe"}, {})

    plan = build_plan(s)
    plan["key_names"] = []
    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok, res.detail


# R2-P1-3: Kept custom credential value is registered & scrubbed before export
def test_r2_p1_3_kept_custom_secret_is_scrubbed_from_export(tmp_path: Path):
    s = _settings(tmp_path)
    secret_val = "very-custom-nonstandard-token-77665544"
    secrets_mod.set_secret("CUSTOM_VENDOR_TOKEN", secret_val, settings=s)

    doc = s.workspace / "notes.txt"
    doc.write_text(f"my custom credential is {secret_val}", encoding="utf-8")
    record_file_write(s, doc, existed_before=False)

    plan = build_plan(s, keep_keys=["CUSTOM_VENDOR_TOKEN"])
    assert "CUSTOM_VENDOR_TOKEN" in plan["key_names"]
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok

    with tarfile.open(frozen["archive"]["path"], "r:gz") as tf:
        body = tf.extractfile("workspace/notes.txt").read().decode("utf-8")
        assert secret_val not in body


# R2-P1-4: Distinct keyring and .env values for the same key are BOTH verified
def test_r2_p1_4_distinct_keyring_and_dotenv_values_verified_separately(tmp_path: Path):
    s = _settings(tmp_path)
    secrets_mod.set_secret("OPENAI_API_KEY", "sk-revoked-keyring-val", settings=s)
    env_file = tmp_path / ".env"
    env_file.write_text("OPENAI_API_KEY=sk-still-live-dotenv-val\n", encoding="utf-8")

    tested: list[str] = []

    def verifier(_name: str, val: str, _role: str) -> tuple[int, str]:
        tested.append(val)
        return (401, "revoked") if val == "sk-revoked-keyring-val" else (200, "still live!")

    status, detail = _default_key_tester(
        "OPENAI_API_KEY",
        role="openai",
        env_files=[env_file],
        value_verifier=verifier,
    )
    assert status == 200
    assert set(tested) == {"sk-revoked-keyring-val", "sk-still-live-dotenv-val"}


# R2-P1-5: Symlinked legacy folder preserves final component so wipe unlinks link, never target
def test_r2_p1_5_symlinked_legacy_dir_preserves_target_contents(tmp_path: Path, monkeypatch):
    s = _settings(tmp_path)
    shared_target = tmp_path / "shared_data"
    shared_target.mkdir()
    important = shared_target / "important.txt"
    important.write_text("do not delete", encoding="utf-8")

    home = Path(os.environ["HOME"])
    legacy_parent = home / "Library" / "Application Support"
    legacy_parent.mkdir(parents=True, exist_ok=True)
    legacy_link = legacy_parent / "atlas"
    legacy_link.symlink_to(shared_target)

    locs = candidate_config_and_state_locations(s)
    assert any(os.path.islink(d) for d in locs["legacy_dirs"])

    plan = build_plan(s)
    plan["key_names"] = []
    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok, res.detail
    assert not os.path.lexists(legacy_link)
    assert important.is_file() and important.read_text(encoding="utf-8") == "do not delete"


# R2-P1-6: User replaces Atlas-created file, then Atlas moves/overwrites it -> must stay user-owned!
def test_r2_p1_6_user_replaced_file_does_not_inherit_atlas_ownership_on_move_or_overwrite(tmp_path: Path):
    s = _settings(tmp_path)
    p = s.workspace / "doc.txt"
    moved = s.workspace / "doc_moved.txt"

    with using_settings(s):
        files_tools.fs_write(str(p), "atlas v1")
        # User deletes and creates their own file at the same path
        p.unlink()
        p.write_text("user replaced file", encoding="utf-8")
        # Atlas later moves that file
        files_tools.fs_move(str(p), str(moved))

    classified = classify_tracked_files(s)
    assert str(moved.resolve()) not in classified["atlas_created"]
    assert str(moved.resolve()) in classified["changed_by_atlas"]


# R2-P1-7: External Atlas-created files with the same basename in different allowed roots do NOT collide
def test_r2_p1_7_external_same_basename_files_exported_uniquely(tmp_path: Path):
    s = _settings(tmp_path)
    r1 = tmp_path / "root1"
    r2 = tmp_path / "root2"
    r1.mkdir()
    r2.mkdir()
    s.policy.allow_roots = [r1, r2]

    f1 = r1 / "report.txt"
    f2 = r2 / "report.txt"
    f1.write_text("content from root 1", encoding="utf-8")
    f2.write_text("content from root 2", encoding="utf-8")
    record_file_write(s, f1, existed_before=False)
    record_file_write(s, f2, existed_before=False)

    plan = build_plan(s)
    frozen, plan_path = freeze_plan(s, plan)
    res = export_archive(s, frozen, plan_path)
    assert res.ok, res.detail

    with tarfile.open(frozen["archive"]["path"], "r:gz") as tf:
        ext_members = [n for n in tf.getnames() if n.startswith("external/")]
        assert len(ext_members) == 2
        contents = {tf.extractfile(m).read().decode("utf-8") for m in ext_members}
        assert contents == {"content from root 1", "content from root 2"}


# R2-P1-8: Managed-mode process finder NEVER matches owner cockpit or other employees
def test_r2_p1_8_managed_process_finder_does_not_match_other_employees_or_owner(monkeypatch):
    import psutil

    fake_procs = [
        SimpleNamespace(info={"pid": 1001, "username": "_atlas_juno", "cmdline": ["python", "-m", "atlas.emp"]}, pid=1001, children=lambda recursive=True: []),
        SimpleNamespace(info={"pid": 1002, "username": "_atlas_wren", "cmdline": ["python", "-m", "atlas.emp"]}, pid=1002, children=lambda recursive=True: []),
        SimpleNamespace(info={"pid": 1003, "username": "owner", "cmdline": ["/usr/local/bin/atlas", "web"]}, pid=1003, children=lambda recursive=True: []),
    ]
    monkeypatch.setattr(psutil, "process_iter", lambda attrs: fake_procs)

    plan = {
        "mode": "managed-employee",
        "employee": "juno",
        "browser_dir": "/Library/Atlas/employees/juno/state/browser",
        "state_dir": "/Library/Atlas/employees/juno/state",
    }
    matched = _default_find_atlas_processes(plan)
    assert matched == [1001]


# R2-P1-9: Bare retry recovers frozen plan even after custom config.toml is deleted in Step 6
def test_r2_p1_9_recover_frozen_plan_after_custom_config_deleted(tmp_path: Path):
    custom_state = tmp_path / "custom_state"
    custom_rec = tmp_path / "custom_records"
    s_custom = Settings(workspace=tmp_path / "ws", state_dir=custom_state)
    s_custom.workspace.mkdir(parents=True, exist_ok=True)
    custom_state.mkdir(parents=True, exist_ok=True)
    s_custom.lifecycle.records_dir = str(custom_rec)

    plan = build_plan(s_custom)
    plan["key_names"] = []
    frozen, plan_path = freeze_plan(s_custom, plan)
    assert export_archive(s_custom, frozen, plan_path).ok
    assert wipe_targets(s_custom, frozen, plan_path, hooks=OffboardHooks.noop()).ok
    assert not custom_state.exists()

    # Now simulate bare `atlas offboard` after custom config.toml was wiped -> default Settings!
    s_default = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "default_state")
    recovered = find_existing_in_progress_plan(s_default)
    assert recovered is not None
    assert recovered[1] == plan_path
    assert recovered[0]["install_id"] == frozen["install_id"]


# R2-P1-10: Missing export archive after wipe has completed MUST NOT be regenerated
def test_r2_p1_10_refuses_to_regenerate_missing_archive_after_wipe(tmp_path: Path):
    s = _settings(tmp_path)
    plan = build_plan(s)
    plan["key_names"] = []
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok
    assert wipe_targets(s, frozen, plan_path, hooks=OffboardHooks.noop()).ok

    # Owner moves/loses the archive after wipe completed
    Path(frozen["archive"]["path"]).unlink()
    res = export_archive(s, frozen, plan_path)
    assert res.ok is False
    assert "wipe" in res.detail.lower() or "missing" in res.detail.lower()


# R2-P2-1: SingleInstallServiceHook.verify_removed checks OS service manager too
def test_r2_p2_1_service_hook_verifies_os_service_manager(tmp_path: Path):
    s = _settings(tmp_path)
    fake_home = tmp_path / "h"
    fake_home.mkdir()

    # Simulate Windows schtasks still reporting the scheduled task even though XML file is gone!
    def fake_runner(argv):
        if argv[0] == "schtasks" and "/Query" in argv:
            return (0, "Status: Ready\n")
        return (1, "")

    hook = SingleInstallServiceHook(s, runner=fake_runner, home=fake_home, platform_name="win32")
    res = hook.verify_removed({})
    assert res.ok is False
    assert "service" in res.detail.lower()


# R2-P2-2: Pre-existing crontab entry naming Atlas fails Step 7 even if never recorded in startup_record
def test_r2_p2_2_preexisting_atlas_crontab_fails_step7(tmp_path: Path):
    s = _settings(tmp_path)
    plan = build_plan(s)
    plan["key_names"] = []
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok
    assert wipe_targets(s, frozen, plan_path, hooks=OffboardHooks.noop()).ok

    v = verify_nothing_left(
        s, frozen, plan_path, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
        scheduler_reader=lambda: {"crontab": "0 9 * * * atlas schedule\n", "atq": ""},
    )
    assert v.ok is False
    assert any("crontab" in item.lower() for item in v.items)


# R2-P2-3: Repo-local atlas.toml in locations.extra_files is exported before wipe
def test_r2_p2_3_repo_local_atlas_toml_is_exported(tmp_path: Path, monkeypatch):
    s = _settings(tmp_path)
    repo_cfg = tmp_path / "atlas.toml"
    repo_cfg.write_text('provider = "ollama"\n', encoding="utf-8")
    monkeypatch.setenv("ATLAS_CONFIG", str(repo_cfg))

    plan = build_plan(s)
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok
    with tarfile.open(frozen["archive"]["path"], "r:gz") as tf:
        assert any(n.endswith("/atlas.toml") for n in tf.getnames())


# R2-P2-4: Grok and Gemini keys have automatic role-based verifiers
def test_r2_p2_4_grok_and_gemini_keys_supported_in_verifier(tmp_path: Path, monkeypatch):
    import httpx

    s = _settings(tmp_path)
    secrets_mod.set_secret("XAI_API_KEY", "xai-revoked-123", settings=s)
    secrets_mod.set_secret("GEMINI_API_KEY", "gem-revoked-456", settings=s)

    seen_urls: list[str] = []

    def fake_get(url, **kwargs):
        seen_urls.append(url)
        if "x.ai" in url:
            return SimpleNamespace(status_code=401, text="unauthorized")
        return SimpleNamespace(status_code=400, text='{"error":{"reason":"API_KEY_INVALID"}}')

    monkeypatch.setattr(httpx, "get", fake_get)

    st_grok, _ = _default_key_tester("XAI_API_KEY", role="grok")
    st_gem, _ = _default_key_tester("GEMINI_API_KEY", role="gemini")
    assert st_grok == 401
    assert st_gem == 401
    assert any("x.ai" in u for u in seen_urls)
    assert any("generativelanguage.googleapis.com" in u for u in seen_urls)


# R2-P2-5: Disconnected external export mount keeps purge record intact for later retry
def test_r2_p2_5_purge_keeps_record_when_external_export_mount_is_missing(tmp_path: Path):
    rec_root = tmp_path / "records"
    rec_dir = rec_root / "inst-ext"
    rec_dir.mkdir(parents=True)
    missing_mount_archive = tmp_path / "unmounted_drive" / "exports" / "export-inst-ext.tar.gz"
    (rec_dir / "offboarding.json").write_text(json.dumps({
        "status": "complete",
        "target_id": "inst-ext",
        "delete_by": "2020-01-01",
        "archive": {"path": str(missing_mount_archive), "sha256": "abc123"},
    }), encoding="utf-8")

    purged = purge_expired_records(rec_root, today="2026-12-06")
    assert purged == []
    assert rec_dir.exists()
