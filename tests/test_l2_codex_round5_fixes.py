"""Regression tests for all 14 Codex Round-5 review findings (7 P1, 7 P2)."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
from pathlib import Path

import pytest

from atlas import audit
from atlas.browser.actions import using_settings
from atlas.config import LifecycleConfig, Settings
from atlas.employees.contracts import OffboardHooks
from atlas.lifecycle.file_record import classify_tracked_files
from atlas.lifecycle.offboard import SingleInstallServiceHook, offboarding_status, run_offboard
from atlas.lifecycle.offboard_ops import (
    _cmdline_matches_managed_employee,
    export_archive,
    verify_nothing_left,
    wipe_targets,
)
from atlas.lifecycle.offboard_plan import (
    build_plan,
    check_id_offboarded,
    freeze_plan,
    offboarding_block_reason,
    state_marker_path,
)
from atlas.lifecycle.records_volume import RecordsVolumeError, VolumeProbeInfo, write_volume_pin
from atlas.lifecycle.startup_record import default_scheduler_reader
from atlas.lifecycle import suspension
from atlas.tools import files as files_tools


def _settings(tmp_path: Path, *, state_dir: Path | None = None, records_dir: Path | None = None, workspace: Path | None = None) -> Settings:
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


# R5-P1-1: Binary deliverable inside workspace/tasks/<id>/ omitted from export is preserved during Step 6 wipe
def test_r5_p1_1_omitted_binary_task_deliverable_preserved(tmp_path: Path):
    s = _settings(tmp_path)
    task_dir = s.workspace / "tasks" / "task-42"
    task_dir.mkdir(parents=True)
    text_note = task_dir / "summary.md"
    text_note.write_text("task summary text", encoding="utf-8")
    pdf_file = task_dir / "deliverable.pdf"
    pdf_bytes = b"%PDF-1.7\x00\xff\xfe\xfdbinary-report"
    pdf_file.write_bytes(pdf_bytes)

    plan = build_plan(s)
    plan["key_names"] = []
    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok, res.detail
    # Backed-up text note is deleted, unbacked-up binary deliverable is preserved!
    assert not text_note.exists()
    assert pdf_file.is_file()
    assert pdf_file.read_bytes() == pdf_bytes
    assert str(pdf_file.resolve()) in res.plan["omitted_binary_files"]


# R5-P1-2: Custom-state install remains blocked after config deletion when falling back to default state_dir
def test_r5_p1_2_custom_state_install_stays_blocked_after_config_fallback(tmp_path: Path, monkeypatch):
    from atlas import platform as platform_mod

    fake_default_state = tmp_path / "default_state"
    rec_root = tmp_path / "records"
    custom_state = tmp_path / "custom_state"
    ws = tmp_path / "ws"
    custom_state.mkdir()
    ws.mkdir()

    real_plat = platform_mod.current()
    class FakePlat:
        name = real_plat.name
        def config_dir(self):
            return tmp_path / "cfg"
        def state_dir(self):
            return fake_default_state
        def config_state_dirs(self):
            return [fake_default_state]

    monkeypatch.setattr(platform_mod, "current", lambda: FakePlat())

    s_custom = _settings(tmp_path, state_dir=custom_state, records_dir=rec_root, workspace=ws)
    plan = build_plan(s_custom)
    plan["key_names"] = []
    res = run_offboard(
        s_custom, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok, res.detail

    # After config deletion, a fresh invocation falls back to default state_dir (which has no install.json)
    s_fallback = Settings(
        workspace=tmp_path / "other_default_ws",
        state_dir=fake_default_state,
        lifecycle=LifecycleConfig(records_dir=str(rec_root)),
    )
    assert offboarding_block_reason(s_fallback) is not None
    assert suspension.is_suspended(s_fallback) is True

    # An unrelated install with its own state_dir and workspace is NOT blocked!
    s_unrelated = _settings(
        tmp_path, state_dir=tmp_path / "unrelated_state", records_dir=rec_root, workspace=tmp_path / "unrelated_ws"
    )
    assert offboarding_block_reason(s_unrelated) is None


# R5-P1-3: Wipe persists `started` checkpoint before deleting anything so partial wipe cannot rebuild archive
def test_r5_p1_3_wipe_persists_started_checkpoint_before_deletions(tmp_path: Path, monkeypatch):
    s = _settings(tmp_path)
    plan = build_plan(s)
    plan["key_names"] = []
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok

    # Interrupt wipe mid-way right after it starts deleting (simulate crash inside broker_hook.remove_mirrors)
    class CrashingBrokerHook:
        def quiesce_and_seal(self, emp_id, fp):
            from atlas.employees.contracts import OffboardHookResult
            return OffboardHookResult(ok=True)
        def revoke_all_leases(self, emp_id, fp):
            from atlas.employees.contracts import OffboardHookResult
            return OffboardHookResult(ok=True)
        def remove_mirrors(self, emp_id, fp):
            raise RuntimeError("simulated power loss mid-wipe")

    base = OffboardHooks.noop()
    crash_hooks = OffboardHooks(
        service_hook=base.service_hook,
        broker_hook=CrashingBrokerHook(),
        signing_hook=base.signing_hook,
        account_hook=base.account_hook,
    )
    with pytest.raises(RuntimeError, match="simulated power loss"):
        wipe_targets(s, frozen, plan_path, hooks=crash_hooks)

    reloaded = json.loads(plan_path.read_text(encoding="utf-8"))
    assert reloaded["stages"]["wipe"]["status"] == "started"

    # If the original export archive is now missing, export_archive MUST refuse to rebuild a partial archive!
    Path(reloaded["archive"]["path"]).unlink()
    re_exp = export_archive(s, reloaded, plan_path)
    assert re_exp.ok is False
    assert "wipe" in re_exp.detail.lower() or "refusing" in re_exp.detail.lower()


# R5-P1-4: SingleInstallServiceHook.stop_and_unload verifies service removal BEFORE advancing to wipe
def test_r5_p1_4_service_hook_confirms_unload_before_wipe(tmp_path: Path):
    s = _settings(tmp_path)

    # Simulate launchctl bootout failing silently so `launchctl print` still reports loaded (exit 0)
    def still_loaded_runner(argv):
        if argv[0] == "launchctl" and argv[1] == "print":
            return (0, "state = running\n")
        return (0, "")

    hook = SingleInstallServiceHook(s, runner=still_loaded_runner, home=tmp_path, platform_name="darwin")
    res = hook.stop_and_unload({})
    assert res.ok is False
    assert "could not be confirmed" in res.detail.lower() or "still" in res.detail.lower()


# R5-P1-5: Step 6 deletes only frozen target temp_paths and never blindly sweeps unrelated temp entries
def test_r5_p1_5_temp_cleanup_scoped_to_frozen_target_inventory(tmp_path: Path, monkeypatch):
    s = _settings(tmp_path)
    shared_tmp = tmp_path / "shared_tmp"
    shared_tmp.mkdir()
    frozen_tmp_entry = shared_tmp / "atlas-tool-mine"
    frozen_tmp_entry.mkdir()
    other_install_entry = shared_tmp / "atlas-tool-other-live"
    other_install_entry.mkdir()

    plan = build_plan(s)
    plan["key_names"] = []
    # Only frozen_tmp_entry belongs to this frozen plan
    plan["temp_paths"] = [str(frozen_tmp_entry)]

    monkeypatch.setattr("tempfile.gettempdir", lambda: str(shared_tmp))
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok
    assert wipe_targets(s, frozen, plan_path, hooks=OffboardHooks.noop()).ok

    assert not frozen_tmp_entry.exists()
    # Unrelated install's live temp folder in shared /tmp was NOT blindly deleted!
    assert other_install_entry.is_dir()


# R5-P1-6: Managed employee process matcher requires exact labels/paths (sam != samira)
def test_r5_p1_6_managed_employee_matcher_exact_labels_and_paths():
    # Prefix-sharing employee `samira` must NOT match `sam`!
    assert _cmdline_matches_managed_employee(
        ["/usr/bin/python3", "-m", "atlas", "--label", "dev.atlas.emp.samira"],
        employee="sam",
        user="_atlas_samira",
        browser_dir="/var/atlas/emp/sam/browser",
        browser_dir_resolved="/var/atlas/emp/sam/browser",
        state_dir="/var/atlas/emp/sam/state",
    ) is False
    assert _cmdline_matches_managed_employee(
        ["/usr/bin/chrome", "--user-data-dir=/var/atlas/emp/samira/browser"],
        employee="sam",
        user="nobody",
        browser_dir="/var/atlas/emp/sam/browser",
        browser_dir_resolved="/var/atlas/emp/sam/browser",
        state_dir="/var/atlas/emp/sam/state",
    ) is False
    # Exact matches for `sam` DO match:
    assert _cmdline_matches_managed_employee(
        ["/usr/bin/python3", "-m", "atlas", "--label", "dev.atlas.emp.sam"],
        employee="sam",
        user="nobody",
        browser_dir="/var/atlas/emp/sam/browser",
        browser_dir_resolved="/var/atlas/emp/sam/browser",
        state_dir="/var/atlas/emp/sam/state",
    ) is True
    assert _cmdline_matches_managed_employee(
        ["/usr/bin/chrome", "--user-data-dir=/var/atlas/emp/sam/browser/Profile1"],
        employee="sam",
        user="nobody",
        browser_dir="/var/atlas/emp/sam/browser",
        browser_dir_resolved="/var/atlas/emp/sam/browser",
        state_dir="/var/atlas/emp/sam/state",
    ) is True


# R5-P1-7: Corrupt offboarded-ids.jsonl halts Step 6 and fails Step 7 instead of pretending retirement succeeded
def test_r5_p1_7_corrupt_tombstones_ledger_halts_wipe_and_fails_step7(tmp_path: Path):
    s = _settings(tmp_path)
    tomb = tmp_path / "offboarded-ids.jsonl"
    tomb.write_text("{corrupt json line\n", encoding="utf-8")

    ok_ledger, found, detail = check_id_offboarded(tomb, "emp-bob-1")
    assert ok_ledger is False
    assert found is False
    assert "corrupt" in detail.lower()

    plan = build_plan(s, employee="bob", employee_id="emp-bob-1")
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok

    w = wipe_targets(s, frozen, plan_path, hooks=OffboardHooks.noop(), tombstones_path=tomb)
    assert w.ok is False
    assert "tombstone" in w.detail.lower()

    v = verify_nothing_left(
        s, frozen, plan_path, hooks=OffboardHooks.noop(),
        tombstones_path=tomb,
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
    )
    assert v.ok is False
    assert any("offboarded-ids.jsonl" in item for item in v.items)


# R5-P2-1: default_scheduler_reader inspects queued `at` job bodies via `at -c <job_id>`
def test_r5_p2_1_at_job_command_bodies_inspected(monkeypatch):
    def fake_run(argv, **_kw):
        if argv == ["crontab", "-l"]:
            return subprocess.CompletedProcess(argv, 1, "", "crontab: no crontab for user\n")
        if argv == ["atq"]:
            return subprocess.CompletedProcess(argv, 0, "42\tSun Dec  6 12:00:00 2026 a user\n", "")
        if argv == ["at", "-c", "42"]:
            return subprocess.CompletedProcess(argv, 0, "#!/bin/sh\natlas schedule\n", "")
        raise AssertionError(f"unexpected argv: {argv}")

    monkeypatch.setattr(subprocess, "run", fake_run)
    snap = default_scheduler_reader()
    assert "atlas schedule" in snap["atq"]
    assert "atq_error" not in snap

    # If `at -c 42` fails, report atq_error!
    def failing_at_c(argv, **_kw):
        if argv == ["at", "-c", "42"]:
            return subprocess.CompletedProcess(argv, 1, "", "permission denied")
        return fake_run(argv)

    monkeypatch.setattr(subprocess, "run", failing_at_c)
    snap_err = default_scheduler_reader()
    assert "atq_error" in snap_err


# R5-P2-2: run_offboard validates records volume BEFORE creating lock directory on unmounted path
def test_r5_p2_2_run_offboard_checks_volume_before_creating_lock_dir(tmp_path: Path):
    s = _settings(tmp_path)
    unmounted_root = tmp_path / "unmounted_ext" / "records"
    pin = tmp_path / "pin.json"
    write_volume_pin(pin, volume_uuid="UUID-REAL", mount_point=str(unmounted_root))

    ok_probe = lambda _p: VolumeProbeInfo(
        mounted=True, mount_point=str(unmounted_root), volume_uuid="UUID-REAL", ownership_enabled=True
    )
    plan = build_plan(s, records_root=unmounted_root, pin_path=pin, require_external_check=True, probe_fn=ok_probe)
    plan["key_names"] = []
    assert not unmounted_root.exists()

    # Now volume is unmounted when run_offboard executes -> MUST raise BEFORE creating unmounted_root!
    unmounted_probe = lambda _p: VolumeProbeInfo(
        mounted=False, mount_point=str(unmounted_root), volume_uuid="", ownership_enabled=False
    )
    with pytest.raises(RecordsVolumeError):
        run_offboard(
            s, plan, hooks=OffboardHooks.noop(),
            pin_path=pin, require_external_check=True, probe_fn=unmounted_probe,
        )
    assert not unmounted_root.exists()


# R5-P2-3: User replacing an Atlas-created destination before fs_move over it classifies dst as changed_by_atlas
def test_r5_p2_3_user_replaced_atlas_dst_preserved_after_move(tmp_path: Path):
    s = _settings(tmp_path)
    src = s.workspace / "atlas_src.txt"
    dst = s.workspace / "atlas_dst.txt"

    with using_settings(s):
        files_tools.fs_write(str(src), "atlas source")
        files_tools.fs_write(str(dst), "atlas initial dst")

    # User independently replaces dst with their own file
    dst.unlink()
    dst.write_text("user replaced content", encoding="utf-8")

    # Atlas later moves atlas_src over dst -> dst must now be `changed_by_atlas`, NOT `atlas_created`!
    with using_settings(s):
        files_tools.fs_move(str(src), str(dst))

    classified = classify_tracked_files(s)
    dst_str = str(dst.resolve())
    assert dst_str not in classified["atlas_created"]
    assert dst_str in classified["changed_by_atlas"]


# R5-P2-4: Symlinked state_dir does not unlink audit.jsonl inside the symlink target
def test_r5_p2_4_symlinked_state_dir_does_not_unlink_target_audit_log(tmp_path: Path):
    real_target = tmp_path / "real_target"
    real_target.mkdir()
    target_audit = real_target / "audit.jsonl"
    target_audit.write_text('{"tool":"keep","hash":"abc","prev_hash":""}\n', encoding="utf-8")

    ws = tmp_path / "ws"
    ws.mkdir()
    state_link = tmp_path / "state_link"
    os.symlink(real_target, state_link)
    s = Settings(
        workspace=ws, state_dir=state_link,
        lifecycle=LifecycleConfig(records_dir=str(tmp_path / "records")),
    )
    plan = build_plan(s)
    plan["key_names"] = []
    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok, res.detail
    assert not os.path.lexists(state_link)
    assert target_audit.is_file()


# R5-P2-5: Hard-linked SQLite DB inside wiped dir is unlinked without VACUUM rewriting the external inode
def test_r5_p2_5_hardlinked_sqlite_not_vacuumed_on_wipe(tmp_path: Path, monkeypatch):
    from atlas.lifecycle import offboard_ops

    s = _settings(tmp_path)
    external_db = tmp_path / "retained_external.db"
    conn = sqlite3.connect(external_db)
    conn.execute("CREATE TABLE t (x TEXT)")
    conn.execute("INSERT INTO t VALUES ('important')")
    conn.commit()
    conn.close()

    linked_db = s.state_dir / "linked.db"
    os.link(external_db, linked_db)

    vacuumed: list[Path] = []
    real_sec = offboard_ops._secure_delete_sqlite
    monkeypatch.setattr(offboard_ops, "_secure_delete_sqlite", lambda p: (vacuumed.append(p), real_sec(p)))

    offboard_ops._safe_unlink_or_rmdir(linked_db)
    assert not linked_db.exists()
    assert linked_db not in vacuumed
    assert external_db.is_file()


# R5-P2-6: Damaged non-dict offboarding marker does not crash offboarding_status()
def test_r5_p2_6_damaged_list_marker_handled_by_offboarding_status(tmp_path: Path):
    s = _settings(tmp_path)
    marker = state_marker_path(s)
    marker.write_text("[]", encoding="utf-8")

    st = offboarding_status(s)
    assert st["active"] is True
    assert st["status"] == "damaged"
    assert st["complete"] is False


# R5-P2-7: _last_hash_in_file reads audit tail in bounded chunks without scanning full log
def test_r5_p2_7_audit_last_hash_reads_tail_bounded(tmp_path: Path):
    s = _settings(tmp_path)
    # Write > 25 KB of audit entries (well above 8 KiB chunk size)
    for i in range(120):
        audit.write(s, {"ts": 1000.0 + i, "tool": f"tool_{i}", "verdict": "allow", "reason": "x" * 200}, {})

    audit_file = s.state_dir / "audit.jsonl"
    assert audit_file.stat().st_size > 20000

    ok, detail, count, first_h, last_h = audit.verify_chain(s)
    assert ok, detail
    assert count == 120
    assert audit._last_hash_in_file(audit_file, chunk_size=1024) == last_h


# Invariant sweep: post-offboard identity guard, symlink state recovery, EOL scheduler match, certificate notes
def test_invariant_sweep_fixes(tmp_path: Path, monkeypatch):
    from atlas.agent.loop import Agent
    from atlas.interfaces.web import build_app
    from atlas.lifecycle import offboard_plan
    from atlas.lifecycle.identity import install_identity_path
    from atlas.lifecycle.offboard_plan import find_existing_in_progress_plan

    monkeypatch.setattr(offboard_plan, "_platform_default_records_root", lambda: tmp_path / "platform_records")

    # 1. Agent() and build_app() do not recreate install.json or bypass suspension after offboarding wipe
    s = _settings(tmp_path)
    plan = build_plan(s)
    plan["key_names"] = []
    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok, res.detail
    assert not install_identity_path(s).exists()

    Agent(None, s, None, [])  # type: ignore[arg-type]
    assert not install_identity_path(s).exists()
    build_app(s)
    assert not install_identity_path(s).exists()
    assert suspension.is_suspended(s) is True

    # 2. find_existing_in_progress_plan recovers an in-progress plan whose state_dir is a symlink
    real_target = tmp_path / "sym_target"
    real_target.mkdir()
    state_link = tmp_path / "sym_state"
    os.symlink(real_target, state_link)
    s_sym = _settings(tmp_path, state_dir=state_link, records_dir=tmp_path / "sym_rec", workspace=tmp_path / "sym_ws")
    plan_sym = build_plan(s_sym)
    plan_sym["key_names"] = []
    frozen_sym, path_sym = freeze_plan(s_sym, plan_sym)
    recovered = find_existing_in_progress_plan(s_sym)
    assert recovered is not None
    assert recovered[1] == path_sym

    # 3. verify_nothing_left catches `/opt/bin/atlas` at EOL (no trailing space)
    s3 = _settings(tmp_path, state_dir=tmp_path / "s3", records_dir=tmp_path / "r3", workspace=tmp_path / "w3")
    plan3 = build_plan(s3)
    plan3["key_names"] = []
    frozen3, path3 = freeze_plan(s3, plan3)
    assert export_archive(s3, frozen3, path3).ok
    assert wipe_targets(s3, frozen3, path3, hooks=OffboardHooks.noop()).ok
    v = verify_nothing_left(
        s3, frozen3, path3, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {"crontab": "0 9 * * * /opt/bin/atlas\n", "atq": ""},
        temp_root=tmp_path / "empty_tmp3",
    )
    assert v.ok is False
    assert any("scheduler" in item.lower() for item in v.items)

    # 4. certificate.md lists omitted_binary_files when binary deliverables were preserved
    w4 = tmp_path / "w4"
    task_dir = w4 / "tasks" / "t1"
    task_dir.mkdir(parents=True)
    bin_file = task_dir / "report.pdf"
    bin_file.write_bytes(b"%PDF-1.7\x00\xff\xfebinary")
    s4 = _settings(tmp_path, state_dir=tmp_path / "s4", records_dir=tmp_path / "r4", workspace=w4)
    plan4 = build_plan(s4)
    plan4["key_names"] = []
    res4 = run_offboard(
        s4, plan4, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp4",
    )
    assert res4.ok, res4.detail
    cert_md = (Path(res4.plan["records_dir"]) / "certificate.md").read_text(encoding="utf-8")
    assert "report.pdf" in cert_md
    assert "omitted from scrubbed export" in cert_md
