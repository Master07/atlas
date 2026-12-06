"""Failing-first tests for E1 L2a: offboarding plan, frozen record, volume check, resume lockout, zero-trust."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from atlas.config import Settings
from atlas.lifecycle import suspension
from atlas.safety.policy import decide
from atlas.tools import get_tool
from atlas.tools.shell_sandbox import blocked_places


def _settings(tmp_path: Path, **extra) -> Settings:
    ws = tmp_path / "ws"
    st = tmp_path / "state"
    rec = tmp_path / "records"
    ws.mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    s = Settings(workspace=ws, state_dir=st, **extra)
    s.lifecycle.records_dir = str(rec)
    return s


def test_install_identity_created_once_and_preserved(tmp_path: Path):
    from atlas.lifecycle.identity import ensure_install_identity, install_identity_path

    s = _settings(tmp_path)
    first = ensure_install_identity(s)
    assert first.install_id
    assert len(first.install_id) >= 12
    assert first.first_started_at > 0
    assert install_identity_path(s).is_file()

    second = ensure_install_identity(s)
    assert second == first


def test_records_volume_fails_closed_on_unmounted_noowners_or_uuid_mismatch(tmp_path: Path):
    from atlas.lifecycle.records_volume import (
        VolumeProbeInfo,
        RecordsVolumeError,
        check_records_volume,
        write_volume_pin,
    )

    pin_path = tmp_path / "records-volume.json"
    vol_path = Path("/Volumes/External_SSD/atlas-work/records")
    write_volume_pin(pin_path, volume_uuid="UUID-GOOD-1234", mount_point="/Volumes/External_SSD")

    # 1. Unmounted volume fails closed
    with pytest.raises(RecordsVolumeError, match="mounted"):
        check_records_volume(
            vol_path,
            pin_path=pin_path,
            probe_fn=lambda _p: VolumeProbeInfo(
                mounted=False, mount_point="/Volumes/External_SSD",
                volume_uuid="", ownership_enabled=False,
            ),
        )

    # 2. Mismatched UUID fails closed
    with pytest.raises(RecordsVolumeError, match="UUID"):
        check_records_volume(
            vol_path,
            pin_path=pin_path,
            probe_fn=lambda _p: VolumeProbeInfo(
                mounted=True, mount_point="/Volumes/External_SSD",
                volume_uuid="UUID-WRONG-9999", ownership_enabled=True,
            ),
        )

    # 3. Ownership disabled (noowners / MNT_IGNORE_OWNERSHIP) fails closed
    with pytest.raises(RecordsVolumeError, match="ownership"):
        check_records_volume(
            vol_path,
            pin_path=pin_path,
            probe_fn=lambda _p: VolumeProbeInfo(
                mounted=True, mount_point="/Volumes/External_SSD",
                volume_uuid="UUID-GOOD-1234", ownership_enabled=False,
            ),
        )

    # 4. Missing pin file fails closed
    with pytest.raises(RecordsVolumeError, match="pin"):
        check_records_volume(
            vol_path,
            pin_path=tmp_path / "missing-pin.json",
            probe_fn=lambda _p: VolumeProbeInfo(
                mounted=True, mount_point="/Volumes/External_SSD",
                volume_uuid="UUID-GOOD-1234", ownership_enabled=True,
            ),
        )

    # 5. Mounted + matching UUID + ownership enabled passes
    info = check_records_volume(
        vol_path,
        pin_path=pin_path,
        probe_fn=lambda _p: VolumeProbeInfo(
            mounted=True, mount_point="/Volumes/External_SSD",
            volume_uuid="UUID-GOOD-1234", ownership_enabled=True,
        ),
    )
    assert info.volume_uuid == "UUID-GOOD-1234"
    assert info.ownership_enabled is True


def test_plan_is_read_only_and_freeze_writes_plan_and_suspends(tmp_path: Path, monkeypatch):
    from atlas.lifecycle.offboard_plan import build_plan, freeze_plan

    s = _settings(tmp_path)
    (s.workspace / "atlas-note.txt").write_text("hello", encoding="utf-8")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-value-never-written-12345")

    plan = build_plan(s)
    assert plan["mode"] == "single-install"
    assert plan["status"] == "planned"
    assert plan["install_id"]
    # Step 0 must not write offboarding.json or suspend Atlas
    rec_root = Path(s.lifecycle.records_dir)
    assert not (rec_root / plan["install_id"] / "offboarding.json").exists()
    assert not suspension.is_suspended(s)
    # Key values must never appear anywhere in the plan
    assert "sk-secret-value-never-written-12345" not in json.dumps(plan)

    frozen, plan_path = freeze_plan(s, plan)
    assert plan_path.is_file()
    assert frozen["status"] == "in progress"
    assert suspension.is_suspended(s)
    assert suspension.status(s).reason == "offboarding"
    assert "sk-secret-value-never-written-12345" not in plan_path.read_text(encoding="utf-8")


def test_freeze_refuses_overwrite_and_namespaces_same_slug_by_employee_id(tmp_path: Path):
    from atlas.lifecycle.offboard_plan import OffboardError, build_plan, freeze_plan

    s = _settings(tmp_path)
    rec_root = Path(s.lifecycle.records_dir)

    plan1 = build_plan(s, employee="juno", employee_id="emp-juno-0001")
    frozen1, path1 = freeze_plan(s, plan1)
    assert path1 == rec_root / "juno" / "emp-juno-0001" / "offboarding.json"

    # Re-freezing an in-progress plan with the same ID returns the existing frozen plan
    resumed, path1_again = freeze_plan(s, plan1)
    assert path1_again == path1
    assert resumed["employee_id"] == "emp-juno-0001"

    # Mark plan1 complete: attempting to overwrite a completed offboarding must refuse
    frozen1["status"] = "complete"
    path1.write_text(json.dumps(frozen1), encoding="utf-8")
    with pytest.raises(OffboardError, match="already"):
        freeze_plan(s, plan1)

    # A second hire of the same slug with a new employee_id gets its own directory
    plan2 = build_plan(s, employee="juno", employee_id="emp-juno-0002")
    frozen2, path2 = freeze_plan(s, plan2)
    assert path2 == rec_root / "juno" / "emp-juno-0002" / "offboarding.json"
    assert path2 != path1
    assert path1.is_file() and path2.is_file()


def test_resume_refused_during_after_and_on_damaged_or_missing_offboarding(tmp_path: Path):
    from atlas.lifecycle.offboard_plan import build_plan, freeze_plan, record_offboarded_id

    s = _settings(tmp_path)
    plan = build_plan(s)
    frozen, plan_path = freeze_plan(s, plan)

    # 1. During active offboarding: refused from both terminal and cockpit
    for surface in ("terminal", "cockpit"):
        with pytest.raises(suspension.SuspensionError, match="(?i)offboard"):
            suspension.resume(s, "trying to resume", by=surface)

    # 2. Damaged offboarding.json: still refused
    plan_path.write_text("{corrupt json", encoding="utf-8")
    with pytest.raises(suspension.SuspensionError, match="(?i)offboard"):
        suspension.resume(s, "trying after corrupt", by="terminal")

    # 3. Missing offboarding.json after pointer/marker recorded start: still refused
    plan_path.unlink()
    with pytest.raises(suspension.SuspensionError, match="(?i)offboard"):
        suspension.resume(s, "trying after delete", by="cockpit")

    # 4. Completed offboarding: still refused
    frozen["status"] = "complete"
    plan_path.write_text(json.dumps(frozen), encoding="utf-8")
    with pytest.raises(suspension.SuspensionError, match="(?i)offboard"):
        suspension.resume(s, "trying after complete", by="terminal")

    # 5. Offboarded ID tombstone in offboarded-ids.jsonl refuses resume even if records dir is absent
    s2 = _settings(tmp_path / "inst2")
    suspension.suspend(s2, "offboarding", by="terminal", trigger="offboarding")
    tombstones = tmp_path / "inst2" / "offboarded-ids.jsonl"
    record_offboarded_id(tombstones, employee_id="emp-retired-1", employee="juno")
    with pytest.raises(suspension.SuspensionError, match="(?i)offboard"):
        suspension.resume(
            s2, "trying retired", by="terminal",
            employee_id="emp-retired-1", tombstones_path=tombstones,
        )


def test_employee_mode_missing_suspension_record_fails_closed(tmp_path: Path):
    s = _settings(tmp_path)
    assert not suspension.path(s).exists()
    # Single-install default: missing suspension.json means running
    assert suspension.status(s).suspended is False
    # Employee mode (A1): missing suspension.json means suspended!
    emp_status = suspension.status(s, missing_means_suspended=True)
    assert emp_status.suspended is True
    assert emp_status.trigger == "missing-record"


def test_cockpit_resume_refused_during_offboarding(tmp_path: Path, monkeypatch):
    from atlas.interfaces.web import build_app
    from atlas.lifecycle.offboard_plan import build_plan, freeze_plan

    s = _settings(tmp_path)
    plan = build_plan(s)
    freeze_plan(s, plan)

    app = build_app(s)
    client = TestClient(
        app,
        base_url="http://127.0.0.1:8765",
        headers={"Authorization": "Bearer " + app.state.auth.token},
    )

    resp = client.post("/api/lifecycle/resume", json={"reason": "please resume"})
    assert resp.status_code == 400
    assert "offboard" in resp.json()["detail"].lower()


@pytest.mark.parametrize(
    "cmd",
    [
        "atlas offboard",
        "atlas offboard --plan",
        "atlas resume --reason ok",
        "atlas emp juno resume",
        "atlas records purge",
        "uv run atlas offboard",
        "python3 -m atlas resume --reason ok",
        "sh -c 'atlas offboard'",
    ],
)
def test_shell_policy_hard_denies_lifecycle_commands(tmp_path: Path, cmd: str):
    s = _settings(tmp_path)
    s.policy.mode = "full-auto"
    s.policy.shell_allowlist = ["atlas", "uv", "python3", "sh"]
    decision, reason = decide(get_tool("shell_run"), {"command": cmd}, s)
    assert decision == "deny", f"expected deny for {cmd!r}, got {decision} ({reason})"


def test_lifecycle_files_and_records_dir_protected_in_policy_and_sandbox(tmp_path: Path):
    s = _settings(tmp_path)
    rec_dir = Path(s.lifecycle.records_dir)
    rec_dir.mkdir(parents=True, exist_ok=True)
    s.policy.allow_roots = [rec_dir]

    # Writing to records_dir or L2 lifecycle files via fs_write must be denied
    for target in (
        s.state_dir / "install.json",
        s.state_dir / "file-record.jsonl",
        s.state_dir / "key-names.json",
        s.state_dir / "startup-record.jsonl",
        rec_dir / "offboarding.json",
        rec_dir / "purge-ledger.jsonl",
    ):
        decision, reason = decide(
            get_tool("fs_write"),
            {"path": str(target), "content": "tamper", "overwrite": True},
            s,
        )
        assert decision == "deny", f"expected deny writing {target}, got {decision} ({reason})"

    # Shell sandbox hides records_dir in standard mode
    hidden, _ro = blocked_places(s)
    resolved_rec = os.path.realpath(str(rec_dir))
    assert any(h == resolved_rec or resolved_rec.startswith(h + "/") for h in hidden)


def test_policy_view_handles_new_protected_files(tmp_path: Path):
    from atlas.policy_view import policy_groups

    s = _settings(tmp_path)
    groups = policy_groups(s)
    protected = groups["protected"][0]
    assert protected["count"] == len(protected["entries"])
    names = {Path(e["path"]).name for e in protected["entries"]}
    assert "install.json" in names
    assert "file-record.jsonl" in names
    assert "key-names.json" in names
    assert "startup-record.jsonl" in names
