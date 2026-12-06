from __future__ import annotations

import errno
import os
import plistlib
import shutil
import tempfile
from pathlib import Path

import pytest

from atlas.employees.contracts import ServiceHook
from atlas.employees.daemon import EmployeeDaemonSpec, EmployeeServiceHook, render_launchd_plist
from atlas.employees.protocol import PROTOCOL_VERSION, ControlSocketServer
from atlas.employees.registry import EmployeeSuspensionStore, sign_suspension_dict
from atlas.employees.signing import DecisionSigner, DecisionVerifier, InMemoryKeyStore, generate_owner_ed25519_key
from atlas.employees.tripwire import EVENTS_FILENAME, arm_tripwire_token, ensure_tripwire_events_file
from atlas.employees.worker import EmployeeWorker, read_task_file


def _hire_payload() -> dict:
    return {
        "role": "software_engineer",
        "client": "internal",
        "owner": "navneet",
        "listed_people": [101],
        "targets": ["owner/practice-repo"],
        "model": "gpt-5-mini",
        "model_price_usd": {"input": "0.25", "cached_input": "0.025", "output": "2.00", "cache_write": "0.3125"},
        "monthly_budget_usd": "20.00",
        "tool_allowlist": ["fs_read", "fs_write"],
        "config_sha256": "a" * 64,
        "role_pack_sha256": "b" * 64,
        "probation_stage": "probation",
    }


def test_launchd_plist_rendering_and_service_hook_leftovers(tmp_path: Path) -> None:
    spec = EmployeeDaemonSpec(employee="juno")
    raw = render_launchd_plist(spec)
    doc = plistlib.loads(raw)
    assert doc["Label"] == "dev.atlas.emp.juno"
    assert doc["UserName"] == "_atlas_juno"
    assert doc["GroupName"] == "_atlas_ctl_juno"
    assert doc["Umask"] == 23
    assert doc["RunAtLoad"] is True and doc["KeepAlive"] is True
    assert doc["ProcessType"] == "Background" and doc["Nice"] == 10 and doc["LowPriorityIO"] is True
    assert set(doc["EnvironmentVariables"]) == {"PATH", "PYTHONDONTWRITEBYTECODE"}
    assert doc["EnvironmentVariables"]["PYTHONDONTWRITEBYTECODE"] == "1"
    assert doc["StandardOutPath"] == "/Library/Atlas/employees/juno/logs/service.log"

    # Log path inside working_dir rejected
    bad_spec = EmployeeDaemonSpec(
        employee="juno",
        working_dir=tmp_path / "work",
        logs_path=tmp_path / "work" / "service.log",
    )
    with pytest.raises(ValueError, match="cannot live inside"):
        render_launchd_plist(bad_spec)

    # EmployeeServiceHook checks bootout, plist removal, and process leftovers
    plist_file = tmp_path / "dev.atlas.emp.juno.plist"
    plist_file.write_text("plist", encoding="utf-8")
    loaded = [True]
    procs = ["pid 999"]

    def fake_runner(argv):
        if argv[:2] == ["/bin/launchctl", "bootout"]:
            loaded[0] = False
            return 0, "", ""
        if argv[:2] == ["/bin/launchctl", "print"]:
            return (0, "loaded", "") if loaded[0] else (113, "", "Could not find service")
        return 1, "", "unknown"

    hook = EmployeeServiceHook(
        plist_path_for_employee=lambda _e: plist_file,
        cmd_runner=fake_runner,
        process_checker=lambda _e: list(procs),
    )
    assert isinstance(hook, ServiceHook)
    # Before bootout -> verify_removed catches plist, launchd job, and process leftover!
    pre = hook.verify_removed({"employee": "juno"})
    assert pre.ok is False and len(pre.items) == 3

    stop = hook.stop_and_unload({"employee": "juno"})
    assert stop.ok is True and not plist_file.exists()
    # Process still running -> verify_removed catches it
    mid = hook.verify_removed({"employee": "juno"})
    assert mid.ok is False and mid.items == ("process:pid 999",)
    procs.clear()
    assert hook.verify_removed({"employee": "juno"}).ok is True


def test_worker_4_step_gate_suspend_resume_without_kickstart_and_task_file_read(tmp_path: Path) -> None:
    ks = InMemoryKeyStore()
    keys_path = tmp_path / "trust" / "owner-keys.json"
    rec = generate_owner_ed25519_key(ks, keys_path)
    verifier = DecisionVerifier(keys_path)
    signer = DecisionSigner(ks, verifier)

    emp_root = tmp_path / "employees" / "juno"
    control_dir = emp_root / "control"
    work_dir = emp_root / "work"
    tripwire_dir = emp_root / "tripwire"
    task_dir = work_dir / "tasks" / "t1"
    task_dir.mkdir(parents=True)
    ensure_tripwire_events_file(tripwire_dir / EVENTS_FILENAME, set_uappnd=False)

    now_box = [1_796_500_000]
    decisions_path = control_dir / "decisions.jsonl"
    signer.append_decision(
        decisions_path,
        kind="hire",
        employee="juno",
        employee_id="emp_1",
        valid_until=now_box[0] + 86400 * 30,
        payload=_hire_payload(),
        key_id=rec.key_id,
        now=now_box[0],
    )
    susp_store = EmployeeSuspensionStore(
        owner_suspensions_dir=tmp_path / "owner_susp",
        owner_keys_path=keys_path,
        key_store=ks,
        key_id=rec.key_id,
    )
    emp_susp_path = control_dir / "suspension.json"
    signed_active_doc = susp_store.write_state(
        employee="juno",
        employee_id="emp_1",
        employee_suspension_path=emp_susp_path,
        suspended=False,
        reason="hire",
        by="owner",
        trigger="",
        count=0,
        decision_seq=1,
    )
    arm_tripwire_token(
        tripwire_dir / "armed",
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=rec.key_id,
        employee_id="emp_1",
        armed_for_seq=1,
        armed_for_suspension_count=0,
    )

    sock_dir = Path(tempfile.mkdtemp(prefix="atlas-sock-", dir="/tmp"))
    sock_path = sock_dir / "control.sock"
    state_box = {"doc": signed_active_doc}
    srv = ControlSocketServer(
        sock_path,
        employee="juno",
        employee_id="emp_1",
        expected_employee_uid=os.geteuid(),
        on_hello=lambda _b: {
            "protocol_version": PROTOCOL_VERSION,
            "employee": "juno",
            "employee_id": "emp_1",
            "highest_seq": 1,
            "signed_state": state_box["doc"],
        },
    )

    started = []
    cancelled = []
    worker = EmployeeWorker(
        employee="juno",
        employee_id="emp_1",
        role="software_engineer",
        employee_root=emp_root,
        owner_uid=os.geteuid(),
        owner_keys_path=keys_path,
        socket_path=sock_path,
        on_start_work=lambda eff: started.append(eff.autonomy_level),
        on_cancel_work=lambda: cancelled.append(1),
        clock=lambda: now_box[0],
    )
    try:
        # Step 4 failure when owner socket is offline -> suspended-idle with zero work!
        ok_off, _msg = worker.startup_safety_gate()
        assert ok_off is False and worker.state == "suspended-idle" and worker.work_active is False and started == []

        # Start owner socket -> all 4 steps pass -> running
        srv.start()
        ok_on, _msg2 = worker.startup_safety_gate()
        assert ok_on is True and worker.state == "running" and worker.work_active is True and started == ["probation"]

        # Read deliverable confined inside work/tasks/t1; reject symlink & traversal
        (task_dir / "report.txt").write_text("deliverable text", encoding="utf-8")
        outside = tmp_path / "secret.txt"
        outside.write_text("TOP SECRET", encoding="utf-8")
        (task_dir / "leak.txt").symlink_to(outside)
        rep_ok = read_task_file(work_dir, "t1", "report.txt")
        assert rep_ok["ok"] is True and rep_ok["content"] == "deliverable text"
        with pytest.raises((ValueError, OSError)):
            read_task_file(work_dir, "t1", "../secret.txt")
        with pytest.raises((ValueError, OSError)):
            read_task_file(work_dir, "t1", "leak.txt")

        # Live suspend cancels work and cleanly returns 0 for launchd respawn into suspended-idle
        assert worker.handle_suspend({"reason": "owner pause"}) == 0
        assert worker.state == "suspended-idle" and worker.work_active is False and len(cancelled) == 1

        # Re-open worker into suspended state, then test Cockpit resume WITHOUT sudo kickstart
        signed_susp_doc = susp_store.write_state(
            employee="juno",
            employee_id="emp_1",
            employee_suspension_path=emp_susp_path,
            suspended=True,
            reason="paused",
            by="cockpit",
            trigger="",
            count=1,
            decision_seq=1,
        )
        state_box["doc"] = signed_susp_doc
        worker.startup_safety_gate()
        assert worker.state == "suspended-idle"

        # Stale resume with wrong suspension count fails!
        stale_res = signer.sign_envelope(
            kind="resume",
            employee="juno",
            employee_id="emp_1",
            seq=2,
            prev_hash=worker.last_line_sha256,
            issued_at=now_box[0] + 10,
            valid_until=now_box[0] + 600,
            payload={"reason": "wrong count", "resumes_suspension_count": 2, "resumes_since": now_box[0], "after_trigger": ""},
            key_id=rec.key_id,
        )
        ok_stale, _ = worker.handle_resume(stale_res)
        assert ok_stale is False and worker.state == "suspended-idle"

        # Owner signs valid resume -> updates decisions.jsonl, suspension.json, re-arms token.json -> worker resumes!
        valid_res = signer.append_decision(
            decisions_path,
            kind="resume",
            employee="juno",
            employee_id="emp_1",
            valid_until=now_box[0] + 600,
            payload={
                "reason": "owner verified",
                "resumes_suspension_count": 1,
                "resumes_since": int(signed_susp_doc["since"]),
                "after_trigger": "",
            },
            key_id=rec.key_id,
            now=now_box[0] + 20,
        )
        resumed_susp_doc = susp_store.write_state(
            employee="juno",
            employee_id="emp_1",
            employee_suspension_path=emp_susp_path,
            suspended=False,
            reason="owner verified",
            by="cockpit",
            trigger="",
            count=1,
            decision_seq=valid_res["seq"],
        )
        state_box["doc"] = resumed_susp_doc
        arm_tripwire_token(
            tripwire_dir / "armed",
            key_store=ks,
            owner_keys_path=keys_path,
            key_id=rec.key_id,
            employee_id="emp_1",
            armed_for_seq=valid_res["seq"],
            armed_for_suspension_count=1,
        )
        now_box[0] += 30
        ok_res, msg_res = worker.handle_resume(valid_res)
        assert ok_res is True, msg_res
        assert worker.state == "running" and worker.work_active is True

        # Local canary trip under ENOSPC double write failure -> exits non-zero (1) and disarms token.json!
        rc_fail = worker.trigger_canary_or_safety_trip(
            trigger="canary",
            detail="disk full",
            append_fn=lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno.ENOSPC, "full")),
            latch_write_fn=lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno.ENOSPC, "full")),
        )
        assert rc_fail == 1 and worker.work_active is False and not (tripwire_dir / "armed" / "token.json").exists()
    finally:
        worker._close_client()
        srv.close()
        shutil.rmtree(sock_dir, ignore_errors=True)
