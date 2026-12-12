from __future__ import annotations

import errno
import hashlib
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from role_pack_support import install_signed_test_pack
from atlas.employees.contracts import ServiceHook
from atlas.employees.daemon import EmployeeDaemonSpec, EmployeeServiceHook, render_launchd_plist
from atlas.employees.protocol import PROTOCOL_VERSION, ControlSocketServer
from atlas.employees.registry import EmployeeSuspensionStore, sign_suspension_dict
from atlas.employees.signing import DecisionSigner, DecisionVerifier, InMemoryKeyStore, generate_owner_ed25519_key
from atlas.employees.tripwire import EVENTS_FILENAME, arm_tripwire_token, ensure_tripwire_events_file
from atlas.employees.worker import EmployeeWorker, read_task_file


def _hire_payload(role_pack_sha256: str = "b" * 64) -> dict:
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
        "role_pack_sha256": role_pack_sha256,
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
        payload=_hire_payload(
            install_signed_test_pack(control_dir, key_store=ks, owner_keys_path=keys_path, key_id=rec.key_id, now=now_box[0])
        ),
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
    owner_arm_state = tmp_path / "owner_arm.json"
    arm_tripwire_token(
        tripwire_dir / "armed",
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=rec.key_id,
        employee_id="emp_1",
        armed_for_seq=1,
        armed_for_suspension_count=0,
        owner_arm_state_path=owner_arm_state,
    )
    import json as _json

    arm_nonce_ref = [_json.loads(owner_arm_state.read_text(encoding="utf-8"))["arm_nonce"]]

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
            "arm_nonce": arm_nonce_ref[0],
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
            owner_arm_state_path=owner_arm_state,
        )
        arm_nonce_ref[0] = _json.loads(owner_arm_state.read_text(encoding="utf-8"))["arm_nonce"]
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


def test_daemon_slug_plist_confinement_and_worker_fifo_pgid_ack_run_loop(tmp_path: Path) -> None:
    # 1. Strict [a-z0-9]{1,16} slug & plist confinement in daemon.py
    with pytest.raises(ValueError):
        render_launchd_plist(EmployeeDaemonSpec(employee="bad_slug"))
    with pytest.raises(ValueError):
        render_launchd_plist(EmployeeDaemonSpec(employee="toolongemployeename1"))

    plist_root = tmp_path / "LaunchDaemons"
    plist_root.mkdir()
    hook = EmployeeServiceHook(
        plist_path_for_employee=lambda name: plist_root / f"dev.atlas.emp.{name}.plist",
        cmd_runner=lambda _argv: (0, "", ""),
    )
    esc = hook.stop_and_unload({"employee": "juno", "plist_path": str(tmp_path / "escape" / "dev.atlas.emp.juno.plist")})
    assert esc.ok is False and "escapes" in esc.detail
    bad_emp = hook.verify_removed({"employee": "bad_slug"})
    assert bad_emp.ok is False

    # 2. FIFO inside work/tasks/<id> fails immediately (non-blocking) in read_task_file
    work_dir = tmp_path / "emp" / "work"
    tdir = work_dir / "tasks" / "t1"
    tdir.mkdir(parents=True)
    fifo_path = tdir / "trap.fifo"
    os.mkfifo(fifo_path)
    with pytest.raises(ValueError, match="regular file"):
        read_task_file(work_dir, "t1", "trap.fifo")

    # 3. Worker handle_suspend kills tracked child process group & Cockpit resume honors acknowledged_tripwire_hashes + run_loop heartbeats
    ks = InMemoryKeyStore()
    keys_path = tmp_path / "trust" / "owner-keys.json"
    rec = generate_owner_ed25519_key(ks, keys_path)
    verifier = DecisionVerifier(keys_path)
    signer = DecisionSigner(ks, verifier)
    emp_root = tmp_path / "emp"
    control_dir = emp_root / "control"
    tripwire_dir = emp_root / "tripwire"
    owner_arm_state = tmp_path / "owner_arm.json"
    ensure_tripwire_events_file(tripwire_dir / EVENTS_FILENAME, set_uappnd=False)

    now_box = [1_796_600_000]
    decisions_path = control_dir / "decisions.jsonl"
    signer.append_decision(
        decisions_path,
        kind="hire",
        employee="juno",
        employee_id="emp_1",
        valid_until=now_box[0] + 86400 * 30,
        payload=_hire_payload(
            install_signed_test_pack(control_dir, key_store=ks, owner_keys_path=keys_path, key_id=rec.key_id, now=now_box[0])
        ),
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
        owner_arm_state_path=owner_arm_state,
    )
    import json as _json

    arm_nonce = _json.loads(owner_arm_state.read_text(encoding="utf-8"))["arm_nonce"]
    arm_nonce_ref = [arm_nonce]

    sock_dir = Path(tempfile.mkdtemp(prefix="atlas-sock-", dir="/tmp"))
    sock_path = sock_dir / "ctl.sock"
    hb_count = [0]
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
            "signed_state": signed_active_doc,
            "arm_nonce": arm_nonce_ref[0],
        },
        on_request=lambda ftype, _b: (
            hb_count.__setitem__(0, hb_count[0] + 1) or {"ok": True}
            if ftype == "heartbeat"
            else {"ok": True}
        ),
    )
    worker = EmployeeWorker(
        employee="juno",
        employee_id="emp_1",
        role="software_engineer",
        employee_root=emp_root,
        owner_uid=os.geteuid(),
        owner_keys_path=keys_path,
        socket_path=sock_path,
        clock=lambda: now_box[0],
        owner_arm_state_path=owner_arm_state,
    )
    try:
        srv.start()
        ok_start, msg = worker.startup_safety_gate()
        assert ok_start is True, msg

        # Verify tracked child PGID termination on handle_suspend
        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            start_new_session=True,
        )
        worker.register_child_proc(child)
        assert child.poll() is None
        worker.handle_suspend({})
        assert child.wait(timeout=2.0) is not None

        # Simulate real tripwire line written to events.jsonl; acknowledge exact SHA-256 hash to resume
        ev_line = '{"kind":"tripwire","trigger":"canary","ts":1796600001}'
        (tripwire_dir / EVENTS_FILENAME).write_text(ev_line + "\n", encoding="utf-8")
        ev_hash = hashlib.sha256(ev_line.encode("utf-8")).hexdigest()
        ok_unacked, _ = worker.startup_safety_gate()
        assert ok_unacked is False

        signed_active_doc = susp_store.write_state(
            employee="juno",
            employee_id="emp_1",
            employee_suspension_path=emp_susp_path,
            suspended=False,
            reason="acked",
            by="cockpit",
            trigger="",
            count=0,
            decision_seq=1,
            acknowledged_tripwire_hashes=[ev_hash],
        )
        # run_loop sends heartbeat frames and exits cleanly on stop_event
        worker.state = "initializing"
        stop_ev = threading.Event()
        res_holder: list[int] = []

        def _stop_soon():
            import time as _t

            _t.sleep(0.15)
            stop_ev.set()

        t_stop = threading.Thread(target=_stop_soon, daemon=True)
        t_stop.start()
        rc_loop = worker.run_loop(poll_interval_s=0.03, heartbeat_interval_s=0.03, stop_event=stop_ev, max_iterations=10)
        assert rc_loop == 0 and hb_count[0] >= 1

        # Round-2 regressions: mismatched service_label / pinned spec identity rejected; disconnect kills children; mid-gate suspend blocks start_work
        with pytest.raises(ValueError, match="pinned"):
            render_launchd_plist(EmployeeDaemonSpec(employee="juno", label="com.apple.auditd"))
        bad_lbl = hook.stop_and_unload({"employee": "juno", "service_label": "com.apple.auditd", "plist_path": str(plist_root / "com.apple.auditd.plist")})
        assert bad_lbl.ok is False and "service_label" in bad_lbl.detail

        # Disconnect kills tracked child process group (without killing worker itself!)
        child2 = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], start_new_session=True)
        worker.register_child_proc(child2)
        worker._on_socket_disconnect()
        assert child2.wait(timeout=2.0) is not None

        # Non-persisted resume rejected by handle_resume -> startup_safety_gate
        worker.suspension_count = 1
        worker.suspension_since = now_box[0] - 5
        bad_unpersisted = signer.sign_envelope(
            kind="resume",
            employee="juno",
            employee_id="emp_1",
            seq=2,
            prev_hash=worker.last_line_sha256,
            issued_at=now_box[0] + 5,
            valid_until=now_box[0] + 600,
            payload={"reason": "unpersisted", "resumes_suspension_count": 1, "resumes_since": now_box[0] - 5, "after_trigger": ""},
            key_id=rec.key_id,
        )
        ok_unp, msg_unp = worker.handle_resume(bad_unpersisted)
        assert ok_unp is False and "tip" in msg_unp

        # Mid-startup-gate suspend push prevents on_start_work from running
        mid_started: list[str] = []
        worker_race = EmployeeWorker(
            employee="juno",
            employee_id="emp_1",
            role="software_engineer",
            employee_root=emp_root,
            owner_uid=os.geteuid(),
            owner_keys_path=keys_path,
            socket_path=sock_path,
            on_start_work=lambda eff: mid_started.append(eff.autonomy_level),
            clock=lambda: now_box[0],
            owner_arm_state_path=owner_arm_state,
        )
        orig_connect = None
        srv_race_hook = [False]
        old_on_hello = srv.on_hello

        def _suspend_during_hello(b):
            rep = old_on_hello(b)
            if not srv_race_hook[0]:
                srv_race_hook[0] = True
                worker_race.handle_suspend({})
            return rep

        srv.on_hello = _suspend_during_hello
        ok_race, msg_race = worker_race.startup_safety_gate(acknowledged_tripwire_hashes=frozenset({ev_hash}))
        assert ok_race is False and "Suspended" in msg_race and mid_started == [] and worker_race.state == "suspended-idle"

        # Round-3 regressions:
        # 1. arm_nonce mismatch in hello_ack rejected by worker startup_safety_gate
        srv.on_hello = lambda _b: {
            "protocol_version": PROTOCOL_VERSION,
            "employee": "juno",
            "employee_id": "emp_1",
            "highest_seq": 1,
            "signed_state": signed_active_doc,
            "arm_nonce": "wrong-nonce",
        }
        worker.state = "initializing"
        ok_nonce, msg_nonce = worker.startup_safety_gate(acknowledged_tripwire_hashes=frozenset({ev_hash}))
        assert ok_nonce is False and "arm_nonce" in msg_nonce

        # Restore valid hello handler
        srv.on_hello = lambda _b: {
            "protocol_version": PROTOCOL_VERSION,
            "employee": "juno",
            "employee_id": "emp_1",
            "highest_seq": 1,
            "signed_state": signed_active_doc,
            "arm_nonce": arm_nonce_ref[0],
        }

        # 2. Suspend arriving inside on_start_work kills newly spawned child & prevents work_active
        spawned_during_start: list[subprocess.Popen[Any]] = []

        def _on_start_then_suspend(_eff):
            c = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], start_new_session=True)
            worker_start_race.register_child_proc(c)
            spawned_during_start.append(c)
            worker_start_race.handle_suspend({})

        worker_start_race = EmployeeWorker(
            employee="juno",
            employee_id="emp_1",
            role="software_engineer",
            employee_root=emp_root,
            owner_uid=os.geteuid(),
            owner_keys_path=keys_path,
            socket_path=sock_path,
            on_start_work=_on_start_then_suspend,
            clock=lambda: now_box[0],
            owner_arm_state_path=owner_arm_state,
        )
        ok_sr, msg_sr = worker_start_race.startup_safety_gate(acknowledged_tripwire_hashes=frozenset({ev_hash}))
        assert ok_sr is False and "Suspended" in msg_sr
        assert worker_start_race.state == "suspended-idle" and worker_start_race.work_active is False
        assert spawned_during_start and spawned_during_start[0].wait(timeout=2.0) is not None

        # 3. Steady-state suspension count > 0 without matching resume in decisions.jsonl parked fail-closed
        signed_count1 = susp_store.write_state(
            employee="juno",
            employee_id="emp_1",
            employee_suspension_path=emp_susp_path,
            suspended=False,
            reason="tampered-count1",
            by="cockpit",
            trigger="",
            count=1,
            decision_seq=1,
            acknowledged_tripwire_hashes=[ev_hash],
        )
        assert signed_count1["count"] == 1
        worker.state = "initializing"
        ok_c1, msg_c1 = worker.startup_safety_gate(acknowledged_tripwire_hashes=frozenset({ev_hash}))
        assert ok_c1 is False and "matching resume" in msg_c1

        # Round-4 regressions:
        # 1. Active hello_ack omitting arm_nonce fails closed
        srv.on_hello = lambda _b: {
            "protocol_version": PROTOCOL_VERSION,
            "employee": "juno",
            "employee_id": "emp_1",
            "highest_seq": 1,
            "signed_state": signed_active_doc,
        }
        # Reset suspension doc cleanly to count=0
        signed_active_doc = susp_store.write_state(
            employee="juno",
            employee_id="emp_1",
            employee_suspension_path=emp_susp_path,
            suspended=False,
            reason="reset",
            by="cockpit",
            trigger="",
            count=0,
            decision_seq=1,
            acknowledged_tripwire_hashes=[ev_hash],
        )
        worker.state = "initializing"
        ok_no_nonce, msg_no_nonce = worker.startup_safety_gate(acknowledged_tripwire_hashes=frozenset({ev_hash}))
        assert ok_no_nonce is False and "arm_nonce" in msg_no_nonce and worker.state == "suspended-idle"

        # 2. hello_ack with status=='offboarded' parks worker in offboarding without calling on_start_work
        off_started: list[str] = []
        srv.on_hello = lambda _b: {
            "protocol_version": PROTOCOL_VERSION,
            "employee": "juno",
            "employee_id": "emp_1",
            "status": "offboarded",
            "signed_state": signed_active_doc,
        }
        worker_off = EmployeeWorker(
            employee="juno",
            employee_id="emp_1",
            role="software_engineer",
            employee_root=emp_root,
            owner_uid=os.geteuid(),
            owner_keys_path=keys_path,
            socket_path=sock_path,
            on_start_work=lambda eff: off_started.append(eff.autonomy_level),
            clock=lambda: now_box[0],
            owner_arm_state_path=owner_arm_state,
        )
        ok_offb, _msg_offb = worker_off.startup_safety_gate(acknowledged_tripwire_hashes=frozenset({ev_hash}))
        assert ok_offb is False and worker_off.state == "offboarding" and off_started == []

        # 3. handle_suspend flips state atomically before killing children so concurrent register_child_proc cannot slip in
        worker.state = "running"
        worker.handle_suspend({})
        late_child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], start_new_session=True)
        worker.register_child_proc(late_child)
        assert late_child.wait(timeout=2.0) is not None

        # Round-5 regressions:
        # 1. trigger_canary_or_safety_trip flips state before child kill and preserves offboarding state
        worker.state = "offboarding"
        rc_off_trip = worker.trigger_canary_or_safety_trip(
            trigger="canary",
            detail="trip during offboard",
            append_fn=lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno.ENOSPC, "full")),
            latch_write_fn=lambda *_a, **_kw: None,
        )
        assert rc_off_trip == 0 and worker.state == "offboarding"
        late_child2 = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], start_new_session=True)
        worker.register_child_proc(late_child2)
        assert late_child2.wait(timeout=2.0) is not None

        # 2. Re-arm at seq=1, count=0 and test live in-band resume push (seq=2, count=1) + run_loop exit codes
        arm_tripwire_token(
            tripwire_dir / "armed",
            key_store=ks,
            owner_keys_path=keys_path,
            key_id=rec.key_id,
            employee_id="emp_1",
            armed_for_seq=1,
            armed_for_suspension_count=0,
            owner_arm_state_path=owner_arm_state,
        )
        import json as _j5

        arm_nonce_ref[0] = _j5.loads(owner_arm_state.read_text(encoding="utf-8"))["arm_nonce"]
        signed_active_doc = susp_store.write_state(
            employee="juno",
            employee_id="emp_1",
            employee_suspension_path=emp_susp_path,
            suspended=False,
            reason="re-armed",
            by="cockpit",
            trigger="",
            count=0,
            decision_seq=1,
            acknowledged_tripwire_hashes=[ev_hash],
        )
        srv.on_hello = lambda _b: {
            "protocol_version": PROTOCOL_VERSION,
            "employee": "juno",
            "employee_id": "emp_1",
            "highest_seq": 1,
            "signed_state": signed_active_doc,
            "arm_nonce": arm_nonce_ref[0],
        }
        worker.state = "initializing"
        ok_up, _ = worker.startup_safety_gate(acknowledged_tripwire_hashes=frozenset({ev_hash}))
        assert ok_up is True and worker.state == "running"

        # Prepare next signed resume decision (seq=2, count=1) and push it in-band over ControlSocketServer reader thread
        res2 = signer.append_decision(
            decisions_path,
            kind="resume",
            employee="juno",
            employee_id="emp_1",
            valid_until=now_box[0] + 600,
            payload={
                "reason": "inband",
                "resumes_suspension_count": 1,
                "resumes_since": now_box[0],
                "after_trigger": "",
            },
            key_id=rec.key_id,
            now=now_box[0] + 10,
        )
        signed_active_doc = susp_store.write_state(
            employee="juno",
            employee_id="emp_1",
            employee_suspension_path=emp_susp_path,
            suspended=False,
            reason="inband",
            by="cockpit",
            trigger="",
            count=1,
            decision_seq=res2["seq"],
            acknowledged_tripwire_hashes=[ev_hash],
        )
        arm_tripwire_token(
            tripwire_dir / "armed",
            key_store=ks,
            owner_keys_path=keys_path,
            key_id=rec.key_id,
            employee_id="emp_1",
            armed_for_seq=res2["seq"],
            armed_for_suspension_count=1,
            owner_arm_state_path=owner_arm_state,
        )
        arm_nonce_ref[0] = _j5.loads(owner_arm_state.read_text(encoding="utf-8"))["arm_nonce"]
        srv.on_hello = lambda _b: {
            "protocol_version": PROTOCOL_VERSION,
            "employee": "juno",
            "employee_id": "emp_1",
            "highest_seq": res2["seq"],
            "signed_state": signed_active_doc,
            "arm_nonce": arm_nonce_ref[0],
        }
        worker.suspension_count = 1
        worker.suspension_since = now_box[0]
        assert srv.push_to_worker(
            "resume",
            {"signed_decision": res2, "acknowledged_tripwire_hashes": [ev_hash]},
        ) is True
        import time as _t5

        deadline = _t5.monotonic() + 2.0
        while _t5.monotonic() < deadline and worker.highest_seq != res2["seq"]:
            _t5.sleep(0.02)
        assert worker.highest_seq == res2["seq"] and worker.state == "running"

        # 3. run_loop honors exit_code from live suspend (0) and double-ENOSPC tripwire (1)
        def _susp_soon():
            _t5.sleep(0.08)
            worker.handle_suspend({})

        worker.state = "initializing"
        threading.Thread(target=_susp_soon, daemon=True).start()
        assert worker.run_loop(poll_interval_s=0.02, stop_event=threading.Event(), max_iterations=50) == 0

        worker.exit_code = None
        arm_tripwire_token(
            tripwire_dir / "armed",
            key_store=ks,
            owner_keys_path=keys_path,
            key_id=rec.key_id,
            employee_id="emp_1",
            armed_for_seq=res2["seq"],
            armed_for_suspension_count=1,
            owner_arm_state_path=owner_arm_state,
        )
        arm_nonce_ref[0] = _j5.loads(owner_arm_state.read_text(encoding="utf-8"))["arm_nonce"]
        worker.state = "initializing"

        def _trip_soon():
            _t5.sleep(0.08)
            worker.trigger_canary_or_safety_trip(
                trigger="canary",
                detail="enospc",
                append_fn=lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno.ENOSPC, "full")),
                latch_write_fn=lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno.ENOSPC, "full")),
            )

        threading.Thread(target=_trip_soon, daemon=True).start()
        assert worker.run_loop(poll_interval_s=0.02, stop_event=threading.Event(), max_iterations=50) == 1

        # 4. EmployeeServiceHook returns OffboardHookResult(ok=False) on launchctl TimeoutExpired / OSError
        hook_to = EmployeeServiceHook(
            plist_path_for_employee=lambda name: plist_root / f"dev.atlas.emp.{name}.plist",
            cmd_runner=lambda _argv: (_ for _ in ()).throw(subprocess.TimeoutExpired(_argv, 15)),
        )
        res_to1 = hook_to.stop_and_unload({"employee": "juno"})
        res_to2 = hook_to.verify_removed({"employee": "juno"})
        assert res_to1.ok is False and res_to2.ok is False

        # Round-6 regressions:
        # 1. Pre-handshake _suspend_epoch bump returns cleanly without self-deadlocking self._lock
        arm_tripwire_token(
            tripwire_dir / "armed",
            key_store=ks,
            owner_keys_path=keys_path,
            key_id=rec.key_id,
            employee_id="emp_1",
            armed_for_seq=res2["seq"],
            armed_for_suspension_count=1,
            owner_arm_state_path=owner_arm_state,
        )
        worker_pre = EmployeeWorker(
            employee="juno",
            employee_id="emp_1",
            role="software_engineer",
            employee_root=emp_root,
            owner_uid=os.geteuid(),
            owner_keys_path=keys_path,
            socket_path=sock_path,
            clock=lambda: now_box[0],
            owner_arm_state_path=owner_arm_state,
        )
        orig_load_dec = worker_pre.verifier.load_and_verify_decisions_file

        def _suspend_during_step1(path, *, now=None):
            res_tup = orig_load_dec(path, now=now)
            worker_pre.handle_suspend({})
            return res_tup

        worker_pre.verifier.load_and_verify_decisions_file = _suspend_during_step1  # type: ignore[method-assign]
        ok_pre, msg_pre = worker_pre.startup_safety_gate(acknowledged_tripwire_hashes=frozenset({ev_hash}))
        assert ok_pre is False and "Suspended prior to owner handshake" in msg_pre and worker_pre.state == "suspended-idle"

        # 2. _trip_in_progress blocks startup_safety_gate and on_start_work while tripwire kill/disarm is running
        trip_started = threading.Event()
        release_trip = threading.Event()
        trip_work_calls: list[str] = []

        def _blocking_cancel():
            trip_started.set()
            release_trip.wait(timeout=2.0)

        worker_trip = EmployeeWorker(
            employee="juno",
            employee_id="emp_1",
            role="software_engineer",
            employee_root=emp_root,
            owner_uid=os.geteuid(),
            owner_keys_path=keys_path,
            socket_path=sock_path,
            on_start_work=lambda eff: trip_work_calls.append(eff.autonomy_level),
            on_cancel_work=_blocking_cancel,
            clock=lambda: now_box[0],
            owner_arm_state_path=owner_arm_state,
        )
        trip_res_holder: list[int] = []
        t_trip = threading.Thread(
            target=lambda: trip_res_holder.append(
                worker_trip.trigger_canary_or_safety_trip(trigger="canary", detail="mid-trip-race")
            ),
            daemon=True,
        )
        t_trip.start()
        assert trip_started.wait(timeout=2.0) is True
        ok_mid_trip, msg_mid_trip = worker_trip.startup_safety_gate(acknowledged_tripwire_hashes=frozenset({ev_hash}))
        assert ok_mid_trip is False and "Safety trip" in msg_mid_trip and trip_work_calls == []
        release_trip.set()
        t_trip.join(timeout=3.0)
        assert trip_res_holder == [0]
    finally:
        worker._close_client()
        srv.close()
        shutil.rmtree(sock_dir, ignore_errors=True)
