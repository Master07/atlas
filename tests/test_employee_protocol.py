from __future__ import annotations

import os
import shutil
import socket
import stat
import struct
import tempfile
import threading
import time
from pathlib import Path

import pytest

from atlas.employees.protocol import (
    MACOS_MAX_SUN_PATH,
    MAX_FRAME_BYTES,
    PROTOCOL_VERSION,
    ControlSocketClient,
    ControlSocketServer,
    FrameTooLargeError,
    ProtocolError,
    encode_frame,
    get_peer_uid,
    make_envelope,
    reconnect_backoff,
    recv_frame,
)


def _short_sock_dir():
    return Path(tempfile.mkdtemp(prefix="atlas-sock-", dir="/tmp"))


def test_frame_bounds_and_roundtrip_over_socketpair() -> None:
    s1, s2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        assert get_peer_uid(s1) == os.geteuid()
        assert get_peer_uid(s2) == os.geteuid()

        # Round-trip valid frame
        env = make_envelope("heartbeat", {"uptime_s": 5, "active_tasks": 0, "state": "running"})
        s1.sendall(encode_frame(env))
        got = recv_frame(s2)
        assert got["type"] == "heartbeat"
        assert got["body"]["uptime_s"] == 5

        # Zero-length frame fails closed as frame_too_large
        s1.sendall(struct.pack("!I", 0))
        with pytest.raises(FrameTooLargeError) as exc0:
            recv_frame(s2)
        assert exc0.value.code == "frame_too_large"

        # > 4 MiB frame fails closed without allocating huge payload
        s1.sendall(struct.pack("!I", MAX_FRAME_BYTES + 1))
        with pytest.raises(FrameTooLargeError) as exc_big:
            recv_frame(s2)
        assert exc_big.value.code == "frame_too_large"
    finally:
        s1.close()
        s2.close()


def test_control_socket_server_client_roundtrip_and_disconnect() -> None:
    d = _short_sock_dir()
    sock_path = d / "control.sock"
    events: list[dict] = []
    disconnected = threading.Event()
    client_disconnected = threading.Event()
    pushed: list[tuple[str, dict]] = []

    def on_hello(body: dict) -> dict:
        return {
            "protocol_version": PROTOCOL_VERSION,
            "employee": "juno",
            "employee_id": "emp_1",
            "highest_seq": body["highest_seq"],
            "signed_state": {"suspended": False},
        }

    def on_request(ftype: str, body: dict) -> dict:
        if ftype == "heartbeat":
            return {"broker_unlocked": True, "suspended": False, "highest_seq": 1, "lifecycle_gen": 1}
        if ftype == "model_call":
            if body.get("delay"):
                time.sleep(0.3)
            return {"text": "hello back", "tool_calls": [], "usage": {"input": 1, "output": 2}}
        if ftype == "connector_call":
            return {"ok": True, "status": "ok", "lease_id": "L1", "verified_401": True}
        raise ProtocolError("bad_request", "unexpected")

    srv = ControlSocketServer(
        sock_path,
        employee="juno",
        employee_id="emp_1",
        expected_employee_uid=os.geteuid(),
        on_hello=on_hello,
        on_request=on_request,
        on_event=lambda e: events.append(e),
        on_approval_request=lambda a: {"approval_id": a["approval_id"], "decision": "allow", "decided_by": "cockpit", "decided_at": 1},
        on_disconnect=lambda _eid: disconnected.set(),
    )
    cli = ControlSocketClient(
        sock_path,
        employee="juno",
        employee_id="emp_1",
        expected_owner_uid=os.geteuid(),
        role="software_engineer",
        on_push=lambda t, b: (pushed.append((t, b)), {"state": "running"} if t == "status" else None)[1],
        on_disconnect=lambda: client_disconnected.set(),
    )
    try:
        srv.start()
        assert stat.S_IMODE(sock_path.stat().st_mode) == 0o660
        assert stat.S_IMODE(d.stat().st_mode) == 0o750

        ack = cli.connect(highest_seq=1, worker_state="initializing")
        assert ack["signed_state"]["suspended"] is False

        hb = cli.request("heartbeat", {"uptime_s": 10, "active_tasks": 1, "state": "running"})
        assert hb["broker_unlocked"] is True

        mrep = cli.request("model_call", {"task_id": "t1", "session_id": "s1", "messages": []})
        assert mrep["text"] == "hello back"

        crep = cli.request("connector_call", {"task_id": "t1", "session_id": "s1", "connector": "github", "action": "github_read", "repo": "o/r", "payload": {}})
        assert crep["verified_401"] is True

        apr = cli.request("approval_request", {"approval_id": "a1", "task_id": "t1"})
        assert apr["decision"] == "allow"

        cli.send_event({"kind": "tool_start", "task_id": "t1"})
        time.sleep(0.05)
        assert events and events[0]["kind"] == "tool_start"

        # Server -> worker status request
        st = srv.request_worker("status", {})
        assert st["state"] == "running"

        # Server offline while worker has a pending request -> worker aborts immediately
        err_holder: list[Exception] = []
        t_req = threading.Thread(
            target=lambda: _capture_exc(lambda: cli.request("model_call", {"delay": True}, timeout=5.0), err_holder)
        )
        t_req.start()
        time.sleep(0.05)
        srv.close()
        t_req.join(timeout=2.0)
        assert err_holder and isinstance(err_holder[0], ConnectionError)
        assert client_disconnected.wait(timeout=2.0)

        # Backoff schedule bounded 1s .. 30s
        gen = reconnect_backoff()
        assert [next(gen) for _ in range(7)] == [1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0]
    finally:
        cli.close()
        srv.close()
        shutil.rmtree(d, ignore_errors=True)


def _capture_exc(fn, out: list[Exception]) -> None:
    try:
        fn()
    except Exception as exc:  # noqa: BLE001
        out.append(exc)


def test_isolated_getpeereid_and_protocol_version_rejections() -> None:
    d = _short_sock_dir()
    sock_path = d / "ctl.sock"
    audits: list[tuple[str, str]] = []
    srv = ControlSocketServer(
        sock_path,
        employee="juno",
        employee_id="emp_1",
        expected_employee_uid=os.geteuid(),
        on_hello=lambda b: {"protocol_version": 1, "employee": "juno", "employee_id": "emp_1", "highest_seq": 0, "signed_state": {}},
        on_security_audit=lambda code, msg: audits.append((code, msg)),
        # Negative control: injected peer_uid_getter returns wrong UID on reachable socket!
        peer_uid_getter=lambda _s: os.geteuid() + 999,
    )
    try:
        srv.start()
        cli_rejected = ControlSocketClient(
            sock_path,
            employee="juno",
            employee_id="emp_1",
            expected_owner_uid=os.geteuid(),
        )
        with pytest.raises((ConnectionError, EOFError, ProtocolError)):
            cli_rejected.connect(highest_seq=0, worker_state="initializing", timeout=1.5)
        time.sleep(0.05)
        assert audits and audits[0][0] == "unauthorised_peer"
    finally:
        srv.close()

    # Client-side peer UID rejection
    srv2 = ControlSocketServer(
        sock_path,
        employee="juno",
        employee_id="emp_1",
        expected_employee_uid=os.geteuid(),
        on_hello=lambda b: {"protocol_version": 1, "employee": "juno", "employee_id": "emp_1", "highest_seq": 0, "signed_state": {}},
    )
    try:
        srv2.start()
        cli_bad_owner = ControlSocketClient(
            sock_path,
            employee="juno",
            employee_id="emp_1",
            expected_owner_uid=os.geteuid(),
            peer_uid_getter=lambda _s: os.geteuid() + 1,
        )
        with pytest.raises(ProtocolError, match="Owner socket UID"):
            cli_bad_owner.connect(highest_seq=0, worker_state="initializing", timeout=1.5)

        # Wrong protocol version rejected cleanly
        raw = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            raw.connect(str(sock_path))
            raw.sendall(
                encode_frame(
                    make_envelope(
                        "hello",
                        {"protocol_version": 99, "employee": "juno", "employee_id": "emp_1", "highest_seq": 0},
                    )
                )
            )
            rep = recv_frame(raw)
            assert rep["type"] == "error" and rep["body"]["code"] == "protocol_mismatch"
        finally:
            raw.close()
    finally:
        srv2.close()
        shutil.rmtree(d, ignore_errors=True)


def test_protocol_round1_socketpair_103path_recursion_and_umask() -> None:
    # 1. Real AF_UNIX socketpair peer UID check (ctypes argtypes/restype)
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        assert get_peer_uid(a) == os.geteuid()
        assert get_peer_uid(b) == os.geteuid()
    finally:
        a.close()
        b.close()

    # 2. Deeply nested JSON triggers RecursionError -> wrapped into ProtocolError("bad_request")
    s1, s2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        nested = ("[" * 1500 + "1" + "]" * 1500).encode("utf-8")
        s1.sendall(struct.pack("!I", len(nested)) + nested)
        with pytest.raises(ProtocolError) as exc_rec:
            recv_frame(s2)
        assert exc_rec.value.code == "bad_request"
    finally:
        s1.close()
        s2.close()

    # 3. 103-byte sun_path allowed; >103-byte rejected
    d = _short_sock_dir()
    try:
        base = str(d) + "/"
        ok_name = "a" * (MACOS_MAX_SUN_PATH - len(base))
        assert len((base + ok_name).encode("utf-8")) == MACOS_MAX_SUN_PATH
        srv_ok = ControlSocketServer(
            Path(base + ok_name),
            employee="juno",
            employee_id="emp_1",
            expected_employee_uid=os.geteuid(),
            on_hello=lambda _b: {"protocol_version": 1, "employee": "juno", "employee_id": "emp_1", "signed_state": {}},
        )
        srv_ok.start()
        assert stat.S_IMODE(Path(base + ok_name).stat().st_mode) == 0o660
        srv_ok.close()

        too_long = Path(base + ok_name + "x")
        srv_bad = ControlSocketServer(
            too_long,
            employee="juno",
            employee_id="emp_1",
            expected_employee_uid=os.geteuid(),
            on_hello=lambda _b: {},
        )
        with pytest.raises(ValueError, match="103"):
            srv_bad.start()

        # 4. Non-ProtocolError (e.g., BrokerError-shaped exception with .code) in on_hello returns proper error frame
        class _HelloErr(RuntimeError):
            code = "suspended"

        sock_err = d / "err.sock"
        srv_err = ControlSocketServer(
            sock_err,
            employee="juno",
            employee_id="emp_1",
            expected_employee_uid=os.geteuid(),
            on_hello=lambda _b: (_ for _ in ()).throw(_HelloErr("broker refused")),
        )
        srv_err.start()
        try:
            cli_err = ControlSocketClient(
                sock_err,
                employee="juno",
                employee_id="emp_1",
                expected_owner_uid=os.geteuid(),
            )
            with pytest.raises(ProtocolError) as exc_h:
                cli_err.connect(highest_seq=0, worker_state="initializing", timeout=1.5)
            assert exc_h.value.code == "suspended"
        finally:
            srv_err.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_protocol_round3_regressions() -> None:
    d = Path(tempfile.mkdtemp(prefix="atlas-proto3-", dir="/tmp"))
    try:
        sock = d / "ctl.sock"

        class _BudgetErr(RuntimeError):
            code = "budget_exceeded"

        def _on_req(ftype: str, _body: dict):
            if ftype == "model_call":
                raise _BudgetErr("monthly cap exceeded")
            return {"ok": True}

        srv = ControlSocketServer(
            sock,
            employee="juno",
            employee_id="emp_1",
            expected_employee_uid=os.geteuid(),
            on_hello=lambda _b: {"protocol_version": 1, "employee": "juno", "employee_id": "emp_1", "highest_seq": 1},
            on_request=_on_req,
            max_concurrent_peers=2,
        )
        srv.start()
        try:
            # 1. Domain exception `.code` in ERROR_CODES preserved cleanly over protocol
            cli = ControlSocketClient(sock, employee="juno", employee_id="emp_1", expected_owner_uid=os.geteuid())
            cli.connect(highest_seq=1, worker_state="running", timeout=1.5)
            with pytest.raises(ProtocolError) as exc_b:
                cli.request("model_call", {}, timeout=1.5)
            assert exc_b.value.code == "budget_exceeded"
            cli.close()

            # 2. Excess simultaneous raw connections bounded without crashing _accept_loop
            import socket as _sock

            held = []
            try:
                for _ in range(4):
                    s = _sock.socket(_sock.AF_UNIX, _sock.SOCK_STREAM)
                    s.connect(str(sock))
                    held.append(s)
            finally:
                for s in held:
                    s.close()
            time.sleep(0.05)

            cli2 = ControlSocketClient(sock, employee="juno", employee_id="emp_1", expected_owner_uid=os.geteuid())
            ack = cli2.connect(highest_seq=1, worker_state="running", timeout=1.5)
            assert ack["employee_id"] == "emp_1"
            cli2.close()
        finally:
            srv.close()

        # 3. Superseded connection does NOT fire on_disconnect while newer active connection lives
        disc_calls: list[str] = []
        sock_sup = d / "sup.sock"
        srv_sup = ControlSocketServer(
            sock_sup,
            employee="juno",
            employee_id="emp_1",
            expected_employee_uid=os.geteuid(),
            on_hello=lambda _b: {"protocol_version": 1, "employee": "juno", "employee_id": "emp_1", "highest_seq": 1},
            on_disconnect=lambda emp_id: disc_calls.append(emp_id),
        )
        srv_sup.start()
        try:
            c1 = ControlSocketClient(sock_sup, employee="juno", employee_id="emp_1", expected_owner_uid=os.geteuid())
            c1.connect(highest_seq=1, worker_state="running", timeout=1.5)
            c2 = ControlSocketClient(sock_sup, employee="juno", employee_id="emp_1", expected_owner_uid=os.geteuid())
            c2.connect(highest_seq=1, worker_state="running", timeout=1.5)
            time.sleep(0.08)
            assert disc_calls == []
            c2.close()
            time.sleep(0.08)
            assert disc_calls == ["emp_1"]
            c1.close()
        finally:
            srv_sup.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)
