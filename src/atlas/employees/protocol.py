"""Framed local AF_UNIX socket protocol and mutual getpeereid peer auth (A2 §5)."""
from __future__ import annotations

import ctypes
import json
import os
import socket
import stat
import struct
import sys
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = 1
MAX_FRAME_BYTES = 4 * 1024 * 1024  # 4 MiB (§5.2)
MACOS_MAX_SUN_PATH = 103
HEARTBEAT_INTERVAL_SECONDS = 15.0
HEARTBEAT_MISSED_LIMIT = 3
_UMASK_LOCK = threading.Lock()

MESSAGE_TYPES = frozenset(
    {
        "hello",
        "hello_ack",
        "heartbeat",
        "heartbeat_ack",
        "status",
        "status_reply",
        "event",
        "approval_request",
        "approval_answer",
        "suspend",
        "resume",
        "model_call",
        "model_reply",
        "connector_call",
        "connector_reply",
        "read_task_file",
        "read_task_file_reply",
        "error",
    }
)

ERROR_CODES = frozenset(
    {
        "protocol_mismatch",
        "unauthorised_peer",
        "suspended",
        "broker_locked",
        "unapproved_task",
        "budget_exceeded",
        "usage_corrupt",
        "unreconciled_call",
        "unpriced_model",
        "scope_denied",
        "invalid_signature",
        "stale_resume",
        "frame_too_large",
        "bad_request",
        "decision_state_changed",
        "rate_limited",
        "internal_error",
    }
)

_REPLY_MAP = {
    "hello": "hello_ack",
    "heartbeat": "heartbeat_ack",
    "status": "status_reply",
    "model_call": "model_reply",
    "connector_call": "connector_reply",
    "read_task_file": "read_task_file_reply",
}


class ProtocolError(RuntimeError):
    """Structured local-socket protocol error carrying a fixed §5.2 error code."""

    def __init__(self, code: str, message: str) -> None:
        if code not in ERROR_CODES:
            raise ValueError(f"Unknown protocol error code: {code!r}")
        self.code = code
        super().__init__(message)


class FrameTooLargeError(ProtocolError):
    """Raised on zero-length or > 4 MiB frames (`frame_too_large`)."""

    def __init__(self, message: str) -> None:
        super().__init__("frame_too_large", message)


def get_peer_uid(sock: socket.socket) -> int:
    """Authenticate peer OS UID over a connected `AF_UNIX` stream socket."""
    fd = sock.fileno()
    if fd < 0:
        raise PermissionError("Closed socket cannot be peer-authenticated")
    if sys.platform == "darwin":
        libc = ctypes.CDLL("libSystem.B.dylib")
        getpeereid_fn = libc.getpeereid
        getpeereid_fn.argtypes = [
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        getpeereid_fn.restype = ctypes.c_int
        euid = ctypes.c_uint32()
        egid = ctypes.c_uint32()
        rc = getpeereid_fn(int(fd), ctypes.byref(euid), ctypes.byref(egid))
        if rc != 0:
            raise PermissionError(f"getpeereid failed with rc={rc}")
        return int(euid.value)
    if sys.platform.startswith("linux") and hasattr(socket, "SO_PEERCRED"):
        creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", creds)
        return int(uid)
    raise PermissionError(f"Unsupported platform {sys.platform!r} for Unix peer UID check")


def make_envelope(
    msg_type: str,
    body: dict[str, Any] | None = None,
    *,
    msg_id: str | None = None,
    ts: int | None = None,
) -> dict[str, Any]:
    """Construct a valid §5.2 envelope dictionary."""
    if msg_type not in MESSAGE_TYPES:
        raise ProtocolError("bad_request", f"Unsupported message type: {msg_type!r}")
    if body is None:
        body = {}
    if not isinstance(body, dict):
        raise ProtocolError("bad_request", "Envelope body must be a JSON object")
    return {
        "id": msg_id or uuid.uuid4().hex,
        "type": msg_type,
        "ts": int(time.time()) if ts is None else int(ts),
        "body": dict(body),
    }


def _validate_envelope(obj: Any) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ProtocolError("bad_request", "Frame JSON must be an object")
    mid = obj.get("id")
    mtype = obj.get("type")
    mts = obj.get("ts")
    mbody = obj.get("body")
    if not isinstance(mid, str) or not mid:
        raise ProtocolError("bad_request", "Envelope missing string 'id'")
    if not isinstance(mtype, str) or mtype not in MESSAGE_TYPES:
        raise ProtocolError("bad_request", f"Unknown message type: {mtype!r}")
    if type(mts) is not int or mts < 0:
        raise ProtocolError("bad_request", "Envelope 'ts' must be a non-negative integer")
    if not isinstance(mbody, dict):
        raise ProtocolError("bad_request", "Envelope 'body' must be a JSON object")
    return obj


def encode_frame(envelope: dict[str, Any], *, max_bytes: int = MAX_FRAME_BYTES) -> bytes:
    """Serialize one envelope as a 4-byte `!I` length-prefixed UTF-8 JSON frame."""
    _validate_envelope(envelope)
    raw = json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) == 0 or len(raw) > max_bytes:
        raise FrameTooLargeError(f"Outgoing frame length {len(raw)} out of bounds (1..{max_bytes})")
    return struct.pack("!I", len(raw)) + raw


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        data = sock.recv(remaining)
        if not data:
            raise EOFError("Socket closed while reading frame")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def recv_frame(sock: socket.socket, *, max_bytes: int = MAX_FRAME_BYTES) -> dict[str, Any]:
    """Read and validate one length-prefixed frame, closing/rejecting `0` or `> 4 MiB` frames."""
    hdr = _recv_exact(sock, 4)
    (length,) = struct.unpack("!I", hdr)
    if length == 0 or length > max_bytes:
        raise FrameTooLargeError(f"Frame length {length} outside allowed 1..{max_bytes}")
    raw = _recv_exact(sock, length)
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ProtocolError("bad_request", f"Malformed UTF-8 JSON frame: {exc}") from exc
    return _validate_envelope(obj)


def reconnect_backoff(initial: float = 1.0, maximum: float = 30.0) -> Iterator[float]:
    """Yield bounded exponential backoff intervals in seconds (1s .. 30s)."""
    delay = float(initial)
    while True:
        yield min(delay, float(maximum))
        delay = min(delay * 2.0, float(maximum))


class ControlSocketServer:
    """Owner-side AF_UNIX listener authenticating `_atlas_<name>` peer UID via `getpeereid`."""

    def __init__(
        self,
        socket_path: Path,
        *,
        employee: str,
        employee_id: str,
        expected_employee_uid: int,
        on_hello: Callable[[dict[str, Any]], dict[str, Any]],
        on_request: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        on_approval_request: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
        on_disconnect: Callable[[str], None] | None = None,
        on_security_audit: Callable[[str, str], None] | None = None,
        peer_uid_getter: Callable[[socket.socket], int] = get_peer_uid,
        heartbeat_timeout_s: float = HEARTBEAT_INTERVAL_SECONDS * HEARTBEAT_MISSED_LIMIT,
        max_frame_bytes: int = MAX_FRAME_BYTES,
        max_concurrent_peers: int = 16,
    ) -> None:
        self.socket_path = Path(socket_path)
        self.employee = employee
        self.employee_id = employee_id
        self.expected_employee_uid = int(expected_employee_uid)
        self.on_hello = on_hello
        self.on_request = on_request
        self.on_event = on_event
        self.on_approval_request = on_approval_request
        self.on_disconnect = on_disconnect
        self.on_security_audit = on_security_audit
        self.peer_uid_getter = peer_uid_getter
        self.heartbeat_timeout_s = float(heartbeat_timeout_s)
        self.max_frame_bytes = int(max_frame_bytes)
        self._peer_sem = threading.BoundedSemaphore(max(1, int(max_concurrent_peers)))

        self._server_sock: socket.socket | None = None
        self._stop = threading.Event()
        self._accept_thread: threading.Thread | None = None
        self._conn_lock = threading.Lock()
        self._active_conn: socket.socket | None = None
        self._send_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[str, tuple[threading.Event, dict[str, Any] | Exception | None]] = {}

    def _validate_socket_path(self) -> None:
        encoded_len = len(str(self.socket_path).encode("utf-8"))
        if sys.platform == "darwin" and encoded_len > MACOS_MAX_SUN_PATH:
            raise ValueError(
                f"Unix socket path length ({encoded_len}) exceeds macOS {MACOS_MAX_SUN_PATH}-byte limit: {self.socket_path}"
            )
        parent = self.socket_path.parent
        parent.mkdir(parents=True, exist_ok=True)
        if parent.is_symlink():
            raise ValueError(f"Socket parent directory cannot be a symlink: {parent}")
        os.chmod(parent, 0o750)
        if self.socket_path.exists() or self.socket_path.is_symlink():
            st = os.lstat(self.socket_path)
            if stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode):
                raise ValueError(f"Refusing non-socket path at {self.socket_path}")
            self.socket_path.unlink()

    def start(self) -> None:
        """Bind `0660` socket inside `0750` parent and start the accept loop."""
        self._validate_socket_path()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            with _UMASK_LOCK:
                prev_umask = os.umask(0o117)
                try:
                    srv.bind(str(self.socket_path))
                finally:
                    os.umask(prev_umask)
            srv.listen(4)
            srv.settimeout(0.2)
        except BaseException:
            srv.close()
            raise
        self._server_sock = srv
        self._accept_thread = threading.Thread(
            target=self._accept_loop, name=f"atlas-ctl-sock-{self.employee}", daemon=True
        )
        self._accept_thread.start()

    def close(self) -> None:
        self._stop.set()
        with self._conn_lock:
            conn = self._active_conn
            self._active_conn = None
        if conn is not None:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            conn.close()
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
        if self._accept_thread is not None and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=2.0)
        try:
            if self.socket_path.exists():
                self.socket_path.unlink()
        except OSError:
            pass

    def _send_envelope(self, conn: socket.socket, envelope: dict[str, Any]) -> None:
        raw = encode_frame(envelope, max_bytes=self.max_frame_bytes)
        with self._send_lock:
            conn.sendall(raw)

    def _send_error(self, conn: socket.socket, in_reply_to: str, code: str, message: str) -> None:
        env = make_envelope("error", {"in_reply_to": in_reply_to, "code": code, "message": message})
        try:
            self._send_envelope(conn, env)
        except OSError:
            pass

    def push_to_worker(self, msg_type: str, body: dict[str, Any]) -> bool:
        """Push a one-way server message (`suspend`, `resume`, `approval_answer`) to connected worker."""
        with self._conn_lock:
            conn = self._active_conn
        if conn is None:
            return False
        env = make_envelope(msg_type, body)
        try:
            self._send_envelope(conn, env)
            return True
        except OSError:
            return False

    def request_worker(self, msg_type: str, body: dict[str, Any], *, timeout: float = 5.0) -> dict[str, Any]:
        """Send `status` or `read_task_file` request to worker and wait for reply envelope."""
        with self._conn_lock:
            conn = self._active_conn
        if conn is None:
            raise ConnectionError("No connected employee worker")
        req = make_envelope(msg_type, body)
        mid = req["id"]
        ev = threading.Event()
        with self._pending_lock:
            self._pending[mid] = (ev, None)
        try:
            self._send_envelope(conn, req)
            if not ev.wait(timeout=timeout):
                raise TimeoutError(f"Timed out waiting for {msg_type} reply")
            with self._pending_lock:
                _e, result = self._pending.pop(mid, (ev, None))
            if isinstance(result, Exception):
                raise result
            if not isinstance(result, dict):
                raise ConnectionError("Worker disconnected before replying")
            return result
        finally:
            with self._pending_lock:
                self._pending.pop(mid, None)

    def _fail_pending(self, exc: Exception) -> None:
        with self._pending_lock:
            for k in list(self._pending.keys()):
                ev, _val = self._pending[k]
                self._pending[k] = (ev, exc)
                ev.set()

    def _accept_loop(self) -> None:
        assert self._server_sock is not None
        while not self._stop.is_set():
            try:
                conn, _addr = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._peer_sem.acquire(blocking=False):
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            try:
                t = threading.Thread(
                    target=self._handle_conn, args=(conn,), name=f"atlas-ctl-peer-{self.employee}", daemon=True
                )
                t.start()
            except BaseException:
                self._peer_sem.release()
                try:
                    conn.close()
                except OSError:
                    pass

    def _handle_conn(self, conn: socket.socket) -> None:
        authenticated = False
        try:
            try:
                peer_uid = self.peer_uid_getter(conn)
            except Exception as exc:  # noqa: BLE001
                if self.on_security_audit:
                    self.on_security_audit("unauthorised_peer", str(exc))
                return
            if peer_uid != self.expected_employee_uid:
                if self.on_security_audit:
                    self.on_security_audit(
                        "unauthorised_peer",
                        f"Rejected peer UID {peer_uid} != expected {self.expected_employee_uid}",
                    )
                return

            conn.settimeout(self.heartbeat_timeout_s)
            first = recv_frame(conn, max_bytes=self.max_frame_bytes)
            if first["type"] != "hello":
                self._send_error(conn, first["id"], "protocol_mismatch", "First frame must be 'hello'")
                return
            hbody = first["body"]
            if (
                type(hbody.get("protocol_version")) is not int
                or int(hbody["protocol_version"]) != PROTOCOL_VERSION
                or hbody.get("employee") != self.employee
                or hbody.get("employee_id") != self.employee_id
            ):
                self._send_error(conn, first["id"], "protocol_mismatch", "Protocol version or employee identity mismatch")
                return

            try:
                ack_body = self.on_hello(hbody)
            except ProtocolError as exc:
                self._send_error(conn, first["id"], exc.code, str(exc))
                return
            except Exception as exc:  # noqa: BLE001
                err_code = getattr(exc, "code", None)
                mapped = err_code if isinstance(err_code, str) and err_code in ERROR_CODES else "internal_error"
                self._send_error(conn, first["id"], mapped, str(exc))
                return
            self._send_envelope(conn, make_envelope("hello_ack", ack_body, msg_id=first["id"]))
            authenticated = True
            with self._conn_lock:
                prev_conn = self._active_conn
                self._active_conn = conn
            if prev_conn is not None and prev_conn is not conn:
                try:
                    prev_conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    prev_conn.close()
                except OSError:
                    pass

            while not self._stop.is_set():
                try:
                    frame = recv_frame(conn, max_bytes=self.max_frame_bytes)
                except FrameTooLargeError as exc:
                    self._send_error(conn, "", "frame_too_large", str(exc))
                    break
                except ProtocolError as exc:
                    self._send_error(conn, "", exc.code, str(exc))
                    continue
                except (EOFError, socket.timeout, OSError):
                    break

                ftype = frame["type"]
                fid = frame["id"]
                fbody = frame["body"]

                if ftype in ("status_reply", "read_task_file_reply", "error"):
                    target_id = str(fbody.get("in_reply_to") or fid)
                    with self._pending_lock:
                        entry = self._pending.get(target_id)
                        if entry is not None:
                            ev, _ = entry
                            if ftype == "error":
                                self._pending[target_id] = (
                                    ev,
                                    ProtocolError(
                                        str(fbody.get("code") or "internal_error")
                                        if fbody.get("code") in ERROR_CODES
                                        else "internal_error",
                                        str(fbody.get("message") or "worker error"),
                                    ),
                                )
                            else:
                                self._pending[target_id] = (ev, fbody)
                            ev.set()
                            continue
                    if ftype == "error":
                        continue

                if ftype == "event":
                    if self.on_event:
                        self.on_event(fbody)
                    continue

                if ftype == "approval_request":
                    if self.on_approval_request:
                        ans = self.on_approval_request(fbody)
                        if ans is not None:
                            self._send_envelope(conn, make_envelope("approval_answer", ans, msg_id=fid))
                    continue

                if ftype in ("heartbeat", "model_call", "connector_call"):
                    reply_type = _REPLY_MAP[ftype]
                    if self.on_request is None:
                        self._send_error(conn, fid, "internal_error", "No server request handler registered")
                        continue
                    try:
                        rep_body = self.on_request(ftype, fbody)
                        self._send_envelope(conn, make_envelope(reply_type, rep_body, msg_id=fid))
                    except ProtocolError as exc:
                        self._send_error(conn, fid, exc.code, str(exc))
                    except Exception as exc:  # noqa: BLE001
                        err_code = getattr(exc, "code", None)
                        mapped = err_code if isinstance(err_code, str) and err_code in ERROR_CODES else "internal_error"
                        self._send_error(conn, fid, mapped, str(exc))
                    continue

                self._send_error(conn, fid, "bad_request", f"Unexpected worker message type: {ftype!r}")
        except (FrameTooLargeError, ProtocolError, EOFError, OSError):
            pass
        finally:
            self._peer_sem.release()
            was_active = False
            with self._conn_lock:
                if self._active_conn is conn:
                    self._active_conn = None
                    was_active = True
            if was_active:
                self._fail_pending(ConnectionError("Worker socket closed"))
            try:
                conn.close()
            except OSError:
                pass
            if authenticated and was_active and self.on_disconnect is not None:
                try:
                    self.on_disconnect(self.employee_id)
                except Exception:  # noqa: BLE001
                    pass


class ControlSocketClient:
    """Employee-side AF_UNIX client verifying `<owner>` peer UID before sending `hello`."""

    def __init__(
        self,
        socket_path: Path,
        *,
        employee: str,
        employee_id: str,
        expected_owner_uid: int,
        role: str = "",
        on_push: Callable[[str, dict[str, Any]], dict[str, Any] | None] | None = None,
        on_disconnect: Callable[[], None] | None = None,
        peer_uid_getter: Callable[[socket.socket], int] = get_peer_uid,
        max_frame_bytes: int = MAX_FRAME_BYTES,
    ) -> None:
        self.socket_path = Path(socket_path)
        self.employee = employee
        self.employee_id = employee_id
        self.expected_owner_uid = int(expected_owner_uid)
        self.role = role
        self.on_push = on_push
        self.on_disconnect = on_disconnect
        self.peer_uid_getter = peer_uid_getter
        self.max_frame_bytes = int(max_frame_bytes)

        self._sock: socket.socket | None = None
        self._send_lock = threading.Lock()
        self._reader_thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._wait_lock = threading.Lock()
        self._waiters: dict[str, tuple[threading.Event, dict[str, Any] | Exception | None]] = {}

    def connect(
        self,
        *,
        highest_seq: int,
        worker_state: str,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        """Connect, check owner UID via `getpeereid`, exchange `hello`/`hello_ack`, and start reader."""
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(str(self.socket_path))
            peer_uid = self.peer_uid_getter(sock)
            if peer_uid != self.expected_owner_uid:
                raise ProtocolError(
                    "unauthorised_peer",
                    f"Owner socket UID {peer_uid} != expected owner UID {self.expected_owner_uid}",
                )
            hello = make_envelope(
                "hello",
                {
                    "protocol_version": PROTOCOL_VERSION,
                    "employee": self.employee,
                    "employee_id": self.employee_id,
                    "role": self.role,
                    "pid": os.getpid(),
                    "highest_seq": int(highest_seq),
                    "worker_state": worker_state,
                },
            )
            sock.sendall(encode_frame(hello, max_bytes=self.max_frame_bytes))
            ack = recv_frame(sock, max_bytes=self.max_frame_bytes)
            if ack["type"] == "error":
                code = str(ack["body"].get("code") or "internal_error")
                raise ProtocolError(
                    code if code in ERROR_CODES else "internal_error",
                    str(ack["body"].get("message") or "hello rejected"),
                )
            if ack["type"] != "hello_ack":
                raise ProtocolError("protocol_mismatch", f"Expected hello_ack, got {ack['type']!r}")
            ab = ack["body"]
            if (
                type(ab.get("protocol_version")) is not int
                or int(ab["protocol_version"]) != PROTOCOL_VERSION
                or ab.get("employee") != self.employee
                or ab.get("employee_id") != self.employee_id
            ):
                raise ProtocolError("protocol_mismatch", "hello_ack identity/version mismatch")
        except BaseException:
            sock.close()
            raise

        sock.settimeout(None)
        self._sock = sock
        self._stop.clear()
        self._reader_thread = threading.Thread(
            target=self._read_loop, name=f"atlas-emp-sock-{self.employee}", daemon=True
        )
        self._reader_thread.start()
        return ab

    def close(self) -> None:
        self._stop.set()
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        self._abort_waiters(ConnectionError("Control socket closed"))
        if (
            self._reader_thread is not None
            and self._reader_thread is not threading.current_thread()
            and self._reader_thread.is_alive()
        ):
            self._reader_thread.join(timeout=2.0)

    def _abort_waiters(self, exc: Exception) -> None:
        with self._wait_lock:
            keys = list(self._waiters.keys())
            for k in keys:
                ev, _ = self._waiters[k]
                self._waiters[k] = (ev, exc)
                ev.set()

    def send_event(self, body: dict[str, Any]) -> None:
        sock = self._sock
        if sock is None:
            raise ConnectionError("Not connected to owner control socket")
        raw = encode_frame(make_envelope("event", body), max_bytes=self.max_frame_bytes)
        with self._send_lock:
            sock.sendall(raw)

    def request(self, msg_type: str, body: dict[str, Any], *, timeout: float = 10.0) -> dict[str, Any]:
        sock = self._sock
        if sock is None:
            raise ConnectionError("Not connected to owner control socket")
        env = make_envelope(msg_type, body)
        mid = env["id"]
        ev = threading.Event()
        with self._wait_lock:
            self._waiters[mid] = (ev, None)
        try:
            raw = encode_frame(env, max_bytes=self.max_frame_bytes)
            with self._send_lock:
                sock.sendall(raw)
            if not ev.wait(timeout=timeout):
                raise TimeoutError(f"Timed out waiting for response to {msg_type}")
            with self._wait_lock:
                _e, res = self._waiters.pop(mid, (ev, None))
            if isinstance(res, Exception):
                raise res
            if not isinstance(res, dict):
                raise ConnectionError("Control socket disconnected")
            return res
        except OSError as exc:
            self._abort_waiters(ConnectionError(f"Socket send failed: {exc}"))
            raise ConnectionError(str(exc)) from exc
        finally:
            with self._wait_lock:
                self._waiters.pop(mid, None)

    def _read_loop(self) -> None:
        sock = self._sock
        if sock is None:
            return
        try:
            while not self._stop.is_set():
                frame = recv_frame(sock, max_bytes=self.max_frame_bytes)
                ftype = frame["type"]
                fid = frame["id"]
                fbody = frame["body"]

                target_id = str(fbody.get("in_reply_to") or fid) if ftype == "error" else fid
                with self._wait_lock:
                    waiter = self._waiters.get(target_id)
                if waiter is not None:
                    ev, _ = waiter
                    with self._wait_lock:
                        if ftype == "error":
                            code = str(fbody.get("code") or "internal_error")
                            self._waiters[target_id] = (
                                ev,
                                ProtocolError(
                                    code if code in ERROR_CODES else "internal_error",
                                    str(fbody.get("message") or "broker error"),
                                ),
                            )
                        else:
                            self._waiters[target_id] = (ev, fbody)
                    ev.set()
                    continue

                if self.on_push is not None:
                    reply_body = self.on_push(ftype, fbody)
                    if reply_body is not None and ftype in _REPLY_MAP:
                        rep = make_envelope(_REPLY_MAP[ftype], {**reply_body, "in_reply_to": fid}, msg_id=fid)
                        with self._send_lock:
                            sock.sendall(encode_frame(rep, max_bytes=self.max_frame_bytes))
        except (EOFError, OSError, ProtocolError):
            pass
        finally:
            self._abort_waiters(ConnectionError("Lost connection to owner control process"))
            if self.on_disconnect is not None and not self._stop.is_set():
                try:
                    self.on_disconnect()
                except Exception:  # noqa: BLE001
                    pass
