"""Three-state `emp-worker` lifecycle, 4-step startup safety gate, and task file reader (A2 §§2.3, 4.1, 13.7)."""
from __future__ import annotations

import json
import os
import stat
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .contracts import VerificationResult
from .protocol import ControlSocketClient, ProtocolError, get_peer_uid
from .registry import SignedSuspensionRecord, read_verified_suspension, sign_suspension_dict
from .signing import (
    DecisionVerifier,
    EffectiveDecisionState,
    SigningError,
    b64u_decode,
    envelope_line_sha256,
    load_owner_keys,
)
from .signing import canonical_json_bytes as _canonical_json_bytes
from .tripwire import (
    TripwireTriggerResult,
    startup_tripwire_check,
    trigger_local_tripwire,
)

WORKER_STATES = ("initializing", "suspended-idle", "running", "offboarding")
MAX_READ_TASK_FILE_BYTES = 512 * 1024
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


def _suspension_sig_ok(
    raw_doc: Any,
    *,
    owner_keys_path: Path,
    employee: str,
    employee_id: str,
) -> tuple[bool, SignedSuspensionRecord | None, str]:
    """Verify an in-memory Ed25519-signed suspension dictionary returned in `hello_ack`."""
    if not isinstance(raw_doc, dict) or raw_doc.get("version") != 1:
        return False, None, "Invalid hello_ack signed_state schema"
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from .registry import _suspension_signed_bytes

        if raw_doc.get("employee") != employee or raw_doc.get("employee_id") != employee_id:
            return False, None, "hello_ack signed_state identity mismatch"
        if type(raw_doc.get("suspended")) is not bool:
            return False, None, "hello_ack signed_state missing boolean 'suspended'"
        kid = str(raw_doc.get("key_id") or "")
        keys = load_owner_keys(owner_keys_path)
        rec = keys.get(kid)
        if rec is None or rec.algorithm != "ed25519":
            return False, None, f"Unknown key in hello_ack signed_state: {kid!r}"
        pub = ed25519.Ed25519PublicKey.from_public_bytes(b64u_decode(rec.public_key))
        pub.verify(b64u_decode(str(raw_doc.get("signature") or "")), _suspension_sig_ok_bytes(raw_doc))
        parsed = SignedSuspensionRecord(
            employee=str(raw_doc["employee"]),
            employee_id=str(raw_doc["employee_id"]),
            suspended=bool(raw_doc["suspended"]),
            since=raw_doc.get("since"),
            reason=str(raw_doc.get("reason") or ""),
            by=str(raw_doc.get("by") or ""),
            trigger=str(raw_doc.get("trigger") or ""),
            count=int(raw_doc.get("count", 0)),
            decision_seq=int(raw_doc.get("decision_seq", 0)),
            key_id=kid,
            signer_kind=str(raw_doc.get("signer_kind") or ""),
            signature=str(raw_doc.get("signature") or ""),
        )
        return True, parsed, ""
    except Exception as exc:  # noqa: BLE001
        return False, None, f"hello_ack signed_state signature invalid: {exc}"


def _suspension_sig_ok_bytes(raw_doc: dict[str, Any]) -> bytes:
    from .registry import _suspension_signed_bytes

    return _suspension_signed_bytes(raw_doc)


def read_task_file(
    work_dir: Path,
    task_id: str,
    rel_path: str,
    *,
    max_bytes: int = MAX_READ_TASK_FILE_BYTES,
) -> dict[str, Any]:
    """Read an employee task deliverable strictly inside `<work_dir>/tasks/<task_id>` with `O_NOFOLLOW`."""
    if not task_id or "/" in task_id or "\\" in task_id or task_id in (".", ".."):
        raise ValueError(f"Invalid task_id: {task_id!r}")
    p_rel = Path(rel_path)
    if not rel_path or p_rel.is_absolute() or ".." in p_rel.parts:
        raise ValueError(f"Forbidden relative deliverable path: {rel_path!r}")

    tasks_root = Path(work_dir) / "tasks"
    base_fd = os.open(tasks_root, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    try:
        cur_fd = os.open(task_id, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=base_fd)
    finally:
        os.close(base_fd)

    try:
        parts = [part for part in p_rel.parts if part not in ("", ".")]
        if not parts:
            raise ValueError("Empty deliverable path")
        for seg in parts[:-1]:
            nxt = os.open(seg, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt
        leaf_fd = os.open(parts[-1], os.O_RDONLY | _O_NOFOLLOW, dir_fd=cur_fd)
    finally:
        os.close(cur_fd)

    try:
        st = os.fstat(leaf_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Deliverable is not a regular file: {rel_path!r}")
        if st.st_size > max_bytes:
            raise ValueError(f"Deliverable exceeds {max_bytes}-byte socket read cap")
        with os.fdopen(leaf_fd, "rb") as fh:
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"Deliverable exceeds {max_bytes}-byte socket read cap")
        try:
            text = data.decode("utf-8")
            return {"ok": True, "path": rel_path, "encoding": "utf-8", "content": text}
        except UnicodeDecodeError:
            import base64

            return {
                "ok": True,
                "path": rel_path,
                "encoding": "base64",
                "content": base64.b64encode(data).decode("ascii"),
            }
    except BaseException:
        try:
            os.close(leaf_fd)
        except OSError:
            pass
        raise


class EmployeeWorker:
    """Headless launchd worker state machine (`running` / `suspended-idle` / `offboarding`) enforcing the 4-step gate."""

    def __init__(
        self,
        *,
        employee: str,
        employee_id: str,
        role: str,
        employee_root: Path,
        owner_uid: int,
        owner_keys_path: Path,
        socket_path: Path,
        on_start_work: Callable[[EffectiveDecisionState], None] | None = None,
        on_cancel_work: Callable[[], None] | None = None,
        peer_uid_getter: Callable[[Any], int] = get_peer_uid,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self.employee = employee
        self.employee_id = employee_id
        self.role = role
        self.employee_root = Path(employee_root)
        self.control_dir = self.employee_root / "control"
        self.work_dir = self.employee_root / "work"
        self.tripwire_dir = self.employee_root / "tripwire"
        self.owner_uid = int(owner_uid)
        self.owner_keys_path = Path(owner_keys_path)
        self.socket_path = Path(socket_path)
        self.verifier = DecisionVerifier(self.owner_keys_path)
        self.on_start_work = on_start_work
        self.on_cancel_work = on_cancel_work
        self.peer_uid_getter = peer_uid_getter
        self.clock = clock or (lambda: int(time.time()))

        self._lock = threading.Lock()
        self.state: str = "initializing"
        self.work_active: bool = False
        self.highest_seq: int = 0
        self.last_line_sha256: str = "0" * 64
        self.suspension_count: int = 0
        self.suspension_since: int | None = None
        self.gate_error: str = ""
        self.client: ControlSocketClient | None = None
        self.started_at: float = time.monotonic()
        self.exit_code: int | None = None

    def _decisions_path(self) -> Path:
        return self.control_dir / "decisions.jsonl"

    def _suspension_path(self) -> Path:
        return self.control_dir / "suspension.json"

    def _hire_json_path(self) -> Path:
        return self.control_dir / "hire.json"

    def _close_client(self) -> None:
        cli = self.client
        self.client = None
        if cli is not None:
            try:
                cli.close()
            except Exception:  # noqa: BLE001
                pass

    def startup_safety_gate(self, *, acknowledged_tripwire_lines: int = 0) -> tuple[bool, str]:
        """Run the mandatory 4-step startup safety gate; ANY failure keeps worker in `suspended-idle`."""
        now_ts = int(self.clock())
        with self._lock:
            self.work_active = False

        # Step 1: Verify decisions.jsonl chain, hire.json (if present), and local signed suspension.json
        dec_res, chain = self.verifier.load_and_verify_decisions_file(self._decisions_path(), now=now_ts)
        if not dec_res.ok:
            return self._park_suspended(f"Decision chain verification failed ({dec_res.code}): {dec_res.detail}")
        if not chain:
            return self._park_suspended("Decision chain is empty")
        with self._lock:
            self.highest_seq = int(dec_res.highest_seq)
            self.last_line_sha256 = envelope_line_sha256(chain[-1])

        eff = self.verifier.evaluate_effective_state(chain, now=now_ts)
        if eff.status == "offboarded":
            with self._lock:
                self.state = "offboarding"
                self.work_active = False
            return False, "Employee is offboarding/offboarded"
        if not eff.ok or eff.status != "active" or eff.latest_hire is None:
            return self._park_suspended(f"Employee not active ({eff.code}): {eff.detail}")

        hire_json = self._hire_json_path()
        if hire_json.exists():
            try:
                hj = json.loads(hire_json.read_text(encoding="utf-8"))
                if hj.get("employee") != self.employee or hj.get("employee_id") != self.employee_id:
                    return self._park_suspended("hire.json identity mismatch")
            except (OSError, ValueError) as exc:
                return self._park_suspended(f"Unreadable hire.json: {exc}")

        local_susp = read_verified_suspension(
            self._suspension_path(),
            owner_keys_path=self.owner_keys_path,
            expected_employee_id=self.employee_id,
            expected_employee=self.employee,
        )
        with self._lock:
            self.suspension_count = local_susp.count
            self.suspension_since = local_susp.since
        if local_susp.suspended:
            return self._park_suspended(f"Locally suspended: {local_susp.reason}")

        # Determine latest hire/resume seq that armed token.json must bind to
        armed_seq = max(
            (int(e["seq"]) for e in chain if e["kind"] in ("hire", "resume")),
            default=int(eff.latest_hire["seq"]),
        )

        # Steps 2 & 3: Tripwire latch, armed token ownership/UID/Ed25519 sig, events.jsonl R/W probe
        tw_res: VerificationResult = startup_tripwire_check(
            tripwire_dir=self.tripwire_dir,
            work_dir=self.work_dir,
            owner_keys_path=self.owner_keys_path,
            expected_owner_uid=self.owner_uid,
            employee_id=self.employee_id,
            expected_seq=armed_seq,
            expected_suspension_count=local_susp.count,
            acknowledged_lines=acknowledged_tripwire_lines,
            now=now_ts,
        )
        if not tw_res.ok:
            return self._park_suspended(f"Tripwire gate failed ({tw_res.code}): {tw_res.detail}")

        # Step 4: Mutual-authenticated control.sock handshake & owner signed_state confirmation
        self._close_client()
        cli = ControlSocketClient(
            self.socket_path,
            employee=self.employee,
            employee_id=self.employee_id,
            expected_owner_uid=self.owner_uid,
            role=self.role,
            on_push=self._on_server_push,
            on_disconnect=self._on_socket_disconnect,
            peer_uid_getter=self.peer_uid_getter,
        )
        try:
            ack = cli.connect(highest_seq=self.highest_seq, worker_state="initializing", timeout=3.0)
        except Exception as exc:  # noqa: BLE001
            return self._park_suspended(f"Control process offline or handshake failed: {exc}")

        ok_sig, owner_susp, err = _suspension_sig_ok(
            ack.get("signed_state"),
            owner_keys_path=self.owner_keys_path,
            employee=self.employee,
            employee_id=self.employee_id,
        )
        if not ok_sig or owner_susp is None:
            cli.close()
            return self._park_suspended(err)
        if owner_susp.suspended:
            cli.close()
            with self._lock:
                self.suspension_count = owner_susp.count
                self.suspension_since = owner_susp.since
            return self._park_suspended(f"Owner confirmed suspended: {owner_susp.reason}")

        with self._lock:
            self.client = cli
            self.state = "running"
            self.work_active = True
            self.gate_error = ""
        if self.on_start_work is not None:
            self.on_start_work(eff)
        return True, "ok"

    def _park_suspended(self, reason: str) -> tuple[bool, str]:
        self._close_client()
        with self._lock:
            if self.state != "offboarding":
                self.state = "suspended-idle"
            self.work_active = False
            self.gate_error = reason
        return False, reason

    def _on_socket_disconnect(self) -> None:
        if self.on_cancel_work is not None:
            try:
                self.on_cancel_work()
            except Exception:  # noqa: BLE001
                pass
        self._park_suspended("Lost connection to owner control process")

    def _on_server_push(self, msg_type: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if msg_type == "status":
            with self._lock:
                return {
                    "state": self.state,
                    "active_tasks": 1 if self.work_active else 0,
                    "queued_tasks": 0,
                    "last_step": self.gate_error or "ok",
                    "uptime_s": int(time.monotonic() - self.started_at),
                }
        if msg_type == "read_task_file":
            try:
                return read_task_file(
                    self.work_dir,
                    str(body.get("task_id") or ""),
                    str(body.get("rel_path") or ""),
                )
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": str(exc)}
        if msg_type == "suspend":
            self.handle_suspend(body)
            return None
        if msg_type == "resume":
            self.handle_resume(body.get("signed_decision") or body)
            return None
        return None

    def handle_suspend(self, body: dict[str, Any] | None = None) -> int:
        """Stop all running work immediately and prepare clean exit `0` so launchd respawns into `suspended-idle`."""
        del body
        if self.on_cancel_work is not None:
            try:
                self.on_cancel_work()
            except Exception:  # noqa: BLE001
                pass
        with self._lock:
            self.work_active = False
            self.state = "suspended-idle"
            self.exit_code = 0
        self._close_client()
        return 0

    def handle_resume(self, signed_resume: dict[str, Any], *, acknowledged_tripwire_lines: int = 0) -> tuple[bool, str]:
        """Verify signed resume decision against chain/count and re-run complete 4-step gate without sudo kickstart."""
        with self._lock:
            cur_seq = self.highest_seq
            cur_hash = self.last_line_sha256
            cur_count = self.suspension_count
            cur_since = self.suspension_since

        res = self.verifier.validate_incoming_decision(
            signed_resume,
            highest_seq=cur_seq,
            last_line_sha256=cur_hash,
            employee=self.employee,
            employee_id=self.employee_id,
            now=int(self.clock()),
            suspension_count=cur_count,
            suspension_since=cur_since,
        )
        if not res.ok:
            return False, f"Resume rejected ({res.code}): {res.detail}"
        if signed_resume.get("kind") != "resume":
            return False, "Expected kind='resume'"

        return self.startup_safety_gate(acknowledged_tripwire_lines=acknowledged_tripwire_lines)

    def trigger_canary_or_safety_trip(
        self,
        *,
        trigger: str,
        detail: str,
        append_fn: Any = None,
        latch_write_fn: Any = None,
    ) -> int:
        """Cancel all running work, fire ENOSPC-safe tripwire, and return exit code (`0` clean, `1` double write fail)."""
        if self.on_cancel_work is not None:
            try:
                self.on_cancel_work()
            except Exception:  # noqa: BLE001
                pass
        with self._lock:
            self.work_active = False
            self.state = "suspended-idle"

        cli = self.client

        def _sock_notify(ev: dict[str, Any]) -> None:
            if cli is not None:
                cli.send_event(ev)

        kwargs: dict[str, Any] = {
            "tripwire_dir": self.tripwire_dir,
            "work_dir": self.work_dir,
            "trigger": trigger,
            "detail": detail,
            "now": int(self.clock()),
            "socket_notify": _sock_notify,
        }
        if append_fn is not None:
            kwargs["append_fn"] = append_fn
        if latch_write_fn is not None:
            kwargs["latch_write_fn"] = latch_write_fn

        tw: TripwireTriggerResult = trigger_local_tripwire(**kwargs)
        code = 0 if tw.clean_exit_zero else 1
        with self._lock:
            self.exit_code = code
        self._close_client()
        return code
