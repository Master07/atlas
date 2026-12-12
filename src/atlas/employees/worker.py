"""Three-state `emp-worker` lifecycle, 4-step startup safety gate, and task file reader (A2 §§2.3, 4.1, 13.7)."""
from __future__ import annotations

import base64
import dataclasses
import json
import os
import signal
import stat
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .contracts import VerificationResult
from .protocol import ControlSocketClient, get_peer_uid, reconnect_backoff
from .registry import read_verified_suspension, verify_suspension_doc
from .signing import (
    DecisionVerifier,
    EffectiveDecisionState,
    SigningError,
    assert_owner_owned_fd,
    envelope_line_sha256,
)
from .tripwire import (
    TripwireTriggerResult,
    startup_tripwire_check,
    trigger_local_tripwire,
    verify_tripwire_token,
)

WORKER_STATES = ("initializing", "suspended-idle", "running", "offboarding")
MAX_READ_TASK_FILE_BYTES = 512 * 1024
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


def _read_json_nofollow_owned(
    path: Path, *, expected_owner_uid: int | None, max_mode: int = 0o640
) -> dict[str, Any]:
    fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW)
    wrapped = False
    try:
        assert_owner_owned_fd(fd, expected_owner_uid=expected_owner_uid, max_mode=max_mode, path_hint=path)
        with os.fdopen(fd, "r", encoding="utf-8", errors="strict") as fh:
            wrapped = True
            obj = json.loads(fh.read())
        if not isinstance(obj, dict):
            raise ValueError(f"Expected JSON object in {path}")
        return obj
    finally:
        if not wrapped:
            try:
                os.close(fd)
            except OSError:
                pass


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
        leaf_fd = os.open(parts[-1], os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK, dir_fd=cur_fd)
    finally:
        os.close(cur_fd)

    wrapped = False
    try:
        st = os.fstat(leaf_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Deliverable is not a regular file: {rel_path!r}")
        if st.st_size > max_bytes:
            raise ValueError(f"Deliverable exceeds {max_bytes}-byte socket read cap")
        with os.fdopen(leaf_fd, "rb") as fh:
            wrapped = True
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"Deliverable exceeds {max_bytes}-byte socket read cap")
        try:
            text = data.decode("utf-8")
            return {"ok": True, "path": rel_path, "encoding": "utf-8", "content": text}
        except UnicodeDecodeError:
            return {
                "ok": True,
                "path": rel_path,
                "encoding": "base64",
                "content": base64.b64encode(data).decode("ascii"),
            }
    finally:
        if not wrapped:
            try:
                os.close(leaf_fd)
            except OSError:
                pass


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
        owner_arm_state_path: Path | None = None,
        offboarded_ids_path: Path | None = None,
        records_dir: Path | None = None,
        verify_role_pack: bool = True,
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
        self.owner_arm_state_path = Path(owner_arm_state_path) if owner_arm_state_path is not None else None
        self.offboarded_ids_path = Path(offboarded_ids_path) if offboarded_ids_path is not None else None
        self.records_dir = Path(records_dir) if records_dir is not None else None
        self.verify_role_pack = bool(verify_role_pack)
        self.verifier = DecisionVerifier(self.owner_keys_path, expected_owner_uid=self.owner_uid)
        self.on_start_work = on_start_work
        self.on_cancel_work = on_cancel_work
        self.peer_uid_getter = peer_uid_getter
        self.clock = clock or (lambda: int(time.time()))

        self._lock = threading.Lock()
        self._procs: dict[Any, int | None] = {}
        self._suspend_epoch: int = 0
        self._trip_in_progress: bool = False
        self._connecting_client: ControlSocketClient | None = None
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

    def register_child_proc(self, proc: Any) -> None:
        pid = getattr(proc, "pid", None)
        pgid: int | None = None
        if isinstance(pid, int) and pid > 0:
            try:
                pgid = os.getpgid(pid)
            except OSError:
                pgid = None
        own_pgid = os.getpgrp()
        with self._lock:
            if self.state != "running":
                kill_now = True
            else:
                kill_now = False
                self._procs[proc] = pgid
        if kill_now:
            if pgid is not None and pgid != own_pgid:
                try:
                    os.killpg(pgid, signal.SIGTERM)
                except OSError:
                    pass
            else:
                try:
                    proc.terminate()
                except Exception:  # noqa: BLE001
                    pass

    def unregister_child_proc(self, proc: Any) -> None:
        with self._lock:
            self._procs.pop(proc, None)

    def _kill_tracked_children(self) -> None:
        own_pgid = os.getpgrp()
        with self._lock:
            items = list(self._procs.items())
            self._procs.clear()
        for proc, pgid in items:
            if pgid is not None and pgid != own_pgid:
                try:
                    os.killpg(pgid, signal.SIGTERM)
                except OSError:
                    pass
            else:
                try:
                    proc.terminate()
                except Exception:  # noqa: BLE001
                    pass
        for proc, pgid in items:
            poll_fn = getattr(proc, "poll", None)
            wait_fn = getattr(proc, "wait", None)
            if callable(poll_fn) and poll_fn() is None and callable(wait_fn):
                try:
                    wait_fn(timeout=1.0)
                except Exception:  # noqa: BLE001
                    if pgid is not None and pgid != own_pgid:
                        try:
                            os.killpg(pgid, signal.SIGKILL)
                        except OSError:
                            pass
                    else:
                        try:
                            proc.kill()
                        except Exception:  # noqa: BLE001
                            pass

    def _decisions_path(self) -> Path:
        return self.control_dir / "decisions.jsonl"

    def _suspension_path(self) -> Path:
        return self.control_dir / "suspension.json"

    def _hire_json_path(self) -> Path:
        return self.control_dir / "hire.json"

    def _close_client(self) -> None:
        with self._lock:
            cli = self.client
            conn_cli = self._connecting_client
            self.client = None
            self._connecting_client = None
        for target in (cli, conn_cli):
            if target is not None:
                try:
                    target.close()
                except Exception:  # noqa: BLE001
                    pass

    def startup_safety_gate(
        self,
        *,
        acknowledged_tripwire_hashes: set[str] | frozenset[str] = frozenset(),
        expected_resume_envelope: dict[str, Any] | None = None,
    ) -> tuple[bool, str]:
        """Run the mandatory 4-step startup safety gate; ANY failure keeps worker in `suspended-idle`."""
        now_ts = int(self.clock())
        with self._lock:
            if self._trip_in_progress:
                abort_trip = True
            else:
                abort_trip = False
                self.work_active = False
                gate_epoch = self._suspend_epoch
        if abort_trip:
            return self._park_suspended("Safety trip or exit in progress")

        # Step 1: Verify decisions.jsonl chain, hire.json (if present), and local signed suspension.json
        dec_res, chain = self.verifier.load_and_verify_decisions_file(self._decisions_path(), now=now_ts)
        if not dec_res.ok:
            return self._park_suspended(f"Decision chain verification failed ({dec_res.code}): {dec_res.detail}")
        if not chain:
            return self._park_suspended("Decision chain is empty")
        if expected_resume_envelope is not None:
            if (
                chain[-1].get("seq") != expected_resume_envelope.get("seq")
                or envelope_line_sha256(chain[-1]) != envelope_line_sha256(expected_resume_envelope)
            ):
                return self._park_suspended("Resume decision is not persisted at decisions.jsonl chain tip")
        with self._lock:
            self.highest_seq = int(dec_res.highest_seq)
            self.last_line_sha256 = envelope_line_sha256(chain[-1])

        eff = self.verifier.evaluate_effective_state(
            chain,
            now=now_ts,
            offboarded_ids_path=self.offboarded_ids_path,
            records_dir=self.records_dir,
        )
        if eff.status == "offboarded":
            with self._lock:
                self._suspend_epoch += 1
                self.state = "offboarding"
                self.work_active = False
            self._kill_tracked_children()
            return False, "Employee is offboarding/offboarded"
        if not eff.ok or eff.status != "active" or eff.latest_hire is None:
            return self._park_suspended(f"Employee not active ({eff.code}): {eff.detail}")

        hire_json = self._hire_json_path()
        if self.verify_role_pack:
            # E7: never start on a role pack other than the exact owner-signed one the hire names.
            from .role_pack import RolePackError, verify_and_load_role_pack
            from .role_pack_tree import control_group_gid

            try:
                verify_and_load_role_pack(
                    self.control_dir / "role-pack",
                    owner_keys_path=self.owner_keys_path,
                    expected_owner_uid=self.owner_uid,
                    expected_manifest_sha256=str((eff.latest_hire.get("payload") or {}).get("role_pack_sha256", "")),
                    now=now_ts,
                    mounted=True,
                    expected_gid=control_group_gid(self.employee),
                )
            except RolePackError as exc:
                return self._park_suspended(f"Role pack refused ({exc.code}): {exc}")
        if hire_json.exists() or hire_json.is_symlink():
            try:
                hj = _read_json_nofollow_owned(hire_json, expected_owner_uid=self.owner_uid, max_mode=0o640)
                if hj.get("employee") != self.employee or hj.get("employee_id") != self.employee_id:
                    return self._park_suspended("hire.json identity mismatch")
            except (OSError, ValueError, SigningError) as exc:
                return self._park_suspended(f"Unreadable or invalid hire.json: {exc}")

        local_susp = read_verified_suspension(
            self._suspension_path(),
            owner_keys_path=self.owner_keys_path,
            expected_employee_id=self.employee_id,
            expected_employee=self.employee,
            expected_owner_uid=self.owner_uid,
            max_mode=0o640,
        )
        with self._lock:
            self.suspension_count = local_susp.count
            self.suspension_since = local_susp.since
        if local_susp.fail_closed or local_susp.suspended:
            return self._park_suspended(f"Locally suspended: {local_susp.reason}")

        if local_susp.count > 0:
            hire_seq = int(eff.latest_hire["seq"])
            resumes = [e for e in chain if int(e["seq"]) > hire_seq and e["kind"] == "resume"]
            if not resumes or int((resumes[-1].get("payload") or {}).get("resumes_suspension_count", -1)) != local_susp.count:
                return self._park_suspended(
                    f"Locally cleared suspension count {local_susp.count} lacks matching resume decision in chain"
                )
            expected_since: int | None = None
            for hist in reversed(local_susp.history):
                if isinstance(hist, dict) and hist.get("count") == local_susp.count and hist.get("since") is not None:
                    expected_since = int(hist["since"])
                    break
            if expected_since is not None and int((resumes[-1].get("payload") or {}).get("resumes_since", -1)) != expected_since:
                return self._park_suspended(
                    f"Locally cleared suspension resumes_since mismatch for count={local_susp.count}"
                )

        # Determine latest hire/resume seq that armed token.json must bind to
        armed_seq = max(
            (int(e["seq"]) for e in chain if e["kind"] in ("hire", "resume")),
            default=int(eff.latest_hire["seq"]),
        )
        ack_hashes = frozenset(acknowledged_tripwire_hashes) | frozenset(local_susp.acknowledged_tripwire_hashes)

        # Steps 2 & 3: Tripwire latch, armed token ownership/UID/Ed25519 sig, events.jsonl R/W probe
        tw_res: VerificationResult = startup_tripwire_check(
            tripwire_dir=self.tripwire_dir,
            work_dir=self.work_dir,
            owner_keys_path=self.owner_keys_path,
            expected_owner_uid=self.owner_uid,
            employee_id=self.employee_id,
            expected_seq=armed_seq,
            expected_suspension_count=local_susp.count,
            acknowledged_hashes=ack_hashes,
            owner_arm_state_path=self.owner_arm_state_path,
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
        aborted_pre_connect = False
        with self._lock:
            if self._suspend_epoch != gate_epoch or self._trip_in_progress:
                aborted_pre_connect = True
            else:
                self._connecting_client = cli
        if aborted_pre_connect:
            return self._park_suspended("Suspended prior to owner handshake")
        try:
            ack = cli.connect(highest_seq=self.highest_seq, worker_state="initializing", timeout=3.0)
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                if self._connecting_client is cli:
                    self._connecting_client = None
            return self._park_suspended(f"Control process offline or handshake failed: {exc}")

        if ack.get("status") in ("offboarded", "offboarding"):
            cli.close()
            with self._lock:
                self._suspend_epoch += 1
                self.state = "offboarding"
                self.work_active = False
                self.gate_error = "Owner confirmed employee is offboarding/offboarded"
            self._kill_tracked_children()
            return False, "Owner confirmed employee is offboarding/offboarded"

        owner_susp = verify_suspension_doc(
            ack.get("signed_state") if isinstance(ack.get("signed_state"), dict) else {},
            owner_keys_path=self.owner_keys_path,
            expected_employee_id=self.employee_id,
            expected_employee=self.employee,
            expected_owner_uid=self.owner_uid,
        )
        if owner_susp.fail_closed:
            cli.close()
            return self._park_suspended(f"Owner hello_ack signed_state invalid: {owner_susp.reason}")
        if owner_susp.suspended:
            cli.close()
            with self._lock:
                self.suspension_count = owner_susp.count
                self.suspension_since = owner_susp.since
            return self._park_suspended(f"Owner confirmed suspended: {owner_susp.reason}")

        owner_ack_hashes = frozenset(acknowledged_tripwire_hashes) | frozenset(owner_susp.acknowledged_tripwire_hashes)
        if owner_susp.count != local_susp.count or owner_ack_hashes != ack_hashes:
            tw_recheck: VerificationResult = startup_tripwire_check(
                tripwire_dir=self.tripwire_dir,
                work_dir=self.work_dir,
                owner_keys_path=self.owner_keys_path,
                expected_owner_uid=self.owner_uid,
                employee_id=self.employee_id,
                expected_seq=armed_seq,
                expected_suspension_count=owner_susp.count,
                acknowledged_hashes=owner_ack_hashes,
                owner_arm_state_path=self.owner_arm_state_path,
                now=now_ts,
            )
            if not tw_recheck.ok:
                cli.close()
                return self._park_suspended(f"Tripwire recheck failed ({tw_recheck.code}): {tw_recheck.detail}")

        owner_arm_nonce = ack.get("arm_nonce")
        if not isinstance(owner_arm_nonce, str) or len(owner_arm_nonce) < 16:
            cli.close()
            return self._park_suspended("Owner hello_ack omitted valid arm_nonce binding")
        nonce_res: VerificationResult = verify_tripwire_token(
            self.tripwire_dir / "armed",
            owner_keys_path=self.owner_keys_path,
            expected_owner_uid=self.owner_uid,
            employee_id=self.employee_id,
            expected_seq=armed_seq,
            expected_suspension_count=owner_susp.count,
            expected_arm_nonce=owner_arm_nonce,
            require_arm_state=True,
        )
        if not nonce_res.ok:
            cli.close()
            return self._park_suspended(
                f"Owner arm_nonce binding failed ({nonce_res.code}): {nonce_res.detail}"
            )

        # Respect owner DB-verified autonomy ceiling (`task-starts.db`); keep local worker at probation unless owner confirms
        ack_autonomy = ack.get("autonomy_level")
        eff_for_work = eff
        if ack_autonomy in ("earned", "trusted") and eff.latest_hire is not None:
            hire_seq = int(eff.latest_hire["seq"])
            has_resume_after_hire = any(int(e["seq"]) > hire_seq and e["kind"] == "resume" for e in chain)
            has_live_widening = any(
                int(e["seq"]) > hire_seq
                and e["kind"] == "widening"
                and (e.get("payload") or {}).get("autonomy_level") == ack_autonomy
                and e.get("valid_until") is not None
                and now_ts < int(e["valid_until"])
                for e in chain
            )
            if has_live_widening and not has_resume_after_hire and owner_susp.count == 0:
                eff_for_work = dataclasses.replace(eff, autonomy_level=ack_autonomy)
        elif eff.autonomy_level != "probation":
            eff_for_work = dataclasses.replace(eff, autonomy_level="probation")

        with self._lock:
            self._connecting_client = None
            if self._suspend_epoch != gate_epoch or self._trip_in_progress or self.state == "offboarding":
                aborted = True
            else:
                aborted = False
                self.client = cli
                self.suspension_count = owner_susp.count
                self.suspension_since = owner_susp.since
                self.state = "running"
                self.work_active = True
                self.exit_code = None
                self.gate_error = ""
        if aborted:
            cli.close()
            return self._park_suspended("Suspended during startup gate handshake")
        if self.on_start_work is not None:
            self.on_start_work(eff_for_work)
            with self._lock:
                raced = self._suspend_epoch != gate_epoch or self._trip_in_progress or self.state == "offboarding"
            if raced:
                self._kill_tracked_children()
                return self._park_suspended("Suspended during on_start_work callback")
        return True, "ok"

    def _park_suspended(self, reason: str) -> tuple[bool, str]:
        with self._lock:
            self._suspend_epoch += 1
            if self.state != "offboarding":
                self.state = "suspended-idle"
            self.work_active = False
            self.gate_error = reason
        self._kill_tracked_children()
        self._close_client()
        return False, reason

    def _on_socket_disconnect(self) -> None:
        with self._lock:
            self._suspend_epoch += 1
            if self.state != "offboarding":
                self.state = "suspended-idle"
            self.work_active = False
            self.gate_error = "Lost connection to owner control process"
        self._kill_tracked_children()
        if self.on_cancel_work is not None:
            try:
                self.on_cancel_work()
            except Exception:  # noqa: BLE001
                pass
        self._close_client()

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
            ack_list = body.get("acknowledged_tripwire_hashes") if isinstance(body, dict) else None
            ack_hashes = frozenset(ack_list) if isinstance(ack_list, list) else frozenset()
            self.handle_resume(body.get("signed_decision") or body, acknowledged_tripwire_hashes=ack_hashes)
            return None
        return None

    def handle_suspend(self, body: dict[str, Any] | None = None) -> int:
        """Stop all running work immediately and prepare clean exit `0` so launchd respawns into `suspended-idle`."""
        del body
        with self._lock:
            self._suspend_epoch += 1
            self.work_active = False
            if self.state != "offboarding":
                self.state = "suspended-idle"
            self.exit_code = 0
        self._kill_tracked_children()
        if self.on_cancel_work is not None:
            try:
                self.on_cancel_work()
            except Exception:  # noqa: BLE001
                pass
        self._close_client()
        return 0

    def handle_resume(
        self,
        signed_resume: dict[str, Any],
        *,
        acknowledged_tripwire_hashes: set[str] | frozenset[str] = frozenset(),
    ) -> tuple[bool, str]:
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

        return self.startup_safety_gate(
            acknowledged_tripwire_hashes=acknowledged_tripwire_hashes,
            expected_resume_envelope=signed_resume,
        )

    def trigger_canary_or_safety_trip(
        self,
        *,
        trigger: str,
        detail: str,
        append_fn: Any = None,
        latch_write_fn: Any = None,
    ) -> int:
        """Cancel all running work, fire ENOSPC-safe tripwire, and return exit code (`0` clean, `1` double write fail)."""
        with self._lock:
            self._trip_in_progress = True
            self._suspend_epoch += 1
            self.work_active = False
            if self.state != "offboarding":
                self.state = "suspended-idle"
        code = 1
        try:
            self._kill_tracked_children()
            if self.on_cancel_work is not None:
                try:
                    self.on_cancel_work()
                except Exception:  # noqa: BLE001
                    pass

            with self._lock:
                cli = self.client

            def _sock_notify(ev: dict[str, Any]) -> None:
                if cli is not None:
                    cli.send_event(ev)

            kwargs: dict[str, Any] = {
                "tripwire_dir": self.tripwire_dir,
                "work_dir": self.work_dir,
                "trigger": trigger,
                "detail": detail,
                "owner_arm_state_path": self.owner_arm_state_path,
                "now": int(self.clock()),
                "socket_notify": _sock_notify,
            }
            if append_fn is not None:
                kwargs["append_fn"] = append_fn
            if latch_write_fn is not None:
                kwargs["latch_write_fn"] = latch_write_fn

            tw: TripwireTriggerResult = trigger_local_tripwire(**kwargs)
            code = 0 if tw.clean_exit_zero else 1
        finally:
            with self._lock:
                self.exit_code = code
                self._suspend_epoch += 1
                self._trip_in_progress = False
            self._close_client()
        return code

    def run_loop(
        self,
        *,
        poll_interval_s: float = 0.5,
        heartbeat_interval_s: float = 15.0,
        stop_event: threading.Event | None = None,
        max_iterations: int | None = None,
    ) -> int:
        """Resident lifecycle loop: gate startup, periodic heartbeats when running, and reconnect/resume polling."""
        backoff = reconnect_backoff(initial=max(0.05, min(1.0, poll_interval_s)), maximum=30.0)
        last_hb = 0.0
        iters = 0
        with self._lock:
            if self.state == "initializing":
                self.exit_code = None
        try:
            while stop_event is None or not stop_event.is_set():
                if max_iterations is not None and iters >= max_iterations:
                    break
                iters += 1

                with self._lock:
                    cur_state = self.state
                    cli = self.client
                    exit_code = self.exit_code
                    trip_in_progress = self._trip_in_progress

                if exit_code is not None:
                    return int(exit_code)

                if trip_in_progress:
                    pause_s = min(0.05, poll_interval_s)
                    if stop_event is not None:
                        stop_event.wait(timeout=pause_s)
                    else:
                        time.sleep(pause_s)
                    continue

                if cur_state == "offboarding":
                    return 0

                if cur_state == "initializing":
                    ok, _msg = self.startup_safety_gate()
                    if ok:
                        backoff = reconnect_backoff(initial=max(0.05, min(1.0, poll_interval_s)), maximum=30.0)
                        last_hb = time.monotonic()
                    continue

                if cur_state == "running":
                    if cli is None:
                        self._park_suspended("Control socket disconnected")
                        continue
                    now_m = time.monotonic()
                    if (now_m - last_hb) >= heartbeat_interval_s:
                        try:
                            with self._lock:
                                if self._trip_in_progress or self.exit_code is not None or self.state != "running":
                                    hb_cli = None
                                else:
                                    act = 1 if self.work_active else 0
                                    st_name = self.state
                                    hb_cli = self.client
                            if hb_cli is None:
                                continue
                            hb_cli.request("heartbeat", {"state": st_name, "active_tasks": act}, timeout=5.0)
                            last_hb = now_m
                        except Exception as exc:  # noqa: BLE001
                            self._park_suspended(f"Heartbeat failed: {exc}")
                            continue
                    if stop_event is not None:
                        stop_event.wait(timeout=poll_interval_s)
                    else:
                        time.sleep(poll_interval_s)
                    continue

                # suspended-idle: poll signed local state for owner resume/offboard without exiting if still online
                local_susp = read_verified_suspension(
                    self._suspension_path(),
                    owner_keys_path=self.owner_keys_path,
                    expected_employee_id=self.employee_id,
                    expected_employee=self.employee,
                    expected_owner_uid=self.owner_uid,
                    max_mode=0o640,
                )
                with self._lock:
                    skip_idle_gate = (
                        self._trip_in_progress
                        or self.exit_code is not None
                        or self.state == "offboarding"
                    )
                if not skip_idle_gate and not local_susp.fail_closed and not local_susp.suspended:
                    ok, _msg = self.startup_safety_gate()
                    if ok:
                        backoff = reconnect_backoff(initial=max(0.05, min(1.0, poll_interval_s)), maximum=30.0)
                        last_hb = time.monotonic()
                        continue
                with self._lock:
                    if self.exit_code is not None:
                        return int(self.exit_code)
                    if self.state == "offboarding":
                        return 0
                    if self._trip_in_progress:
                        wait_s = min(0.05, poll_interval_s)
                    else:
                        wait_s = min(next(backoff), max(poll_interval_s, 30.0))
                if stop_event is not None:
                    stop_event.wait(timeout=wait_s)
                else:
                    time.sleep(wait_s)
        finally:
            self._kill_tracked_children()
            self._close_client()
        with self._lock:
            final_code = self.exit_code
        return int(final_code) if final_code is not None else 0
