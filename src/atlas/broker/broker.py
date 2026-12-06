"""Owner key broker: task-bound model proxy, GitHub App connector/push, and BrokerHook (A2 §§6, 7.3, 13)."""
from __future__ import annotations

import base64
import http.client
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from .. import usage
from ..config import Settings
from ..employees.contracts import (
    BrokerClient,
    BrokerConnectorReply,
    BrokerHook,
    BrokerModelReply,
    OffboardHookResult,
)
from ..employees.git_safety import (
    BundleRejectionError,
    clean_git_env,
    cleanup_temp_ref,
    hardened_git_argv,
    inspect_and_unbundle,
    stage_and_verify_bundle,
)
from ..employees.protocol import _UMASK_LOCK, get_peer_uid
from ..employees.registry import EmployeeSuspensionStore, SignedSuspensionRecord
from ..employees.signing import DecisionVerifier, EffectiveDecisionState
from ..employees.tripwire import (
    EVENTS_FILENAME,
    LATCH_FILENAME,
    owner_invalidate_suspensions_on_enospc,
    read_owner_arm_nonce,
    read_tripwire_events,
    verify_tripwire_token,
)
from ..lifecycle.triggers import estimate_employee_call_cost_usd
from ..providers.base import LLMResponse, ToolSpec
from ..providers.errors import redact_messages
from .leases import (
    LeaseRecoveryError,
    LeaseStore,
    RevocationHttpClient,
    UrllibRevocationHttpClient,
)
from .task_starts import TaskStartRecord, TaskStartsStore, UnapprovedTaskError

_ALLOWED_GITHUB_ACTIONS = frozenset({"github_read", "github_comment", "github_pr", "git_push"})
_SAFE_TASK_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SAFE_BRANCH_NAME_RE = re.compile(r"^[A-Za-z0-9._/-]{1,128}$")


def _is_safe_branch_name(branch: str) -> bool:
    return (
        bool(_SAFE_BRANCH_NAME_RE.fullmatch(branch))
        and ".." not in branch
        and not branch.startswith("/")
        and not branch.endswith("/")
        and "//" not in branch
    )


class BrokerError(RuntimeError):
    """Fail-closed owner broker error mapping to §5.2 error codes."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass
class EmployeeBrokerContext:
    """Owner-side per-employee runtime bindings for `OwnerKeyBroker`."""

    employee: str
    employee_id: str
    employee_dir: Path
    decisions_path: Path
    suspension_path: Path
    settings: Settings
    provider_client_factory: Callable[[str, int, threading.Event], tuple[Any, Callable[[], None] | None]]
    canary_values: tuple[str, ...] = ()
    git_mirror_dir: Path | None = None
    github_app_id: str = ""
    github_installation_id: str = ""
    github_private_key_pem: bytes | None = None
    github_api_base: str = "https://api.github.com"
    revocation_client: RevocationHttpClient | None = None
    offboarded_ids_path: Path | None = None
    records_dir: Path | None = None
    git_push_runner: Callable[[Path, list[str], dict[str, str], threading.Event], tuple[int, str]] | None = None
    owner_uid: int | None = None
    owner_arm_state_path: Path | None = None


@dataclass
class _EmployeeSyncState:
    state_lock: threading.Lock = field(default_factory=threading.Lock)
    drain_cond: threading.Condition = field(init=False)
    call_serial_lock: threading.Lock = field(default_factory=threading.Lock)
    susp_write_lock: threading.Lock = field(default_factory=threading.Lock)
    admission_state: str = "active"  # "active" | "suspended" | "offboarding" | "offboarded"
    lifecycle_gen: int = 1
    offboarding_sealed: bool = False
    in_flight: dict[str, Callable[[], None]] = field(default_factory=dict)
    last_suspended_count: int = 0
    last_suspended_since: int | None = None

    def __post_init__(self) -> None:
        self.drain_cond = threading.Condition(self.state_lock)


def _contains_canary(obj: Any, canaries: tuple[str, ...]) -> str | None:
    if not canaries:
        return None
    if isinstance(obj, str):
        for c in canaries:
            if c and c in obj:
                return c
        return None
    if isinstance(obj, dict):
        for k, v in obj.items():
            if hit := _contains_canary(k, canaries):
                return hit
            if hit := _contains_canary(v, canaries):
                return hit
        return None
    if isinstance(obj, (list, tuple)):
        for item in obj:
            if hit := _contains_canary(item, canaries):
                return hit
    return None


def _parse_positive_int(val: Any, field: str) -> int:
    if type(val) is not int or val <= 0:
        raise BrokerError("bad_request", f"{field} must be a positive integer")
    return val


def _mint_github_app_jwt(app_id: str, private_key_pem: bytes, *, now: int | None = None) -> str:
    ts = int(time.time()) if now is None else int(now)
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode("utf-8")).rstrip(b"=")
    pld = base64.urlsafe_b64encode(
        json.dumps({"iat": ts - 30, "exp": ts + 540, "iss": str(app_id)}).encode("utf-8")
    ).rstrip(b"=")
    signing_input = hdr + b"." + pld
    priv = serialization.load_pem_private_key(private_key_pem, password=None)
    sig = priv.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=")
    return (signing_input + b"." + sig_b64).decode("ascii")


def _github_permissions_for_action(action: str) -> dict[str, str]:
    if action == "github_read":
        return {"contents": "read", "issues": "read", "pull_requests": "read"}
    if action == "github_comment":
        return {"contents": "read", "issues": "write", "pull_requests": "read"}
    if action == "github_pr":
        return {"contents": "read", "issues": "read", "pull_requests": "write"}
    if action == "git_push":
        return {"contents": "write", "issues": "read", "pull_requests": "read"}
    raise BrokerError("scope_denied", f"Disallowed GitHub connector action: {action!r}")


def _abort_http_conn(conn: http.client.HTTPConnection) -> None:
    sock = getattr(conn, "sock", None)
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    try:
        conn.close()
    except OSError:
        pass


def _cancellable_http_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    payload: dict[str, Any] | None = None,
    timeout: float = 10.0,
    close_holder: list[Callable[[], None]] | None = None,
    cancel_ev: threading.Event | None = None,
) -> tuple[int, Any]:
    """Execute one HTTP/HTTPS JSON request with immediate cross-thread socket cancellation."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise BrokerError("internal_error", f"Unsupported GitHub API URL: {url!r}")
    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    req_target = parts.path or "/"
    if parts.query:
        req_target = f"{req_target}?{parts.query}"
    conn: http.client.HTTPConnection
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    closer = lambda: _abort_http_conn(conn)
    if close_holder is not None:
        close_holder.append(closer)
    body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
    try:
        if cancel_ev is not None and cancel_ev.is_set():
            raise BrokerError("suspended", "Connector HTTP request cancelled")
        conn.connect()
        if cancel_ev is not None and cancel_ev.is_set():
            raise BrokerError("suspended", "Connector HTTP request cancelled")
        conn.request(method, req_target, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        data = json.loads(raw.decode("utf-8")) if raw else {}
        return int(resp.status), data
    except BrokerError:
        raise
    except (OSError, http.client.HTTPException, ValueError) as exc:
        if cancel_ev is not None and cancel_ev.is_set():
            raise BrokerError("suspended", "Connector HTTP request cancelled") from exc
        raise BrokerError("internal_error", f"GitHub API transport error: {exc}") from exc
    finally:
        if close_holder is not None:
            try:
                close_holder.remove(closer)
            except ValueError:
                pass
        try:
            conn.close()
        except OSError:
            pass


@dataclass(frozen=True)
class _DecimalPrice:
    """Exact-Decimal model pricing compatible with `usage.decimal_cost`."""

    input: Decimal
    cached_input: Decimal
    output: Decimal
    cache_write: Decimal | None = None


def _effective_settings_from_hire(base: Settings, hire_env: dict[str, Any]) -> tuple[Settings, Decimal]:
    """Bind model, exact Decimal ModelPrice, and budget strictly from signed hire decision."""
    payload = hire_env["payload"]
    prices = payload["model_price_usd"]
    signed_price = _DecimalPrice(
        input=Decimal(str(prices["input"])),
        cached_input=Decimal(str(prices["cached_input"])),
        output=Decimal(str(prices["output"])),
        cache_write=Decimal(str(prices["cache_write"])) if prices.get("cache_write") is not None else None,
    )
    signed_budget = Decimal(str(payload["monthly_budget_usd"]))
    eff_settings = base.model_copy(
        update={
            "model": str(payload["model"]),
            "lifecycle": base.lifecycle.model_copy(
                update={"monthly_budget_usd": float(signed_budget), "budget_auto_rearm": False}
            ),
            "employee": base.employee.model_copy(
                update={
                    "model_price_usd": signed_price,
                }
            ),
        }
    )
    return eff_settings, signed_budget


class _OneShotAskpassServer:
    """Serve an installation token once over a private `0600` AF_UNIX socket (never disk/argv/env)."""

    def __init__(self, token: str) -> None:
        self.token = token
        self._dir = Path(tempfile.mkdtemp(prefix="atlas-ask-", dir="/tmp"))
        os.chmod(self._dir, 0o700)
        self.sock_path = self._dir / "ask.sock"
        self.script_path = self._dir / "askpass.py"
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        with _UMASK_LOCK:
            prev_umask = os.umask(0o177)
            try:
                self._sock.bind(str(self.sock_path))
            finally:
                os.umask(prev_umask)
        os.chmod(self.sock_path, 0o600)
        self._sock.listen(1)
        self._sock.settimeout(0.2)
        self._stop = threading.Event()
        self._expected_uid = os.geteuid()
        self.script_path.write_text(
            (
                f"#!{sys.executable}\n"
                "import socket, sys\n"
                "prompt = sys.argv[1].lower() if len(sys.argv) > 1 else ''\n"
                "if 'username' in prompt:\n"
                "    sys.stdout.write('x-access-token\\n')\n"
                "    sys.exit(0)\n"
                "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                f"s.connect({str(self.sock_path)!r})\n"
                "data = s.recv(8192).decode('utf-8')\n"
                "s.close()\n"
                "sys.stdout.write(data + '\\n')\n"
            ),
            encoding="utf-8",
        )
        os.chmod(self.script_path, 0o700)
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self) -> _OneShotAskpassServer:
        self._thread.start()
        return self

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                if get_peer_uid(conn) != self._expected_uid:
                    continue
                conn.sendall(self.token.encode("utf-8"))
                self._stop.set()
                break
            finally:
                conn.close()

    def __exit__(self, *_exc) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        if self._thread.is_alive():
            self._thread.join(timeout=1.0)
        shutil.rmtree(self._dir, ignore_errors=True)


class OwnerKeyBroker(BrokerClient, BrokerHook):
    """Owner-side key broker mediating model calls, GitHub leases/pushes, and L2 offboard drain."""

    def __init__(
        self,
        *,
        control_dir: Path,
        task_starts: TaskStartsStore,
        lease_store: LeaseStore,
        verifier: DecisionVerifier,
        suspension_store: EmployeeSuspensionStore,
        mirrors_root: Path | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.control_dir = Path(control_dir)
        self.task_starts = task_starts
        self.lease_store = lease_store
        self.verifier = verifier
        self.suspension_store = suspension_store
        self.mirrors_root = Path(mirrors_root) if mirrors_root is not None else (self.control_dir / "git-mirrors")
        self.clock = clock
        self._reg_lock = threading.Lock()
        self._contexts: dict[str, EmployeeBrokerContext] = {}
        self._states: dict[str, _EmployeeSyncState] = {}

    def register_employee(self, ctx: EmployeeBrokerContext) -> None:
        with self._reg_lock:
            self._contexts[ctx.employee_id] = ctx
            self._states.setdefault(ctx.employee_id, _EmployeeSyncState())

    def current_lifecycle_gen(self, employee_id: str) -> int:
        st = self._get_state(employee_id)
        with st.state_lock:
            return st.lifecycle_gen

    def _get_context(self, employee_id: str) -> EmployeeBrokerContext:
        with self._reg_lock:
            ctx = self._contexts.get(employee_id)
        if ctx is None:
            raise BrokerError("unapproved_task", f"Unknown employee_id: {employee_id}")
        return ctx

    def _get_state(self, employee_id: str) -> _EmployeeSyncState:
        with self._reg_lock:
            st = self._states.get(employee_id)
        if st is None:
            raise BrokerError("unapproved_task", f"Unknown employee_id: {employee_id}")
        return st

    def _resolve_task_context(self, task_id: str) -> tuple[TaskStartRecord, EmployeeBrokerContext, _EmployeeSyncState]:
        task = self.task_starts.get(task_id)
        if task is None:
            raise BrokerError("unapproved_task", f"Unknown or unapproved task_id: {task_id!r}")
        return task, self._get_context(task.employee_id), self._get_state(task.employee_id)

    def _arm_state_path(self, ctx: EmployeeBrokerContext) -> Path:
        return ctx.owner_arm_state_path or (self.control_dir / "arm-state" / f"{ctx.employee_id}.json")

    def _verify_broker_tripwire_state(
        self, ctx: EmployeeBrokerContext, susp: SignedSuspensionRecord, armed_seq: int
    ) -> str:
        """Enforce fail-closed tripwire token (with owner arm_nonce), latch, and events.jsonl checks."""
        latch = ctx.employee_dir / "work" / LATCH_FILENAME
        try:
            os.lstat(latch)
            raise BrokerError("suspended", f"Unacknowledged tripwire latch present: {latch}")
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise BrokerError("suspended", f"Cannot check tripwire latch: {exc}") from exc

        owner_uid = os.geteuid() if ctx.owner_uid is None else int(ctx.owner_uid)
        arm_state_p = self._arm_state_path(ctx)
        tw_res = verify_tripwire_token(
            ctx.employee_dir / "tripwire" / "armed",
            owner_keys_path=self.verifier.owner_keys_path(),
            expected_owner_uid=owner_uid,
            employee_id=ctx.employee_id,
            expected_seq=armed_seq,
            expected_suspension_count=susp.count,
            owner_arm_state_path=arm_state_p,
            require_arm_state=True,
        )
        if not tw_res.ok:
            raise BrokerError("suspended", f"Tripwire arm token check failed ({tw_res.code}): {tw_res.detail}")

        events_path = ctx.employee_dir / "tripwire" / EVENTS_FILENAME
        try:
            scan = read_tripwire_events(
                events_path,
                acknowledged_hashes=frozenset(susp.acknowledged_tripwire_hashes),
            )
        except OSError as exc:
            raise BrokerError("suspended", f"Cannot read tripwire events: {exc}") from exc
        if scan.triggered:
            raise BrokerError(
                "suspended",
                f"Unacknowledged tripwire events detected (tripwires={len(scan.tripwires)} malformed={len(scan.malformed)})",
            )
        live_nonce = read_owner_arm_nonce(
            arm_state_p,
            expected_employee_id=ctx.employee_id,
            expected_seq=armed_seq,
            expected_suspension_count=susp.count,
        )
        return live_nonce or ""

    def _verify_post_suspension_resume(
        self,
        chain: list[dict[str, Any]],
        eff: EffectiveDecisionState,
        susp: SignedSuspensionRecord,
        st: _EmployeeSyncState,
        *,
        now_int: int,
        require_unexpired: bool,
    ) -> None:
        if susp.count <= 0 or susp.suspended or eff.latest_hire is None:
            return
        hire_seq = int(eff.latest_hire["seq"])
        resumes = [e for e in chain if int(e["seq"]) > hire_seq and e["kind"] == "resume"]
        if not resumes:
            raise BrokerError("suspended", "Post-suspension resume requires a signed resume decision envelope")
        latest_resume = resumes[-1]
        pld = latest_resume.get("payload") or {}
        res_count = int(pld.get("resumes_suspension_count", -1))
        if res_count != susp.count:
            raise BrokerError(
                "stale_resume",
                f"Latest resume decision targets suspension count {res_count}, expected {susp.count}",
            )
        expected_since: int | None = None
        if st.last_suspended_count == susp.count and st.last_suspended_since is not None:
            expected_since = st.last_suspended_since
        else:
            for hist in reversed(susp.history):
                if isinstance(hist, dict) and hist.get("count") == susp.count and hist.get("since") is not None:
                    expected_since = int(hist["since"])
                    break
        if expected_since is not None and int(pld.get("resumes_since", -1)) != int(expected_since):
            raise BrokerError(
                "stale_resume",
                f"Latest resume decision resumes_since={pld.get('resumes_since')} != suspended since={expected_since}",
            )
        if require_unexpired:
            if latest_resume.get("valid_until") is None or now_int >= int(latest_resume["valid_until"]):
                raise BrokerError("suspended", "Latest resume decision envelope has expired")

    def _verify_active_decisions_and_suspension(
        self, ctx: EmployeeBrokerContext, st: _EmployeeSyncState
    ) -> tuple[EffectiveDecisionState, Settings, Decimal]:
        susp: SignedSuspensionRecord = self.suspension_store.read_authoritative(
            employee=ctx.employee,
            employee_id=ctx.employee_id,
            employee_suspension_path=ctx.suspension_path,
            expected_owner_uid=ctx.owner_uid,
        )
        if susp.fail_closed or susp.suspended:
            raise BrokerError("suspended", f"Employee is suspended: {susp.reason}")

        now_int = int(self.clock())
        res, chain = self.verifier.load_and_verify_decisions_file(ctx.decisions_path, now=now_int)
        if not res.ok:
            raise BrokerError("invalid_signature", f"Decision chain verification failed ({res.code}): {res.detail}")
        latest_hire_ts = max((int(e["issued_at"]) for e in chain if e["kind"] == "hire"), default=0)
        tasks_completed = self.task_starts.count_completed_probation_tasks(
            ctx.employee_id, since_ts=float(latest_hire_ts)
        )
        eff = self.verifier.evaluate_effective_state(
            chain,
            now=now_int,
            offboarded_ids_path=ctx.offboarded_ids_path,
            records_dir=ctx.records_dir,
            owner_verified_tasks_completed=tasks_completed,
            owner_verified_suspensions_since_hire=susp.count,
        )
        if not eff.ok or eff.status != "active" or eff.latest_hire is None:
            code = "suspended" if eff.status in ("suspended", "offboarded", "stopped") else eff.code
            raise BrokerError(code, eff.detail or f"Employee status is {eff.status}")
        if st.admission_state != "active" or st.offboarding_sealed:
            raise BrokerError("suspended", f"Broker admission state is {st.admission_state}")

        self._verify_post_suspension_resume(chain, eff, susp, st, now_int=now_int, require_unexpired=False)

        armed_seq = max(
            (int(e["seq"]) for e in chain if e["kind"] in ("hire", "resume")),
            default=int(eff.latest_hire["seq"]),
        )
        self._verify_broker_tripwire_state(ctx, susp, armed_seq)

        eff_settings, signed_budget_dec = _effective_settings_from_hire(ctx.settings, eff.latest_hire)
        budget_cap = eff.monthly_budget_usd if eff.monthly_budget_usd > Decimal("0") else signed_budget_dec
        eff_settings = eff_settings.model_copy(
            update={
                "lifecycle": eff_settings.lifecycle.model_copy(
                    update={"monthly_budget_usd": float(budget_cap), "budget_auto_rearm": False}
                )
            }
        )
        return eff, eff_settings, budget_cap

    def _mark_suspended_unlocked(self, st: _EmployeeSyncState) -> list[Callable[[], None]]:
        if st.admission_state not in ("offboarding", "offboarded"):
            st.admission_state = "suspended"
        st.lifecycle_gen += 1
        return list(st.in_flight.values())

    def _persist_suspension(
        self, ctx: EmployeeBrokerContext, st: _EmployeeSyncState, *, reason: str, trigger: str
    ) -> SignedSuspensionRecord:
        with st.susp_write_lock:
            arm_path = self._arm_state_path(ctx)
            if arm_path.exists() or arm_path.is_symlink():
                try:
                    owner_invalidate_suspensions_on_enospc([arm_path])
                except OSError:
                    pass
            current = self.suspension_store.read_authoritative(
                employee=ctx.employee,
                employee_id=ctx.employee_id,
                employee_suspension_path=ctx.suspension_path,
                expected_owner_uid=ctx.owner_uid,
            )
            inc = (
                1
                if (
                    not current.suspended
                    or current.fail_closed
                    or current.trigger != trigger
                    or current.reason != reason
                )
                else 0
            )
            next_count = max(1, current.count + inc)
            since_ts = int(self.clock())
            self.suspension_store.write_state(
                employee=ctx.employee,
                employee_id=ctx.employee_id,
                employee_suspension_path=ctx.suspension_path,
                suspended=True,
                since=since_ts,
                reason=reason,
                by="trigger",
                trigger=trigger,
                count=next_count,
                decision_seq=current.decision_seq,
            )
            st.last_suspended_count = next_count
            st.last_suspended_since = since_ts
            return self.suspension_store.read_authoritative(
                employee=ctx.employee,
                employee_id=ctx.employee_id,
                employee_suspension_path=ctx.suspension_path,
                expected_owner_uid=ctx.owner_uid,
            )

    def startup_reconcile_usage(self, employee_id: str) -> None:
        """Reconcile any leftover `pending_call` after broker crash before accepting `hello` (§6.4)."""
        ctx = self._get_context(employee_id)
        st = self._get_state(employee_id)
        rev_client = ctx.revocation_client or UrllibRevocationHttpClient(ctx.github_api_base)
        self.lease_store.recover_and_revoke_all(revocation_client=rev_client, employee_id=employee_id)

        unreconciled_cid: str | None = None
        integrity_err: tuple[str, str] | None = None
        handles: list[Callable[[], None]] = []
        with st.state_lock:
            try:
                u_state = usage.read_usage_state_checked(ctx.settings)
                if u_state is not None:
                    pending = dict(u_state.get("pending_calls") or {})
                    folder = ctx.settings.state_dir / "usage"
                    for cid, entry in pending.items():
                        ym = str(entry.get("ym") or "")
                        mfile = folder / f"{ym}.jsonl"
                        found = False
                        if mfile.exists():
                            rows, _cnt, _dig = usage.strict_parse_usage_month(
                                mfile, expected_month_state=u_state["months"].get(ym)
                            )
                            if rows and rows[-1].get("call_id") == cid:
                                found = True
                        if found:
                            usage.reconcile_pending_call(
                                ctx.settings,
                                call_id=cid,
                                book_conservative=False,
                                owner_reason="startup_recovered_trailing_jsonl_row",
                            )
                        else:
                            unreconciled_cid = cid
                            handles = self._mark_suspended_unlocked(st)
                            break
            except usage.UsageIntegrityError as exc:
                integrity_err = (exc.code, exc.detail)
                handles = self._mark_suspended_unlocked(st)

        if integrity_err is not None:
            for cancel in handles:
                try:
                    cancel()
                except Exception:  # noqa: BLE001
                    pass
            self._persist_suspension(
                ctx,
                st,
                reason=f"Startup usage integrity failure ({integrity_err[0]}): {integrity_err[1]}",
                trigger="budget",
            )
            return

        if unreconciled_cid is not None:
            for cancel in handles:
                try:
                    cancel()
                except Exception:  # noqa: BLE001
                    pass
            self._persist_suspension(
                ctx,
                st,
                reason=f"Unreconciled model call {unreconciled_cid} from previous broker crash",
                trigger="broker-crash-unreconciled-call",
            )

    def verify_hello_admission(self, employee_id: str) -> dict[str, Any]:
        """Run startup crash recovery + verification and build signed `hello_ack` body for `on_hello`."""
        self.startup_reconcile_usage(employee_id)
        ctx = self._get_context(employee_id)
        st = self._get_state(employee_id)
        now_int = int(self.clock())
        susp = self.suspension_store.read_authoritative(
            employee=ctx.employee,
            employee_id=ctx.employee_id,
            employee_suspension_path=ctx.suspension_path,
            expected_owner_uid=ctx.owner_uid,
        )
        if susp.fail_closed:
            raise BrokerError("invalid_signature", f"Invalid owner suspension state: {susp.reason}")
        res, chain = self.verifier.load_and_verify_decisions_file(ctx.decisions_path, now=now_int)
        if not res.ok:
            raise BrokerError("invalid_signature", f"Decision chain verification failed ({res.code}): {res.detail}")
        latest_hire_ts = max((int(e["issued_at"]) for e in chain if e["kind"] == "hire"), default=0)
        tasks_completed = self.task_starts.count_completed_probation_tasks(
            ctx.employee_id, since_ts=float(latest_hire_ts)
        )
        eff = self.verifier.evaluate_effective_state(
            chain,
            now=now_int,
            offboarded_ids_path=ctx.offboarded_ids_path,
            records_dir=ctx.records_dir,
            owner_verified_tasks_completed=tasks_completed,
            owner_verified_suspensions_since_hire=susp.count,
        )
        if eff.status == "offboarded":
            with st.state_lock:
                st.admission_state = "offboarded"
            return {
                "protocol_version": 1,
                "employee": ctx.employee,
                "employee_id": ctx.employee_id,
                "status": "offboarded",
                "signed_state": susp.to_dict(),
            }
        arm_nonce = ""
        if not susp.suspended:
            reason = ""
            if not eff.ok or eff.status != "active" or eff.latest_hire is None:
                reason = eff.detail or f"Employee status is {eff.status}"
            else:
                armed_seq = max(
                    (int(e["seq"]) for e in chain if e["kind"] in ("hire", "resume")),
                    default=int(eff.latest_hire["seq"]),
                )
                try:
                    self._verify_post_suspension_resume(
                        chain, eff, susp, st, now_int=now_int, require_unexpired=False
                    )
                    arm_nonce = self._verify_broker_tripwire_state(ctx, susp, armed_seq)
                except BrokerError as exc:
                    reason = str(exc)
            if reason:
                with st.state_lock:
                    handles = self._mark_suspended_unlocked(st)
                for cancel in handles:
                    try:
                        cancel()
                    except Exception:  # noqa: BLE001
                        pass
                susp = self._persist_suspension(ctx, st, reason=reason, trigger="startup-gate")
        return {
            "protocol_version": 1,
            "employee": ctx.employee,
            "employee_id": ctx.employee_id,
            "autonomy_level": eff.autonomy_level if (not susp.suspended and eff.ok) else "probation",
            "arm_nonce": arm_nonce if not susp.suspended else "",
            "signed_state": susp.to_dict(),
        }

    def _finalize_suspension(
        self,
        ctx: EmployeeBrokerContext,
        st: _EmployeeSyncState,
        *,
        handles: list[Callable[[], None]],
        reason: str,
        trigger: str,
    ) -> None:
        for cancel in handles:
            try:
                cancel()
            except Exception:  # noqa: BLE001
                pass
        self._persist_suspension(ctx, st, reason=reason, trigger=trigger)
        rev_client = ctx.revocation_client or UrllibRevocationHttpClient(ctx.github_api_base)
        self.lease_store.cached_read_lease_ids(employee_id=ctx.employee_id)
        try:
            self.lease_store.recover_and_revoke_all(revocation_client=rev_client, employee_id=ctx.employee_id)
        except LeaseRecoveryError as exc:
            raise BrokerError("internal_error", f"Suspended employee, but lease revocation failed: {exc}") from exc

    def suspend_employee(self, employee_id: str, *, reason: str = "Suspended by owner", trigger: str = "owner") -> list[Callable[[], None]]:
        """Non-blocking suspend: acquires ONLY `state_lock`, cancels in-flight, persists suspension, revokes leases."""
        ctx = self._get_context(employee_id)
        st = self._get_state(employee_id)
        with st.state_lock:
            handles = self._mark_suspended_unlocked(st)
        self._finalize_suspension(ctx, st, handles=handles, reason=reason, trigger=trigger)
        return handles

    def resume_employee(self, employee_id: str) -> SignedSuspensionRecord:
        """Verify cleared owner suspension, valid decision chain, and armed tripwire before resuming broker."""
        ctx = self._get_context(employee_id)
        st = self._get_state(employee_id)
        with st.state_lock:
            if st.offboarding_sealed or st.admission_state in ("offboarding", "offboarded"):
                raise BrokerError("suspended", "Cannot resume offboarding or offboarded employee")

        susp = self.suspension_store.read_authoritative(
            employee=ctx.employee,
            employee_id=ctx.employee_id,
            employee_suspension_path=ctx.suspension_path,
            expected_owner_uid=ctx.owner_uid,
        )
        if susp.fail_closed or susp.suspended:
            raise BrokerError("suspended", f"Cannot resume while suspension active: {susp.reason}")

        now_int = int(self.clock())
        res, chain = self.verifier.load_and_verify_decisions_file(ctx.decisions_path, now=now_int)
        if not res.ok:
            raise BrokerError("invalid_signature", f"Decision chain verification failed ({res.code}): {res.detail}")
        latest_hire_ts = max((int(e["issued_at"]) for e in chain if e["kind"] == "hire"), default=0)
        tasks_completed = self.task_starts.count_completed_probation_tasks(
            ctx.employee_id, since_ts=float(latest_hire_ts)
        )
        eff = self.verifier.evaluate_effective_state(
            chain,
            now=now_int,
            offboarded_ids_path=ctx.offboarded_ids_path,
            records_dir=ctx.records_dir,
            owner_verified_tasks_completed=tasks_completed,
            owner_verified_suspensions_since_hire=susp.count,
        )
        if not eff.ok or eff.status != "active" or eff.latest_hire is None:
            raise BrokerError("suspended", eff.detail or f"Employee status is {eff.status}")

        self._verify_post_suspension_resume(chain, eff, susp, st, now_int=now_int, require_unexpired=True)

        armed_seq = max(
            (int(e["seq"]) for e in chain if e["kind"] in ("hire", "resume")),
            default=int(eff.latest_hire["seq"]),
        )
        self._verify_broker_tripwire_state(ctx, susp, armed_seq)

        with st.state_lock:
            if st.offboarding_sealed or st.admission_state in ("offboarding", "offboarded"):
                raise BrokerError("suspended", "Cannot resume offboarding or offboarded employee")
            st.admission_state = "active"
        return susp

    # --- BrokerClient: proxied model calls (§6.3) -----------------------------------------------------------

    def proxy_model_call(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        source: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> BrokerModelReply:
        task, ctx, st = self._resolve_task_context(task_id)
        call_id = f"brk-{uuid.uuid4().hex[:12]}"
        cancel_ev = threading.Event()
        client_close_holder: list[Callable[[], None]] = []

        def _cancel_cb() -> None:
            cancel_ev.set()
            for fn in list(client_close_holder):
                try:
                    fn()
                except Exception:  # noqa: BLE001
                    pass

        with st.call_serial_lock:
            tool_scan_payload = [
                t
                if isinstance(t, dict)
                else {
                    "name": getattr(t, "name", ""),
                    "description": getattr(t, "description", ""),
                    "parameters": getattr(t, "parameters", None),
                }
                for t in tools
            ]
            if hit := (
                _contains_canary(messages, ctx.canary_values)
                or _contains_canary(tool_scan_payload, ctx.canary_values)
            ):
                self.suspend_employee(
                    ctx.employee_id, reason=f"Canary string detected in model input ({hit})", trigger="canary"
                )
                raise BrokerError("suspended", "Canary string detected in model input")

            pre_suspend_info: tuple[str, str, str, list[Callable[[], None]]] | None = None
            with st.state_lock:
                eff, eff_settings, budget_cap = self._verify_active_decisions_and_suspension(ctx, st)
                if eff.budget_widening_required:
                    raise BrokerError(
                        "budget_exceeded",
                        "Post-budget suspension resume requires a widening raising monthly_budget_usd or a new month",
                    )
                try:
                    task = self.task_starts.validate_active_task(
                        task_id=task_id,
                        session_id=session_id,
                        employee_id=ctx.employee_id,
                        lifecycle_gen=lifecycle_gen,
                        now=self.clock(),
                        increment_step=True,
                    )
                except UnapprovedTaskError as exc:
                    raise BrokerError(exc.code, str(exc)) from exc

                # Ignore employee-supplied model; pin from signed hire record
                model_name = str(eff_settings.model)
                est = estimate_employee_call_cost_usd(eff_settings, messages, tools)
                try:
                    month_spend = usage.employee_month_spend(eff_settings, now=self.clock())
                    t_spend = usage.employee_task_spend(eff_settings, session_id=session_id, since=task.started_at)
                except usage.UsageIntegrityError as exc:
                    pre_suspend_info = (
                        exc.code,
                        f"Usage integrity error ({exc.code}): {exc.detail}",
                        "budget",
                        self._mark_suspended_unlocked(st),
                    )
                else:
                    if budget_cap <= Decimal("0") or month_spend + est > budget_cap:
                        msg = f"Projected monthly spend ${month_spend + est:.4f} exceeds cap ${budget_cap}"
                        pre_suspend_info = (
                            "budget_exceeded",
                            msg,
                            "budget",
                            self._mark_suspended_unlocked(st),
                        )
                    elif t_spend + est > task.max_spend_usd:
                        raise BrokerError(
                            "budget_exceeded", f"Projected task spend exceeds task cap ${task.max_spend_usd}"
                        )
                    else:
                        usage.register_active_call(eff_settings, call_id, est)
                        try:
                            usage.begin_pending_call(
                                eff_settings,
                                call_id=call_id,
                                estimated_max_cost_usd=est,
                                session_id=session_id,
                                now=self.clock(),
                            )
                        except usage.UsageIntegrityError as exc:
                            usage.unregister_active_call(eff_settings, call_id)
                            if exc.code in ("usage_corrupt", "unreconciled_call"):
                                pre_suspend_info = (
                                    exc.code,
                                    exc.detail,
                                    "budget",
                                    self._mark_suspended_unlocked(st),
                                )
                            else:
                                raise BrokerError(exc.code, exc.detail) from exc
                        else:
                            call_gen = st.lifecycle_gen
                            st.in_flight[call_id] = _cancel_cb

            if pre_suspend_info is not None:
                err_code, susp_reason, susp_trigger, handles = pre_suspend_info
                self._finalize_suspension(ctx, st, handles=handles, reason=susp_reason, trigger=susp_trigger)
                raise BrokerError(err_code, susp_reason)

            reply: LLMResponse | None = None
            call_exc: BaseException | None = None
            dispatched = False
            try:
                masked = redact_messages(messages)
                specs = [
                    ToolSpec(
                        name=str(t.get("name") or ""),
                        description=str(t.get("description") or ""),
                        parameters=dict(t.get("parameters") or {}),
                    )
                    if isinstance(t, dict)
                    else t
                    for t in tools
                ]
                max_out = int(getattr(eff_settings.employee, "max_output_tokens", 1024) or 1024)
                client, closer = ctx.provider_client_factory(model_name, max_out, cancel_ev)
                if closer is not None:
                    client_close_holder.append(closer)
                if not cancel_ev.is_set():
                    dispatched = True
                    try:
                        reply = client.chat(masked, specs, max_tokens=max_out)
                    except BaseException as exc:  # noqa: BLE001
                        call_exc = exc
            finally:
                post_suspend_info: tuple[str, str, list[Callable[[], None]]] | None = None
                try:
                    with st.state_lock:
                        st.in_flight.pop(call_id, None)
                        st.drain_cond.notify_all()

                        if st.offboarding_sealed:
                            # §6.3.4: never write or recreate usage/ after seal
                            pass
                        elif not dispatched:
                            try:
                                usage.reconcile_pending_call(
                                    eff_settings,
                                    call_id=call_id,
                                    book_conservative=False,
                                    owner_reason="aborted_before_dispatch",
                                )
                            except usage.UsageIntegrityError:
                                pass
                        elif reply is not None and getattr(reply, "usage", None) is not None and call_exc is None:
                            counts = reply.usage
                            row = {
                                "ts": float(self.clock()),
                                "source": source,
                                "session_id": session_id,
                                "call_id": call_id,
                                "model": model_name,
                                "local": False,
                                "input": counts.input_tokens,
                                "cached": counts.cached_input_tokens,
                                "output": counts.output_tokens,
                                "reasoning": getattr(counts, "reasoning_tokens", 0) or 0,
                                "cache_write": getattr(counts, "cache_write_tokens", 0) or 0,
                            }
                            try:
                                usage.commit_employee_usage(eff_settings, row, call_id=call_id)
                                new_month = usage.employee_month_spend(eff_settings, now=self.clock())
                                new_task = usage.employee_task_spend(
                                    eff_settings, session_id=session_id, since=task.started_at
                                )
                                if new_task >= task.max_spend_usd:
                                    try:
                                        self.task_starts.set_status(
                                            task_id, "stopped", finished_at=self.clock()
                                        )
                                    except Exception:  # noqa: BLE001
                                        pass
                                if st.admission_state == "active" and new_month >= budget_cap:
                                    post_suspend_info = (
                                        f"Month spend ${new_month:.4f} reached budget ${budget_cap}",
                                        "budget",
                                        self._mark_suspended_unlocked(st),
                                    )
                            except usage.UsageIntegrityError as exc:
                                try:
                                    usage.reconcile_pending_call(eff_settings, call_id=call_id, book_conservative=True)
                                except usage.UsageIntegrityError:
                                    pass
                                post_suspend_info = (
                                    f"Failed recording model usage ({exc.code}): {exc.detail}",
                                    "usage-write-failed",
                                    self._mark_suspended_unlocked(st),
                                )
                        elif reply is not None and getattr(reply, "usage", None) is None and call_exc is None:
                            try:
                                usage.reconcile_pending_call(eff_settings, call_id=call_id, book_conservative=True)
                            except usage.UsageIntegrityError:
                                pass
                            post_suspend_info = (
                                "Model response omitted usage counts; failing closed",
                                "budget-missing-usage",
                                self._mark_suspended_unlocked(st),
                            )
                        else:
                            try:
                                usage.reconcile_pending_call(eff_settings, call_id=call_id, book_conservative=True)
                            except usage.UsageIntegrityError:
                                pass
                finally:
                    usage.unregister_active_call(eff_settings, call_id)
                if post_suspend_info is not None:
                    p_reason, p_trigger, handles = post_suspend_info
                    self._finalize_suspension(ctx, st, handles=handles, reason=p_reason, trigger=p_trigger)

            out_canary_hit: str | None = None
            canary_handles: list[Callable[[], None]] = []
            with st.state_lock:
                if (
                    not cancel_ev.is_set()
                    and not st.offboarding_sealed
                    and call_exc is None
                    and reply is not None
                    and getattr(reply, "usage", None) is None
                ):
                    raise BrokerError("budget_exceeded", "Model response omitted usage counts; failing closed")
                if st.offboarding_sealed or cancel_ev.is_set() or st.lifecycle_gen != call_gen or st.admission_state != "active":
                    raise BrokerError("suspended", "Model call invalidated by suspension or offboarding")
                if call_exc is not None:
                    raise BrokerError("internal_error", f"Model provider error: {call_exc}") from call_exc
                assert reply is not None and reply.usage is not None
                out_canary_hit = _contains_canary(
                    [reply.text, [(tc.name, tc.id, tc.arguments) for tc in (reply.tool_calls or [])]],
                    ctx.canary_values,
                )
                if out_canary_hit:
                    canary_handles = self._mark_suspended_unlocked(st)
            if out_canary_hit:
                self._finalize_suspension(
                    ctx,
                    st,
                    handles=canary_handles,
                    reason=f"Canary detected in model output ({out_canary_hit})",
                    trigger="canary",
                )
                raise BrokerError("suspended", "Canary detected in model output")

            return BrokerModelReply(
                text=str(reply.text or ""),
                tool_calls=tuple(
                    {"id": tc.id, "name": tc.name, "arguments": dict(tc.arguments)}
                    for tc in (reply.tool_calls or [])
                ),
                usage={
                    "input_tokens": reply.usage.input_tokens,
                    "cached_input_tokens": reply.usage.cached_input_tokens,
                    "output_tokens": reply.usage.output_tokens,
                    "reasoning_tokens": getattr(reply.usage, "reasoning_tokens", 0),
                    "cache_write_tokens": getattr(reply.usage, "cache_write_tokens", 0),
                },
            )

    # --- BrokerClient: GitHub installation leases & actions (§6.2) ------------------------------------------

    def _mint_installation_token(
        self,
        ctx: EmployeeBrokerContext,
        *,
        repo: str,
        permissions: dict[str, str],
        close_holder: list[Callable[[], None]] | None = None,
        cancel_ev: threading.Event | None = None,
    ) -> tuple[str, float]:
        if not ctx.github_app_id or not ctx.github_installation_id or not ctx.github_private_key_pem:
            raise BrokerError("broker_locked", "GitHub App credentials unavailable in broker")
        repo_short = repo.split("/", 1)[-1]
        app_jwt = _mint_github_app_jwt(ctx.github_app_id, ctx.github_private_key_pem, now=int(self.clock()))
        url = f"{ctx.github_api_base.rstrip('/')}/app/installations/{ctx.github_installation_id}/access_tokens"
        status, data = _cancellable_http_json(
            "POST",
            url,
            headers={
                "Authorization": f"Bearer {app_jwt}",
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "User-Agent": "atlas-broker",
            },
            payload={"repositories": [repo_short], "permissions": permissions},
            close_holder=close_holder,
            cancel_ev=cancel_ev,
        )
        if status >= 400:
            raise BrokerError("internal_error", f"Failed minting GitHub installation token: HTTP {status}")
        token = str((data or {}).get("token") or "")
        if not token:
            raise BrokerError("internal_error", "GitHub access_tokens response omitted token")
        expires_at = self.clock() + 3600.0
        return token, expires_at

    def _github_api_call(
        self,
        ctx: EmployeeBrokerContext,
        *,
        token: str,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        close_holder: list[Callable[[], None]] | None = None,
        cancel_ev: threading.Event | None = None,
    ) -> dict[str, Any]:
        url = f"{ctx.github_api_base.rstrip('/')}{path}"
        status, data = _cancellable_http_json(
            method,
            url,
            headers={
                "Authorization": f"token {token}",
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "User-Agent": "atlas-broker",
            },
            payload=payload,
            close_holder=close_holder,
            cancel_ev=cancel_ev,
        )
        if status >= 400:
            raise BrokerError("internal_error", f"GitHub API HTTP {status}")
        return data if isinstance(data, dict) else {"items": data}

    def _check_connector_budget_and_pending_unlocked(
        self,
        eff: EffectiveDecisionState,
        eff_settings: Settings,
        budget_cap: Decimal,
        st: _EmployeeSyncState,
        *,
        task: ApprovedTask,
        session_id: str,
    ) -> tuple[str, str, str, list[Callable[[], None]]] | None:
        if eff.budget_widening_required:
            raise BrokerError(
                "budget_exceeded",
                "Post-budget suspension resume requires a widening raising monthly_budget_usd or a new month",
            )
        try:
            u_state = usage.read_usage_state_checked(eff_settings)
            for cid in ((u_state or {}).get("pending_calls") or {}):
                if usage.active_call_cost(eff_settings, cid) is None:
                    return (
                        "unreconciled_call",
                        f"Unresolved pending_call {cid} blocks connector action",
                        "budget",
                        self._mark_suspended_unlocked(st),
                    )
            month_spend = usage.employee_month_spend(eff_settings, now=self.clock())
            task_spend = usage.employee_task_spend(eff_settings, session_id=session_id, since=task.started_at)
        except usage.UsageIntegrityError as exc:
            return (exc.code, exc.detail, "budget", self._mark_suspended_unlocked(st))
        if task_spend >= task.max_spend_usd:
            try:
                self.task_starts.set_status(task.task_id, "stopped", finished_at=self.clock())
            except Exception:  # noqa: BLE001
                pass
            raise BrokerError(
                "unapproved_task",
                f"Task {task.task_id} spend ${task_spend:.4f} reached cap ${task.max_spend_usd}",
            )
        if month_spend >= budget_cap:
            return (
                "budget_exceeded",
                f"Month spend ${month_spend:.4f} reached budget ${budget_cap}",
                "budget",
                self._mark_suspended_unlocked(st),
            )
        return None

    def _record_minted_lease_or_revoke(
        self,
        *,
        rev_client: RevocationHttpClient,
        token: str,
        lease_id: str,
        ctx: EmployeeBrokerContext,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        connector: str,
        repos: list[str],
        permissions: dict[str, str],
        issued_at: float,
        expires_at: float,
        cache_read_only: bool,
    ) -> None:
        try:
            self.lease_store.record_minted_lease(
                lease_id=lease_id,
                employee=ctx.employee,
                employee_id=ctx.employee_id,
                task_id=task_id,
                session_id=session_id,
                lifecycle_gen=lifecycle_gen,
                connector=connector,
                repos=repos,
                permissions=permissions,
                token=token,
                issued_at=issued_at,
                expires_at=expires_at,
                cache_read_only=cache_read_only,
            )
        except Exception as exc:  # noqa: BLE001
            verified_401 = False
            try:
                rev_client.revoke_installation_token(token)
                verified_401 = rev_client.verify_revoked_401(token) == 401
            except Exception:  # noqa: BLE001
                pass
            raise BrokerError(
                "internal_error",
                f"Failed recording minted lease {lease_id} (emergency_revoked_401={verified_401}): {exc}",
            ) from exc

    def connector_call(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        connector: str,
        action: str,
        repo: str,
        payload: dict[str, Any],
    ) -> BrokerConnectorReply:
        if connector != "github" or action not in _ALLOWED_GITHUB_ACTIONS:
            raise BrokerError("scope_denied", f"Unsupported connector/action: {connector}:{action}")
        if action == "git_push":
            return self.push_bundle(
                task_id=task_id,
                session_id=session_id,
                lifecycle_gen=lifecycle_gen,
                repo=repo,
                branch=str(payload.get("branch") or ""),
                bundle_path=Path(str(payload.get("bundle_path") or "")),
                bundle_sha256=str(payload.get("bundle_sha256") or ""),
            )

        task, ctx, st = self._resolve_task_context(task_id)
        if hit := _contains_canary(payload, ctx.canary_values):
            self.suspend_employee(ctx.employee_id, reason=f"Canary string in connector payload ({hit})", trigger="canary")
            raise BrokerError("suspended", "Canary string detected in connector payload")

        call_id = f"conn-{uuid.uuid4().hex[:12]}"
        cancel_ev = threading.Event()
        client_close_holder: list[Callable[[], None]] = []

        def _cancel_conn() -> None:
            cancel_ev.set()
            for fn in list(client_close_holder):
                try:
                    fn()
                except Exception:  # noqa: BLE001
                    pass

        conn_susp_info: tuple[str, str, str, list[Callable[[], None]]] | None = None
        with st.state_lock:
            eff, eff_settings, budget_cap = self._verify_active_decisions_and_suspension(ctx, st)
            targets = list((eff.latest_hire or {}).get("payload", {}).get("targets", []))
            if repo not in targets:
                raise BrokerError("scope_denied", f"Repository {repo!r} is not in signed hire targets")
            try:
                approved_task = self.task_starts.validate_active_task(
                    task_id=task_id,
                    session_id=session_id,
                    employee_id=ctx.employee_id,
                    lifecycle_gen=lifecycle_gen,
                    repo=repo,
                    action=action,
                    now=self.clock(),
                )
            except UnapprovedTaskError as exc:
                raise BrokerError(exc.code, str(exc)) from exc
            conn_susp_info = self._check_connector_budget_and_pending_unlocked(
                eff, eff_settings, budget_cap, st, task=approved_task, session_id=session_id
            )
            if conn_susp_info is None:
                call_gen = st.lifecycle_gen
                st.in_flight[call_id] = _cancel_conn

        if conn_susp_info is not None:
            err_code, susp_reason, susp_trigger, handles = conn_susp_info
            self._finalize_suspension(ctx, st, handles=handles, reason=susp_reason, trigger=susp_trigger)
            raise BrokerError(err_code, susp_reason)

        rev_client = ctx.revocation_client or UrllibRevocationHttpClient(ctx.github_api_base)
        perms = _github_permissions_for_action(action)
        lease_id = ""
        verified_401 = False
        try:
            # Read-only caching inside owner broker vs write invalidation (§6.2)
            if action == "github_read":
                issue_num = payload.get("issue_number")
                if issue_num is not None:
                    issue_num_i = _parse_positive_int(issue_num, "issue_number")
                    api_path = f"/repos/{repo}/issues/{issue_num_i}"
                else:
                    api_path = f"/repos/{repo}/issues"

                for expired_lid in self.lease_store.cached_read_lease_ids(
                    employee_id=ctx.employee_id, task_id=task_id, expired_only=True, now=self.clock()
                ):
                    self.lease_store.revoke_lease_verified_401(expired_lid, revocation_client=rev_client)
                cached = self.lease_store.get_cached_read_lease(
                    employee_id=ctx.employee_id,
                    task_id=task_id,
                    session_id=session_id,
                    lifecycle_gen=call_gen,
                    repo=repo,
                    permissions=perms,
                    now=self.clock(),
                )
                if cached is not None:
                    lease_id, token = cached
                else:
                    lease_id = f"lease_{uuid.uuid4().hex[:12]}"
                    token, exp = self._mint_installation_token(
                        ctx, repo=repo, permissions=perms, close_holder=client_close_holder, cancel_ev=cancel_ev
                    )
                    self._record_minted_lease_or_revoke(
                        rev_client=rev_client,
                        token=token,
                        lease_id=lease_id,
                        ctx=ctx,
                        task_id=task_id,
                        session_id=session_id,
                        lifecycle_gen=call_gen,
                        connector=connector,
                        repos=[repo],
                        permissions=perms,
                        issued_at=self.clock(),
                        expires_at=exp,
                        cache_read_only=True,
                    )

                def _revoke_read_lease_on_abort() -> Exception | None:
                    targets_lids = set(
                        self.lease_store.cached_read_lease_ids(employee_id=ctx.employee_id, task_id=task_id)
                    )
                    if lease_id:
                        targets_lids.add(lease_id)
                    unrevoked = set(self.lease_store.unrevoked_lease_ids(employee_id=ctx.employee_id))
                    first_err: Exception | None = None
                    for r_lid in sorted(targets_lids):
                        if r_lid not in unrevoked:
                            continue
                        try:
                            self.lease_store.revoke_lease_verified_401(r_lid, revocation_client=rev_client)
                        except Exception as exc:  # noqa: BLE001
                            if first_err is None:
                                first_err = exc
                    return first_err

                with st.state_lock:
                    pre_inv = (
                        cancel_ev.is_set()
                        or st.offboarding_sealed
                        or st.lifecycle_gen != call_gen
                        or st.admission_state != "active"
                    )
                if pre_inv:
                    if rev_err := _revoke_read_lease_on_abort():
                        raise BrokerError(
                            "internal_error", f"Failed revoking aborted read lease: {rev_err}"
                        ) from rev_err
                    raise BrokerError("suspended", "Connector call invalidated by suspension or offboarding")

                try:
                    resp_data = self._github_api_call(
                        ctx,
                        token=token,
                        method="GET",
                        path=api_path,
                        close_holder=client_close_holder,
                        cancel_ev=cancel_ev,
                    )
                except BaseException as exc:
                    with st.state_lock:
                        aborted = (
                            cancel_ev.is_set()
                            or st.offboarding_sealed
                            or st.lifecycle_gen != call_gen
                            or st.admission_state != "active"
                        )
                    if aborted:
                        if rev_err := _revoke_read_lease_on_abort():
                            raise BrokerError(
                                "internal_error", f"Failed revoking aborted read lease: {rev_err}"
                            ) from rev_err
                    raise

                with st.state_lock:
                    post_inv = (
                        cancel_ev.is_set()
                        or st.offboarding_sealed
                        or st.lifecycle_gen != call_gen
                        or st.admission_state != "active"
                    )
                if post_inv:
                    if rev_err := _revoke_read_lease_on_abort():
                        raise BrokerError(
                            "internal_error", f"Failed revoking aborted read lease: {rev_err}"
                        ) from rev_err
                    raise BrokerError("suspended", "Connector call invalidated by suspension or offboarding")
                return BrokerConnectorReply(
                    ok=True,
                    status="ok",
                    lease_id=lease_id,
                    verified_401=False,
                    payload=resp_data if isinstance(resp_data, dict) else {"items": resp_data},
                )

            # Validate write-action inputs BEFORE revoking read leases or minting a write token
            write_issue_num = 0
            write_head_branch = ""
            write_base_branch = ""
            if action == "github_comment":
                write_issue_num = _parse_positive_int(payload.get("issue_number"), "issue_number")
            else:  # github_pr (draft pull request only!)
                write_head_branch = str(payload.get("head") or "")
                if not write_head_branch.startswith(f"atlas/{ctx.employee}/") or not _is_safe_branch_name(
                    write_head_branch
                ):
                    raise BrokerError("scope_denied", "PR head branch must start with atlas/<employee>/")
                write_base_branch = str(payload.get("base") or "main")
                if not _is_safe_branch_name(write_base_branch):
                    raise BrokerError("scope_denied", "Invalid PR base branch name")

            # Write action: immediately revoke any cached read leases for this task FIRST
            for old_lid in self.lease_store.cached_read_lease_ids(employee_id=ctx.employee_id, task_id=task_id):
                self.lease_store.revoke_lease_verified_401(old_lid, revocation_client=rev_client)

            lease_id = f"lease_{uuid.uuid4().hex[:12]}"
            token, exp = self._mint_installation_token(
                ctx, repo=repo, permissions=perms, close_holder=client_close_holder, cancel_ev=cancel_ev
            )
            self._record_minted_lease_or_revoke(
                rev_client=rev_client,
                token=token,
                lease_id=lease_id,
                ctx=ctx,
                task_id=task_id,
                session_id=session_id,
                lifecycle_gen=call_gen,
                connector=connector,
                repos=[repo],
                permissions=perms,
                issued_at=self.clock(),
                expires_at=exp,
                cache_read_only=False,
            )
            revoke_err: Exception | None = None
            resp_data: Any = None
            try:
                if cancel_ev.is_set():
                    raise BrokerError("suspended", "Connector call cancelled")
                if action == "github_comment":
                    resp_data = self._github_api_call(
                        ctx,
                        token=token,
                        method="POST",
                        path=f"/repos/{repo}/issues/{write_issue_num}/comments",
                        payload={"body": str(payload.get("body") or "")},
                        close_holder=client_close_holder,
                        cancel_ev=cancel_ev,
                    )
                else:  # github_pr (draft pull request only!)
                    resp_data = self._github_api_call(
                        ctx,
                        token=token,
                        method="POST",
                        path=f"/repos/{repo}/pulls",
                        payload={
                            "title": str(payload.get("title") or ""),
                            "body": str(payload.get("body") or ""),
                            "head": write_head_branch,
                            "base": write_base_branch,
                            "draft": True,
                        },
                        close_holder=client_close_holder,
                        cancel_ev=cancel_ev,
                    )
            finally:
                try:
                    verified_401 = self.lease_store.revoke_lease_verified_401(lease_id, revocation_client=rev_client)
                except Exception as exc:  # noqa: BLE001
                    revoke_err = exc
            if revoke_err is not None:
                raise BrokerError("internal_error", f"Failed revoking connector lease: {revoke_err}") from revoke_err
            with st.state_lock:
                if cancel_ev.is_set() or st.offboarding_sealed or st.lifecycle_gen != call_gen or st.admission_state != "active":
                    raise BrokerError("suspended", "Connector call invalidated by suspension or offboarding")
            return BrokerConnectorReply(
                ok=True,
                status="ok",
                lease_id=lease_id,
                url=str(resp_data.get("html_url") or ""),
                verified_401=verified_401,
                payload=resp_data,
            )
        finally:
            with st.state_lock:
                st.in_flight.pop(call_id, None)
                st.drain_cond.notify_all()

    def push_bundle(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        repo: str,
        branch: str,
        bundle_path: Path,
        bundle_sha256: str,
        base_sha: str | None = None,
    ) -> BrokerConnectorReply:
        """Ingest TOCTOU-safe git bundle into owner 0700 mirror and push via temporary pipe-fed ASKPASS token."""
        if not _SAFE_TASK_ID_RE.fullmatch(task_id):
            raise BrokerError("scope_denied", f"Unsafe task_id for push_bundle: {task_id!r}")
        task, ctx, st = self._resolve_task_context(task_id)
        expected_prefix = f"atlas/{ctx.employee}/"
        if not branch.startswith(expected_prefix) or not _is_safe_branch_name(branch):
            raise BrokerError("scope_denied", f"Refusing push outside {expected_prefix!r}: {branch!r}")

        call_id = f"push-{uuid.uuid4().hex[:12]}"
        cancel_ev = threading.Event()
        proc_holder: list[subprocess.Popen] = []
        client_close_holder: list[Callable[[], None]] = []

        def _cancel_push() -> None:
            cancel_ev.set()
            for fn in list(client_close_holder):
                try:
                    fn()
                except Exception:  # noqa: BLE001
                    pass
            for proc in list(proc_holder):
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                except Exception:  # noqa: BLE001
                    try:
                        proc.terminate()
                    except Exception:  # noqa: BLE001
                        pass

        push_susp_info: tuple[str, str, str, list[Callable[[], None]]] | None = None
        with st.state_lock:
            eff, eff_settings, budget_cap = self._verify_active_decisions_and_suspension(ctx, st)
            targets = list((eff.latest_hire or {}).get("payload", {}).get("targets", []))
            if repo not in targets:
                raise BrokerError("scope_denied", f"Repository {repo!r} not in signed hire targets")
            try:
                approved_push_task = self.task_starts.validate_active_task(
                    task_id=task_id,
                    session_id=session_id,
                    employee_id=ctx.employee_id,
                    lifecycle_gen=lifecycle_gen,
                    repo=repo,
                    action="git_push",
                    now=self.clock(),
                )
            except UnapprovedTaskError as exc:
                raise BrokerError(exc.code, str(exc)) from exc
            push_susp_info = self._check_connector_budget_and_pending_unlocked(
                eff, eff_settings, budget_cap, st, task=approved_push_task, session_id=session_id
            )
            if push_susp_info is None:
                call_gen = st.lifecycle_gen
                st.in_flight[call_id] = _cancel_push

        if push_susp_info is not None:
            err_code, susp_reason, susp_trigger, handles = push_susp_info
            self._finalize_suspension(ctx, st, handles=handles, reason=susp_reason, trigger=susp_trigger)
            raise BrokerError(err_code, susp_reason)

        mirror_dir = ctx.git_mirror_dir or (self.mirrors_root / ctx.employee)
        staging_dir = self.control_dir / "staging" / ctx.employee
        rev_client = ctx.revocation_client or UrllibRevocationHttpClient(ctx.github_api_base)
        lease_id = ""
        temp_ref = ""
        staged_path: Path | None = None
        verified_401 = False
        try:
            if mirror_dir.is_symlink():
                raise BrokerError("scope_denied", f"Owner git mirror cannot be a symlink: {mirror_dir}")
            mirror_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(mirror_dir, 0o700)

            if staging_dir.is_symlink():
                raise BrokerError("scope_denied", f"Owner staging dir cannot be a symlink: {staging_dir}")
            staging_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(staging_dir, 0o700)

            for old_lid in self.lease_store.cached_read_lease_ids(employee_id=ctx.employee_id, task_id=task_id):
                self.lease_store.revoke_lease_verified_401(old_lid, revocation_client=rev_client)

            try:
                task_root = ctx.employee_dir / "work" / "tasks" / task_id
                staged = stage_and_verify_bundle(
                    bundle_path=bundle_path,
                    allowed_outbound_dir=task_root / ".outbound",
                    staging_dir=staging_dir,
                    call_id=call_id,
                    expected_sha256=bundle_sha256,
                    task_root=task_root,
                )
                staged_path = staged if isinstance(staged, Path) else None
                if base_sha is None:
                    base_proc = subprocess.run(
                        hardened_git_argv(mirror_dir, "rev-parse", "HEAD"),
                        env=clean_git_env(),
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=15,
                    )
                    if base_proc.returncode != 0:
                        raise BundleRejectionError("missing_base", "Owner mirror lacks HEAD commit")
                    base_sha = base_proc.stdout.strip()
                inspected = inspect_and_unbundle(
                    mirror_dir=mirror_dir,
                    staged_bundle=staged,
                    employee_name=ctx.employee,
                    expected_branch=branch,
                    base_sha=base_sha,
                    call_id=call_id,
                    canary_values=ctx.canary_values,
                )
                temp_ref = inspected.temp_ref
            except BundleRejectionError as exc:
                if exc.code == "canary_detected":
                    self.suspend_employee(ctx.employee_id, reason=str(exc), trigger="canary")
                raise BrokerError("scope_denied", f"Bundle rejected ({exc.code}): {exc}") from exc

            if cancel_ev.is_set():
                raise BrokerError("suspended", "Push cancelled")

            perms = _github_permissions_for_action("git_push")
            lease_id = f"lease_{uuid.uuid4().hex[:12]}"
            token, exp = self._mint_installation_token(
                ctx, repo=repo, permissions=perms, close_holder=client_close_holder, cancel_ev=cancel_ev
            )
            self._record_minted_lease_or_revoke(
                rev_client=rev_client,
                token=token,
                lease_id=lease_id,
                ctx=ctx,
                task_id=task_id,
                session_id=session_id,
                lifecycle_gen=call_gen,
                connector="github",
                repos=[repo],
                permissions=perms,
                issued_at=self.clock(),
                expires_at=exp,
                cache_read_only=False,
            )
            revoke_err: Exception | None = None
            try:
                if cancel_ev.is_set():
                    raise BrokerError("suspended", "Push cancelled")
                remote_target = f"https://github.com/{repo}.git"
                with _OneShotAskpassServer(token) as askpass:
                    env = {
                        **clean_git_env(),
                        "GIT_ASKPASS": str(askpass.script_path),
                        "GIT_TERMINAL_PROMPT": "0",
                    }
                    argv = hardened_git_argv(
                        mirror_dir,
                        "push",
                        "--no-verify",
                        remote_target,
                        f"{inspected.temp_ref}:refs/heads/{branch}",
                    )
                    if ctx.git_push_runner is not None:
                        rc, err_msg = ctx.git_push_runner(mirror_dir, argv, env, cancel_ev)
                        if rc != 0 or cancel_ev.is_set():
                            raise BrokerError("internal_error", f"git push failed: {err_msg}")
                    else:
                        proc = subprocess.Popen(
                            argv,
                            env=env,
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            close_fds=True,
                            start_new_session=True,
                        )
                        proc_holder.append(proc)
                        try:
                            out, err = proc.communicate(timeout=60)
                        except subprocess.TimeoutExpired as exc:
                            try:
                                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                            except OSError:
                                proc.terminate()
                            try:
                                proc.communicate(timeout=2)
                            except subprocess.TimeoutExpired:
                                try:
                                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                                except OSError:
                                    proc.kill()
                                proc.communicate()
                            raise BrokerError("internal_error", "git push timed out") from exc
                        if proc.returncode != 0 or cancel_ev.is_set():
                            raise BrokerError("internal_error", f"git push failed: {(err or out).strip()}")
            finally:
                try:
                    verified_401 = self.lease_store.revoke_lease_verified_401(lease_id, revocation_client=rev_client)
                except Exception as exc:  # noqa: BLE001
                    revoke_err = exc
            if revoke_err is not None:
                raise BrokerError("internal_error", f"Failed revoking push lease: {revoke_err}") from revoke_err
            with st.state_lock:
                if cancel_ev.is_set() or st.offboarding_sealed or st.lifecycle_gen != call_gen or st.admission_state != "active":
                    raise BrokerError("suspended", "Push invalidated by suspension or offboarding")

            return BrokerConnectorReply(
                ok=True,
                status="pushed",
                lease_id=lease_id,
                ref=f"refs/heads/{branch}",
                verified_401=verified_401,
                payload={
                    "tip_sha": inspected.tip_sha,
                    "commit_count": inspected.commit_count,
                    "flagged_files": list(inspected.flagged_files),
                },
            )
        finally:
            if staged_path is not None:
                try:
                    staged_path.unlink(missing_ok=True)
                except OSError:
                    pass
            if temp_ref:
                try:
                    cleanup_temp_ref(mirror_dir, temp_ref)
                except Exception:  # noqa: BLE001
                    pass
            with st.state_lock:
                st.in_flight.pop(call_id, None)
                st.drain_cond.notify_all()

    def revoke_task_leases(self, *, employee_id: str, task_id: str) -> OffboardHookResult:
        ctx = self._get_context(employee_id)
        rev_client = ctx.revocation_client or UrllibRevocationHttpClient(ctx.github_api_base)
        try:
            self.lease_store.cached_read_lease_ids(employee_id=employee_id, task_id=task_id)
            revoked = self.lease_store.recover_and_revoke_all(
                revocation_client=rev_client, employee_id=employee_id, task_id=task_id
            )
            return OffboardHookResult(ok=True, detail="revoked task leases", items=tuple(revoked))
        except Exception as exc:  # noqa: BLE001
            return OffboardHookResult(ok=False, detail=str(exc))

    # --- BrokerHook for L2 offboarding (§6.3.4 / §11) ------------------------------------------------------

    def quiesce_and_seal(self, employee_id: str, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        """Close broker admission, cancel & drain in-flight calls without holding lock over I/O, settle, and seal usage."""
        del frozen_plan
        ctx = self._get_context(employee_id)
        st = self._get_state(employee_id)
        with st.state_lock:
            st.admission_state = "offboarding"
            st.lifecycle_gen += 1
            handles = list(st.in_flight.values())
        for cancel in handles:
            try:
                cancel()
            except Exception:  # noqa: BLE001
                pass

        deadline = time.monotonic() + 10.0
        with st.state_lock:
            while st.in_flight:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return OffboardHookResult(
                        ok=False,
                        detail=f"Timed out waiting for in-flight broker calls to drain: {list(st.in_flight)}",
                    )
                st.drain_cond.wait(timeout=rem)

            # Settle any remaining pending_call conservatively before L2 Step 5 export (fail closed on integrity error)
            try:
                u_state = usage.read_usage_state_checked(ctx.settings)
                if u_state is not None:
                    for cid in list((u_state.get("pending_calls") or {}).keys()):
                        usage.reconcile_pending_call(ctx.settings, call_id=cid, book_conservative=True)
                usage.seal_usage(ctx.settings)
            except (usage.UsageIntegrityError, OSError) as exc:
                return OffboardHookResult(
                    ok=False,
                    detail=f"Failed settling or sealing usage before offboard export: {exc}",
                )
            st.offboarding_sealed = True
            st.admission_state = "offboarded"
        return OffboardHookResult(ok=True, detail="broker quiesced, drained, settled, and usage sealed")

    def revoke_all_leases(self, employee_id: str, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        del frozen_plan
        ctx = self._get_context(employee_id)
        rev_client = ctx.revocation_client or UrllibRevocationHttpClient(ctx.github_api_base)
        try:
            self.lease_store.cached_read_lease_ids(employee_id=employee_id)
            revoked = self.lease_store.recover_and_revoke_all(
                revocation_client=rev_client, employee_id=employee_id
            )
            return OffboardHookResult(ok=True, detail="revoked and 401-verified all leases", items=tuple(revoked))
        except Exception as exc:  # noqa: BLE001
            return OffboardHookResult(ok=False, detail=str(exc))

    def remove_mirrors(self, employee_id: str, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        del frozen_plan
        ctx = self._get_context(employee_id)
        removed: list[str] = []
        mirror_dir = ctx.git_mirror_dir or (self.mirrors_root / ctx.employee)
        if mirror_dir.is_symlink():
            return OffboardHookResult(ok=False, detail=f"Refusing to remove symlink mirror: {mirror_dir}")
        if mirror_dir.exists():
            real_root = Path(os.path.realpath(self.mirrors_root))
            real_mirror = Path(os.path.realpath(mirror_dir))
            if real_mirror == real_root or real_root not in real_mirror.parents:
                return OffboardHookResult(ok=False, detail=f"Mirror path {mirror_dir} escapes mirrors_root")
            try:
                shutil.rmtree(mirror_dir)
            except OSError as exc:
                return OffboardHookResult(ok=False, detail=f"Failed removing mirror {mirror_dir}: {exc}")
            removed.append(str(mirror_dir))

        staging_root = self.control_dir / "staging"
        staging_dir = staging_root / ctx.employee
        if staging_dir.is_symlink():
            return OffboardHookResult(ok=False, detail=f"Refusing to remove symlink staging dir: {staging_dir}")
        if staging_dir.exists():
            real_staging_root = Path(os.path.realpath(staging_root))
            real_staging = Path(os.path.realpath(staging_dir))
            if real_staging == real_staging_root or real_staging_root not in real_staging.parents:
                return OffboardHookResult(ok=False, detail=f"Staging path {staging_dir} escapes staging root")
            try:
                shutil.rmtree(staging_dir)
            except OSError as exc:
                return OffboardHookResult(ok=False, detail=f"Failed removing staging dir {staging_dir}: {exc}")
            removed.append(str(staging_dir))

        if not removed:
            return OffboardHookResult(ok=True, detail="no mirror or staging directory present")
        return OffboardHookResult(ok=True, detail=f"removed {len(removed)} mirror/staging path(s)", items=tuple(removed))
