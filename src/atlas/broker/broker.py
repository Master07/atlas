"""Owner key broker: task-bound model proxy, GitHub App connector/push, and BrokerHook (A2 §§6, 7.3, 13)."""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from .. import usage
from ..config import ModelPrice, Settings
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
from ..employees.registry import EmployeeSuspensionStore, SignedSuspensionRecord
from ..employees.signing import DecisionVerifier, EffectiveDecisionState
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

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_ALLOWED_GITHUB_ACTIONS = frozenset({"github_read", "github_comment", "github_pr", "git_push"})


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


@dataclass
class _EmployeeSyncState:
    state_lock: threading.Lock = field(default_factory=threading.Lock)
    drain_cond: threading.Condition = field(init=False)
    call_serial_lock: threading.Lock = field(default_factory=threading.Lock)
    admission_state: str = "active"  # "active" | "suspended" | "offboarding" | "offboarded"
    lifecycle_gen: int = 1
    offboarding_sealed: bool = False
    in_flight: dict[str, Callable[[], None]] = field(default_factory=dict)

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


def _effective_settings_from_hire(base: Settings, hire_env: dict[str, Any]) -> Settings:
    """Bind model and decimal ModelPrice strictly from signed hire decision (never employee payload)."""
    payload = hire_env["payload"]
    prices = payload["model_price_usd"]
    signed_price = ModelPrice(
        input=float(Decimal(prices["input"])),
        cached_input=float(Decimal(prices["cached_input"])),
        output=float(Decimal(prices["output"])),
        cache_write=float(Decimal(prices["cache_write"])),
    )
    signed_budget = float(Decimal(payload["monthly_budget_usd"]))
    return base.model_copy(
        update={
            "model": str(payload["model"]),
            "lifecycle": base.lifecycle.model_copy(
                update={"monthly_budget_usd": signed_budget, "budget_auto_rearm": False}
            ),
            "employee": base.employee.model_copy(
                update={
                    "model_price_usd": signed_price,
                }
            ),
        }
    )


class _OneShotAskpassServer:
    """Serve an installation token once over a private `0600` AF_UNIX socket (never disk/argv/env)."""

    def __init__(self, token: str) -> None:
        self.token = token
        self._dir = Path(tempfile.mkdtemp(prefix="atlas-ask-", dir="/tmp"))
        os.chmod(self._dir, 0o700)
        self.sock_path = self._dir / "ask.sock"
        self.script_path = self._dir / "askpass.py"
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(self.sock_path))
        os.chmod(self.sock_path, 0o600)
        self._sock.listen(4)
        self._sock.settimeout(0.2)
        self._stop = threading.Event()
        self.script_path.write_text(
            (
                "#!/usr/bin/env python3\n"
                "import socket, sys\n"
                "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                f"s.connect({str(self.sock_path)!r})\n"
                "data = s.recv(8192).decode('utf-8')\n"
                "s.close()\n"
                "prompt = sys.argv[1].lower() if len(sys.argv) > 1 else ''\n"
                "sys.stdout.write(('x-access-token\\n' if 'username' in prompt else data + '\\n'))\n"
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
                conn.sendall(self.token.encode("utf-8"))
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

    def _verify_active_decisions_and_suspension(
        self, ctx: EmployeeBrokerContext, st: _EmployeeSyncState
    ) -> tuple[EffectiveDecisionState, Settings]:
        now_int = int(self.clock())
        res, chain = self.verifier.load_and_verify_decisions_file(ctx.decisions_path, now=now_int)
        if not res.ok:
            raise BrokerError("invalid_signature", f"Decision chain verification failed ({res.code}): {res.detail}")
        eff = self.verifier.evaluate_effective_state(
            chain,
            now=now_int,
            offboarded_ids_path=ctx.offboarded_ids_path,
            records_dir=ctx.records_dir,
        )
        if not eff.ok or eff.status != "active" or eff.latest_hire is None:
            code = "suspended" if eff.status in ("suspended", "offboarded", "stopped") else eff.code
            raise BrokerError(code, eff.detail or f"Employee status is {eff.status}")
        if st.admission_state != "active" or st.offboarding_sealed:
            raise BrokerError("suspended", f"Broker admission state is {st.admission_state}")
        susp: SignedSuspensionRecord = self.suspension_store.read_authoritative(
            employee=ctx.employee,
            employee_id=ctx.employee_id,
            employee_suspension_path=ctx.suspension_path,
        )
        if susp.suspended:
            raise BrokerError("suspended", f"Employee is suspended: {susp.reason}")
        eff_settings = _effective_settings_from_hire(ctx.settings, eff.latest_hire)
        if not eff.monthly_budget_usd <= Decimal("0"):
            eff_settings = eff_settings.model_copy(
                update={
                    "lifecycle": eff_settings.lifecycle.model_copy(
                        update={"monthly_budget_usd": float(eff.monthly_budget_usd), "budget_auto_rearm": False}
                    )
                }
            )
        return eff, eff_settings

    def _suspend_internal_unlocked(self, ctx: EmployeeBrokerContext, st: _EmployeeSyncState, *, reason: str, trigger: str) -> None:
        st.admission_state = "suspended"
        st.lifecycle_gen += 1
        current = self.suspension_store.read_authoritative(
            employee=ctx.employee,
            employee_id=ctx.employee_id,
            employee_suspension_path=ctx.suspension_path,
        )
        next_count = current.count + (0 if current.suspended and current.trigger != "missing-or-invalid-suspension" else 1)
        self.suspension_store.write_state(
            employee=ctx.employee,
            employee_id=ctx.employee_id,
            employee_suspension_path=ctx.suspension_path,
            suspended=True,
            reason=reason,
            by="trigger",
            trigger=trigger,
            count=max(1, next_count),
            decision_seq=current.decision_seq,
        )

    def startup_reconcile_usage(self, employee_id: str) -> None:
        """Reconcile any leftover `pending_call` after broker crash before accepting `hello` (§6.4)."""
        ctx = self._get_context(employee_id)
        st = self._get_state(employee_id)
        rev_client = ctx.revocation_client or UrllibRevocationHttpClient(ctx.github_api_base)
        self.lease_store.recover_and_revoke_all(revocation_client=rev_client, employee_id=employee_id)

        with st.state_lock:
            u_state = usage._read_state_checked(ctx.settings)
            if u_state is None:
                return
            pending = dict(u_state.get("pending_calls") or {})
            if not pending:
                return
            folder = ctx.settings.state_dir / "usage"
            for cid, entry in pending.items():
                ym = str(entry.get("ym") or "")
                mfile = folder / f"{ym}.jsonl"
                found = False
                if mfile.exists():
                    rows, _cnt, _dig = usage._strict_parse_month_file(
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
                    self._suspend_internal_unlocked(
                        ctx,
                        st,
                        reason=f"Unreconciled model call {cid} from previous broker crash",
                        trigger="broker-crash-unreconciled-call",
                    )
                    return

    def suspend_employee(self, employee_id: str, *, reason: str = "Suspended by owner", trigger: str = "owner") -> list[Callable[[], None]]:
        """Non-blocking suspend: acquires ONLY `state_lock` (never `call_serial_lock`), cancels in-flight, revokes leases."""
        ctx = self._get_context(employee_id)
        st = self._get_state(employee_id)
        with st.state_lock:
            self._suspend_internal_unlocked(ctx, st, reason=reason, trigger=trigger)
            handles = list(st.in_flight.values())
        for cancel in handles:
            try:
                cancel()
            except Exception:  # noqa: BLE001
                pass
        rev_client = ctx.revocation_client or UrllibRevocationHttpClient(ctx.github_api_base)
        self.lease_store.cached_read_lease_ids(employee_id=employee_id)
        try:
            self.lease_store.recover_and_revoke_all(revocation_client=rev_client, employee_id=employee_id)
        except LeaseRecoveryError:
            pass
        return handles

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
            with st.state_lock:
                _eff, eff_settings = self._verify_active_decisions_and_suspension(ctx, st)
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
                    self._suspend_internal_unlocked(
                        ctx, st, reason=f"Usage integrity error ({exc.code}): {exc.detail}", trigger="budget"
                    )
                    raise BrokerError(exc.code, exc.detail) from exc

                budget_cap = Decimal(str(eff_settings.lifecycle.monthly_budget_usd))
                if budget_cap <= Decimal("0") or month_spend + est > budget_cap:
                    msg = f"Projected monthly spend ${month_spend + est:.4f} exceeds cap ${budget_cap}"
                    self._suspend_internal_unlocked(ctx, st, reason=msg, trigger="budget")
                    raise BrokerError("budget_exceeded", msg)
                if t_spend + est > task.max_spend_usd:
                    raise BrokerError("budget_exceeded", f"Projected task spend exceeds task cap ${task.max_spend_usd}")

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
                        self._suspend_internal_unlocked(ctx, st, reason=exc.detail, trigger="budget")
                    raise BrokerError(exc.code, exc.detail) from exc

                call_gen = st.lifecycle_gen
                st.in_flight[call_id] = _cancel_cb

            reply: LLMResponse | None = None
            call_exc: BaseException | None = None
            try:
                # Owner-side canary scan BEFORE dispatching network request
                if hit := _contains_canary(messages, ctx.canary_values):
                    self.suspend_employee(ctx.employee_id, reason=f"Canary string detected in model input ({hit})", trigger="canary")
                    raise BrokerError("suspended", "Canary string detected in model input")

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
                    try:
                        reply = client.chat(masked, specs, max_tokens=max_out)
                    except BaseException as exc:  # noqa: BLE001
                        call_exc = exc
            finally:
                try:
                    with st.state_lock:
                        st.in_flight.pop(call_id, None)
                        st.drain_cond.notify_all()

                        if st.offboarding_sealed:
                            # §6.3.4: never write or recreate usage/ after seal
                            pass
                        elif cancel_ev.is_set() or st.lifecycle_gen != call_gen or call_exc is not None:
                            if st.admission_state == "offboarding":
                                try:
                                    usage.reconcile_pending_call(eff_settings, call_id=call_id, book_conservative=True)
                                except usage.UsageIntegrityError:
                                    pass
                        elif reply is not None:
                            counts = getattr(reply, "usage", None)
                            if counts is None:
                                self._suspend_internal_unlocked(
                                    ctx,
                                    st,
                                    reason="Model response omitted usage counts; failing closed",
                                    trigger="budget-missing-usage",
                                )
                            else:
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
                                usage.commit_employee_usage(eff_settings, row, call_id=call_id)
                                new_month = usage.employee_month_spend(eff_settings, now=self.clock())
                                if new_month >= budget_cap:
                                    self._suspend_internal_unlocked(
                                        ctx,
                                        st,
                                        reason=f"Month spend ${new_month:.4f} reached budget ${budget_cap}",
                                        trigger="budget",
                                    )
                finally:
                    usage.unregister_active_call(eff_settings, call_id)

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
                if hit_out := _contains_canary([reply.text, [tc.arguments for tc in reply.tool_calls]], ctx.canary_values):
                    self._suspend_internal_unlocked(
                        ctx, st, reason=f"Canary detected in model output ({hit_out})", trigger="canary"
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
    ) -> tuple[str, float]:
        if not ctx.github_app_id or not ctx.github_installation_id or not ctx.github_private_key_pem:
            raise BrokerError("broker_locked", "GitHub App credentials unavailable in broker")
        repo_short = repo.split("/", 1)[-1]
        app_jwt = _mint_github_app_jwt(ctx.github_app_id, ctx.github_private_key_pem, now=int(self.clock()))
        body = json.dumps({"repositories": [repo_short], "permissions": permissions}).encode("utf-8")
        req = urllib.request.Request(
            url=f"{ctx.github_api_base.rstrip('/')}/app/installations/{ctx.github_installation_id}/access_tokens",
            method="POST",
            data=body,
            headers={
                "Authorization": f"Bearer {app_jwt}",
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "User-Agent": "atlas-broker",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise BrokerError("internal_error", f"Failed minting GitHub installation token: {exc}") from exc
        token = str(data.get("token") or "")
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
    ) -> dict[str, Any]:
        req = urllib.request.Request(
            url=f"{ctx.github_api_base.rstrip('/')}{path}",
            method=method,
            data=(json.dumps(payload).encode("utf-8") if payload is not None else None),
            headers={
                "Authorization": f"token {token}",
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "User-Agent": "atlas-broker",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as err:
            raise BrokerError("internal_error", f"GitHub API HTTP {err.code}") from err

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
        with st.state_lock:
            eff, eff_settings = self._verify_active_decisions_and_suspension(ctx, st)
            targets = list((eff.latest_hire or {}).get("payload", {}).get("targets", []))
            if repo not in targets:
                raise BrokerError("scope_denied", f"Repository {repo!r} is not in signed hire targets")
            try:
                self.task_starts.validate_active_task(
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
            try:
                month_spend = usage.employee_month_spend(eff_settings, now=self.clock())
            except usage.UsageIntegrityError as exc:
                self._suspend_internal_unlocked(ctx, st, reason=exc.detail, trigger="budget")
                raise BrokerError(exc.code, exc.detail) from exc
            if month_spend >= Decimal(str(eff_settings.lifecycle.monthly_budget_usd)):
                raise BrokerError("budget_exceeded", "Monthly budget exhausted")
            call_gen = st.lifecycle_gen
            st.in_flight[call_id] = cancel_ev.set

        rev_client = ctx.revocation_client or UrllibRevocationHttpClient(ctx.github_api_base)
        perms = _github_permissions_for_action(action)
        lease_id = ""
        verified_401 = False
        try:
            # Read-only caching inside owner broker vs write invalidation (§6.2)
            if action == "github_read":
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
                    token, exp = self._mint_installation_token(ctx, repo=repo, permissions=perms)
                    self.lease_store.record_minted_lease(
                        lease_id=lease_id,
                        employee=ctx.employee,
                        employee_id=ctx.employee_id,
                        task_id=task_id,
                        session_id=session_id,
                        lifecycle_gen=call_gen,
                        connector=connector,
                        repos=[repo],
                        permissions=perms,
                        token=token,
                        issued_at=self.clock(),
                        expires_at=exp,
                        cache_read_only=True,
                    )
                if cancel_ev.is_set():
                    raise BrokerError("suspended", "Connector call cancelled")
                issue_num = payload.get("issue_number")
                api_path = f"/repos/{repo}/issues/{int(issue_num)}" if issue_num else f"/repos/{repo}/issues"
                resp_data = self._github_api_call(ctx, token=token, method="GET", path=api_path)
                return BrokerConnectorReply(
                    ok=True,
                    status="ok",
                    lease_id=lease_id,
                    verified_401=False,
                    payload=resp_data if isinstance(resp_data, dict) else {"items": resp_data},
                )

            # Write action: immediately revoke any cached read leases for this task FIRST
            for old_lid in self.lease_store.cached_read_lease_ids(employee_id=ctx.employee_id, task_id=task_id):
                self.lease_store.revoke_lease_verified_401(old_lid, revocation_client=rev_client)

            lease_id = f"lease_{uuid.uuid4().hex[:12]}"
            token, exp = self._mint_installation_token(ctx, repo=repo, permissions=perms)
            self.lease_store.record_minted_lease(
                lease_id=lease_id,
                employee=ctx.employee,
                employee_id=ctx.employee_id,
                task_id=task_id,
                session_id=session_id,
                lifecycle_gen=call_gen,
                connector=connector,
                repos=[repo],
                permissions=perms,
                token=token,
                issued_at=self.clock(),
                expires_at=exp,
                cache_read_only=False,
            )
            try:
                if cancel_ev.is_set():
                    raise BrokerError("suspended", "Connector call cancelled")
                if action == "github_comment":
                    issue_num = int(payload["issue_number"])
                    resp_data = self._github_api_call(
                        ctx,
                        token=token,
                        method="POST",
                        path=f"/repos/{repo}/issues/{issue_num}/comments",
                        payload={"body": str(payload.get("body") or "")},
                    )
                else:  # github_pr (draft pull request only!)
                    head_branch = str(payload.get("head") or "")
                    if not head_branch.startswith(f"atlas/{ctx.employee}/"):
                        raise BrokerError("scope_denied", "PR head branch must start with atlas/<employee>/")
                    resp_data = self._github_api_call(
                        ctx,
                        token=token,
                        method="POST",
                        path=f"/repos/{repo}/pulls",
                        payload={
                            "title": str(payload.get("title") or ""),
                            "body": str(payload.get("body") or ""),
                            "head": head_branch,
                            "base": str(payload.get("base") or "main"),
                            "draft": True,
                        },
                    )
            finally:
                verified_401 = self.lease_store.revoke_lease_verified_401(lease_id, revocation_client=rev_client)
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
        task, ctx, st = self._resolve_task_context(task_id)
        expected_prefix = f"atlas/{ctx.employee}/"
        if not branch.startswith(expected_prefix):
            raise BrokerError("scope_denied", f"Refusing push outside {expected_prefix!r}: {branch!r}")

        call_id = f"push-{uuid.uuid4().hex[:12]}"
        cancel_ev = threading.Event()
        proc_holder: list[subprocess.Popen] = []

        def _cancel_push() -> None:
            cancel_ev.set()
            for proc in list(proc_holder):
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                except Exception:  # noqa: BLE001
                    try:
                        proc.terminate()
                    except Exception:  # noqa: BLE001
                        pass

        with st.state_lock:
            eff, eff_settings = self._verify_active_decisions_and_suspension(ctx, st)
            targets = list((eff.latest_hire or {}).get("payload", {}).get("targets", []))
            if repo not in targets:
                raise BrokerError("scope_denied", f"Repository {repo!r} not in signed hire targets")
            try:
                self.task_starts.validate_active_task(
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
            call_gen = st.lifecycle_gen
            st.in_flight[call_id] = _cancel_push

        mirror_dir = ctx.git_mirror_dir or (self.mirrors_root / ctx.employee)
        if mirror_dir.is_symlink():
            with st.state_lock:
                st.in_flight.pop(call_id, None)
                st.drain_cond.notify_all()
            raise BrokerError("scope_denied", f"Owner git mirror cannot be a symlink: {mirror_dir}")
        mirror_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(mirror_dir, 0o700)

        staging_dir = self.control_dir / "staging" / ctx.employee
        staging_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(staging_dir, 0o700)

        rev_client = ctx.revocation_client or UrllibRevocationHttpClient(ctx.github_api_base)
        lease_id = ""
        temp_ref = ""
        verified_401 = False
        try:
            for old_lid in self.lease_store.cached_read_lease_ids(employee_id=ctx.employee_id, task_id=task_id):
                self.lease_store.revoke_lease_verified_401(old_lid, revocation_client=rev_client)

            try:
                task_root = ctx.settings.employee.task_dir or (ctx.employee_dir / "work" / "tasks" / task_id)
                staged = stage_and_verify_bundle(
                    bundle_path=bundle_path,
                    allowed_outbound_dir=task_root / ".outbound",
                    staging_dir=staging_dir,
                    call_id=call_id,
                    expected_sha256=bundle_sha256,
                    task_root=task_root,
                )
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
            token, exp = self._mint_installation_token(ctx, repo=repo, permissions=perms)
            self.lease_store.record_minted_lease(
                lease_id=lease_id,
                employee=ctx.employee,
                employee_id=ctx.employee_id,
                task_id=task_id,
                session_id=session_id,
                lifecycle_gen=call_gen,
                connector="github",
                repos=[repo],
                permissions=perms,
                token=token,
                issued_at=self.clock(),
                expires_at=exp,
                cache_read_only=False,
            )
            try:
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
                        out, err = proc.communicate(timeout=60)
                        if proc.returncode != 0 or cancel_ev.is_set():
                            raise BrokerError("internal_error", f"git push failed: {(err or out).strip()}")
            finally:
                verified_401 = self.lease_store.revoke_lease_verified_401(lease_id, revocation_client=rev_client)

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
            if temp_ref:
                cleanup_temp_ref(mirror_dir, temp_ref)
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

            # Settle any remaining pending_call conservatively before L2 Step 5 export
            u_state = usage._read_state_checked(ctx.settings)
            if u_state is not None:
                for cid in list((u_state.get("pending_calls") or {}).keys()):
                    try:
                        usage.reconcile_pending_call(ctx.settings, call_id=cid, book_conservative=True)
                    except usage.UsageIntegrityError:
                        pass
            usage.seal_usage(ctx.settings)
            st.offboarding_sealed = True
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
        mirror_dir = ctx.git_mirror_dir or (self.mirrors_root / ctx.employee)
        if not mirror_dir.exists() and not mirror_dir.is_symlink():
            return OffboardHookResult(ok=True, detail="no mirror directory present")
        if mirror_dir.is_symlink():
            return OffboardHookResult(ok=False, detail=f"Refusing to remove symlink mirror: {mirror_dir}")
        real_root = Path(os.path.realpath(self.mirrors_root))
        real_mirror = Path(os.path.realpath(mirror_dir))
        if real_mirror != real_root and real_root not in real_mirror.parents:
            return OffboardHookResult(ok=False, detail=f"Mirror path {mirror_dir} escapes mirrors_root")
        shutil.rmtree(mirror_dir)
        return OffboardHookResult(ok=True, detail=f"removed mirror {mirror_dir}")
