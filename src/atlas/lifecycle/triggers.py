"""Automatic suspension triggers (lifecycle L1).

- **A. Monthly budget:** this month's estimated spend reaches ``lifecycle.monthly_budget_usd``. A warning shows at
  ``budget_warn_at`` of it. After a resume, A fires again only when the spend grows by another quarter of the budget,
  or next month.
- **B. Repeated blocked actions:** ``blocked_limit`` actions refused by the policy or the shell sandbox within
  ``blocked_window`` seconds, across every conversation and task of this Atlas.
- **C** (your denials for one background task) lives in the task runner: it stops that task, not Atlas.

Canary and evaluation triggers come later (L4, L6).
"""
from __future__ import annotations

from decimal import Decimal
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .. import usage
from . import suspension

class BudgetExceededError(RuntimeError):
    """Raised when a serialized employee model call is refused because budget would be exceeded."""


_lock = threading.Lock()
# Trigger B's own lock. Never `_lock`: a resume holds the suspension lock and then takes `_lock` (for the
# month's spend), while trigger B holds its lock and then suspends; sharing one lock could deadlock the two.
_blocked_lock = threading.Lock()
_call_locks_guard = threading.Lock()
_call_locks: dict[str, threading.RLock] = {}
_spend_cache: dict[str, tuple[float, float, bool]] = {}  # folder → (checked at, spend, complete)
SPEND_TTL = 30.0


def _call_serial_lock(settings) -> threading.RLock:
    key = _folder(settings)
    with _call_locks_guard:
        lock = _call_locks.get(key)
        if lock is None:
            lock = threading.RLock()
            _call_locks[key] = lock
        return lock


def _folder(settings) -> str:
    return str(Path(settings.state_dir).resolve())


def _month_start(now: float | None = None) -> float:
    t = time.localtime(now if now is not None else time.time())
    return time.mktime((t.tm_year, t.tm_mon, 1, 0, 0, 0, 0, 0, -1))


def month_spend(settings, *, fresh: bool = False) -> tuple[float, bool]:
    """This month's estimated spend: strict uncached Decimal for employees, cached 30s for personal."""
    from ..usage import _cost, _rows, cache_write_count, employee_month_spend, price_for

    if getattr(getattr(settings, "employee", None), "enabled", False):
        return float(employee_month_spend(settings)), True

    key = _folder(settings)
    with _lock:
        cached = _spend_cache.get(key)
        if cached and not fresh and time.monotonic() - cached[0] < SPEND_TTL:
            return cached[1], cached[2]
    total, complete = 0.0, True
    for row, _ts, counts in _rows(settings, _month_start()):
        cost = _cost(price_for(settings, str(row.get("model", ""))), bool(row.get("local")), *counts,
                     cache_write_count(row))
        if cost is None:
            complete = False
        else:
            total += cost
    with _lock:
        _spend_cache[key] = (time.monotonic(), total, complete)
    return total, complete


def budget_status(settings) -> dict:
    """For the cockpit: the budget, this month's spend, and whether to warn."""
    budget = float(settings.lifecycle.monthly_budget_usd)
    try:
        spend, complete = month_spend(settings)
    except usage.UsageIntegrityError:
        warn_at = float(settings.lifecycle.budget_warn_at)
        return {
            "budget_usd": budget,
            "spend_usd": 0.0,
            "complete": False,
            "warn_at": warn_at,
            "warn_usd": round(budget * warn_at, 4) if budget > 0 else 0.0,
            "warn": True,
            "reached": True,
            "note": "Spending can't be checked right now; work is paused.",
        }
    warn_at = float(settings.lifecycle.budget_warn_at)
    return {"budget_usd": budget, "spend_usd": round(spend, 4), "complete": complete,
            "warn_at": warn_at, "warn_usd": round(budget * warn_at, 4) if budget > 0 else 0.0,
            "warn": budget > 0 and spend >= budget * warn_at,
            "reached": budget > 0 and spend >= _threshold(settings)}


def _threshold(settings) -> float:
    """Where A fires: the budget, or after a personal resume past it, a quarter of the budget more than the spend then."""
    budget = float(settings.lifecycle.monthly_budget_usd)
    if getattr(getattr(settings, "employee", None), "enabled", False) or not getattr(
        settings.lifecycle, "budget_auto_rearm", True
    ):
        return budget
    record = suspension.status(settings)
    rearm = [h for h in record.history if h.get("action") == "resume" and h.get("after") == "budget"
             and h.get("at", 0) >= _month_start() and isinstance(h.get("spend_usd"), (int, float))]
    if rearm:
        return max(budget, rearm[-1]["spend_usd"] + budget / 4)
    return budget


def add_call(settings, client, response) -> None:
    """Add one model call's cost to the cached month total, so the cap holds call by call between full reads."""
    from ..usage import _cost, is_local, price_for

    counts = getattr(response, "usage", None)
    if counts is None:
        return
    cost = _cost(price_for(settings, str(getattr(client, "model", "") or "")),
                 is_local(getattr(client, "base_url", None)),
                 counts.input_tokens, counts.cached_input_tokens, counts.output_tokens,
                 getattr(counts, "cache_write_tokens", 0) or 0)
    key = _folder(settings)
    with _lock:
        cached = _spend_cache.get(key)
        if cached is not None:
            _spend_cache[key] = (cached[0], cached[1] + (cost or 0.0), cached[2] and cost is not None)


def check_budget_before_action(settings) -> str | None:
    """Fail-closed fresh pre-action budget and usage-integrity check for employees."""
    if not getattr(getattr(settings, "employee", None), "enabled", False):
        return None
    if suspension.is_suspended(settings):
        return suspension.message(settings)
    try:
        spend = usage.employee_month_spend(settings)
    except usage.UsageIntegrityError as exc:
        reason = f"Usage accounting failed closed ({exc.code}): {exc.detail}"
        suspension.suspend(settings, reason, by="trigger", trigger="budget")
        return reason
    budget = Decimal(str(settings.lifecycle.monthly_budget_usd))
    if budget <= 0 or spend >= budget:
        reason = f"This month's spend reached ${spend:.4f}, past the ${budget:g} budget"
        suspension.suspend(settings, reason, by="trigger", trigger="budget")
        return reason
    return None


def estimate_employee_call_cost_usd(
    settings, messages: list[dict], specs: list[Any] | None = None
) -> Decimal:
    """Conservative non-zero projected call cost (prompt + tool schemas + output ceiling) in employee mode."""
    import json

    emp = getattr(settings, "employee", None)
    if not getattr(emp, "enabled", False) or emp.model_price_usd is None:
        return Decimal("0")
    chars = 0
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        chars += len(str(msg.get("content") or ""))
        if msg.get("tool_calls"):
            chars += len(str(msg["tool_calls"]))
    if specs:
        for sp in specs:
            if isinstance(sp, dict):
                chars += len(json.dumps(sp, default=str))
            else:
                chars += len(str(getattr(sp, "name", "") or ""))
                chars += len(str(getattr(sp, "description", "") or ""))
                chars += len(json.dumps(getattr(sp, "parameters", None) or {}, default=str))
    # Conservative token heuristic (~2 chars/token) + worst-case 1.25x cache-write pricing.
    est_in = max(1, (chars + 1) // 2)
    est_out = int(getattr(emp, "max_output_tokens", 1024) or 1024)
    est = max(
        usage.decimal_cost(emp.model_price_usd, est_in, 0, est_out, 0),
        usage.decimal_cost(emp.model_price_usd, 0, 0, est_out, est_in),
    )
    est = est if est > Decimal("0") else Decimal("0.0001")
    if getattr(emp, "max_call_cost_usd", None) is not None:
        return max(est, Decimal(str(emp.max_call_cost_usd)))
    return est


def serialized_employee_model_call(
    settings,
    *,
    call_id: str,
    model: str,
    estimated_max_cost_usd: Decimal,
    fn: Callable[[], Any],
    session_id: str | None = None,
    source: str = "chat",
    local: bool = False,
) -> Any:
    """Serialize admission & commit (never holding lock across I/O) for employee model calls."""
    est = Decimal(str(estimated_max_cost_usd))
    with _call_serial_lock(settings):
        reason = check_budget_before_action(settings)
        if reason is not None:
            raise BudgetExceededError(reason)
        budget = Decimal(str(settings.lifecycle.monthly_budget_usd))
        current = usage.employee_month_spend(settings)
        if budget <= 0 or current + est > budget:
            msg = f"Projected spend ${current + est:.4f} would exceed the ${budget:g} budget"
            suspension.suspend(settings, msg, by="trigger", trigger="budget")
            raise BudgetExceededError(msg)
        usage.register_active_call(settings, call_id, est)
        try:
            usage.begin_pending_call(
                settings,
                call_id=call_id,
                estimated_max_cost_usd=est,
                session_id=session_id,
            )
        except BaseException:
            usage.unregister_active_call(settings, call_id)
            raise

    class _ClientStub:
        pass

    stub = _ClientStub()
    stub.model = model
    stub.base_url = "http://127.0.0.1" if local else None
    try:
        reply = fn()
        with _call_serial_lock(settings):
            usage.record(settings, stub, reply, source=source, session_id=session_id, call_id=call_id)
            check_budget(settings, stub, reply)
    finally:
        usage.unregister_active_call(settings, call_id)
    if getattr(reply, "usage", None) is None:
        raise BudgetExceededError("Model response omitted usage counts; failing closed")
    return reply


def check_budget(settings, client=None, response=None) -> bool:
    """Trigger A, after a model call. True when it suspended Atlas."""
    budget = float(settings.lifecycle.monthly_budget_usd)
    if getattr(getattr(settings, "employee", None), "enabled", False):
        if suspension.is_suspended(settings):
            return False
        if response is not None and getattr(response, "usage", None) is None:
            suspension.suspend(
                settings,
                "Model response omitted usage counts; failing closed",
                by="trigger",
                trigger="budget",
            )
            return True
        return check_budget_before_action(settings) is not None
    if budget <= 0 or suspension.is_suspended(settings):
        return False
    if response is not None:
        add_call(settings, client, response)
    spend, _ = month_spend(settings)
    if spend < _threshold(settings):
        return False
    spend, _ = month_spend(settings, fresh=True)
    if spend < _threshold(settings):
        return False
    suspension.suspend(settings, f"This month's estimated spend reached ${spend:.2f}, past the ${budget:g} budget",
                       by="trigger", trigger="budget")
    return True


def _blocked_file(settings) -> Path:
    return Path(settings.state_dir) / "lifecycle-blocked.json"


def note_blocked(settings, what: str) -> bool:
    """Trigger B: one action refused by the policy or the sandbox. True when it suspended Atlas.

    The count is kept in the state folder, so refusals in the cockpit, Telegram and the scheduler add up, and a
    resume in any of them starts it again.
    """
    import json

    from .._filelock import exclusive_lock

    cfg = settings.lifecycle
    if cfg.blocked_window <= 0 or cfg.blocked_limit <= 0:
        return False
    now = time.time()
    path = _blocked_file(settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    with _blocked_lock, exclusive_lock(path.with_name(".lifecycle-blocked.lock")):
        if suspension.is_suspended(settings):
            return False
        try:
            recent = [t for t in json.loads(path.read_text(encoding="utf-8"))
                      if isinstance(t, (int, float)) and not isinstance(t, bool)]
        except (OSError, ValueError):
            recent = []
        recent = [t for t in recent if now - t <= cfg.blocked_window] + [now]
        fire = len(recent) >= cfg.blocked_limit
        path.write_text(json.dumps([] if fire else recent), encoding="utf-8")
        if fire:  # inside the lock: a refusal at the same moment elsewhere sees the suspension, not a fresh count
            minutes = cfg.blocked_window / 60
            suspension.suspend(settings, f"{cfg.blocked_limit} actions were blocked within {minutes:g} minutes; "
                                         "something may be steering Atlas", by="trigger", trigger="blocked")
    return fire


def reset(settings) -> None:
    from .._filelock import exclusive_lock

    path = _blocked_file(settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    # The same lock as note_blocked: a count being written in another process can't come back after a resume.
    with _lock:
        _spend_cache.pop(_folder(settings), None)
    with _blocked_lock, exclusive_lock(path.with_name(".lifecycle-blocked.lock")):
        try:
            path.unlink()
        except OSError:
            pass


SANDBOX_REFUSALS = ("Operation not permitted", "operation not permitted")


def sandbox_refused(result: str, label: str = "") -> bool:
    """A shell result where the operating system's sandbox refused a file. Linux's bubblewrap makes protected files
    read-only, so its refusal reads differently."""
    signs = SANDBOX_REFUSALS + (("Read-only file system",) if "bubblewrap" in label else ())
    return any(s in result for s in signs)
