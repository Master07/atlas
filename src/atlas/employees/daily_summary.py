"""E5 record-built employee daily summary (strictly free of LLM calls and untrusted outside text)."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from ..audit import SHAREABLE_REASONS
from ..usage import (
    _load_employee_rows_and_reconciled,
    cache_write_count,
    decimal_cost,
    employee_month_spend,
)
from .cli_ops import _employee_paths, _employee_settings_from_hire_spec
from .hire import load_and_verify_hire
from .registry import EmployeeSuspensionStore
from .runtime_guard import _make_readonly_task_counter, _resolve_expected_owner_uid
from .signing import KeychainKeyStore, _read_text_nofollow

_SAFE_REFUSAL_CODE_RE = re.compile(r"^[a-z0-9_.:-]{1,64}$")
_DENY_DECISIONS = frozenset({"deny", "denied", "refused", "blocked", "scope_denied"})
_STOPPED_TASK_STATUSES = frozenset({"stopped", "cancelled", "failed"})


@dataclass(frozen=True)
class EmployeeDailySummary:
    """Owner-record-derived operational and spending digest for one employee."""

    employee: str
    employee_id: str
    window_start: int
    window_end: int
    tasks_completed: int
    tasks_active: int
    tasks_stopped_or_failed: int
    approvals_requested: int
    approvals_allowed: int
    approvals_denied: int
    approvals_pending: int
    refusals_by_code: dict[str, int]
    period_spend_usd: Decimal
    month_spend_usd: Decimal
    monthly_budget_usd: Decimal
    budget_pct: Decimal
    budget_warning_80pct: bool
    suspended: bool
    suspension_trigger: str
    suspension_count: int


def _count_tasks(
    task_starts_db: Path,
    *,
    employee_id: str,
    window_start: int,
    window_end: int,
) -> tuple[int, int, int]:
    if not task_starts_db.is_file() or task_starts_db.is_symlink():
        return 0, 0, 0
    conn = sqlite3.connect(f"file:{task_starts_db}?mode=ro", uri=True, timeout=5.0)
    try:
        rows = conn.execute(
            "SELECT status, started_at, finished_at FROM task_starts WHERE employee_id = ?",
            (employee_id,),
        ).fetchall()
    finally:
        conn.close()

    completed = 0
    active = 0
    stopped_or_failed = 0
    for status, started_at, finished_at in rows:
        st = str(status or "")
        if st == "active":
            active += 1
            continue
        event_ts = float(finished_at if finished_at is not None else started_at)
        if not (window_start <= event_ts <= window_end):
            continue
        if st == "completed":
            completed += 1
        elif st in _STOPPED_TASK_STATUSES:
            stopped_or_failed += 1
    return completed, active, stopped_or_failed


def _employee_task_and_session_ids(
    task_starts_db: Path,
    *,
    employee_id: str,
) -> tuple[set[str], set[str]]:
    if not task_starts_db.is_file() or task_starts_db.is_symlink():
        return set(), set()
    conn = sqlite3.connect(f"file:{task_starts_db}?mode=ro", uri=True, timeout=5.0)
    try:
        rows = conn.execute(
            "SELECT task_id, session_id FROM task_starts WHERE employee_id = ?",
            (employee_id,),
        ).fetchall()
    finally:
        conn.close()
    task_ids = {str(r[0]) for r in rows if r[0]}
    session_ids = {str(r[1]) for r in rows if r[1]}
    return task_ids, session_ids


def _count_approvals(
    approvals_db: Path,
    *,
    employee: str,
    employee_id: str,
    task_ids: set[str],
    session_ids: set[str],
    window_start: int,
    window_end: int,
) -> tuple[int, int, int, int]:
    if not approvals_db.is_file() or approvals_db.is_symlink():
        return 0, 0, 0, 0
    conn = sqlite3.connect(f"file:{approvals_db}?mode=ro", uri=True, timeout=5.0)
    try:
        rows = conn.execute(
            "SELECT task_id, session_id, requester, status, decision, created, decided_at FROM approvals"
        ).fetchall()
    finally:
        conn.close()

    requested = 0
    allowed = 0
    denied = 0
    pending = 0
    emp_identifiers = {employee, employee_id}
    for row_task_id, row_session_id, row_requester, status, decision, created, decided_at in rows:
        tid = str(row_task_id or "")
        sid = str(row_session_id or "")
        req = str(row_requester or "")
        if not ((tid and tid in task_ids) or (sid and sid in session_ids) or (req and req in emp_identifiers)):
            continue
        st = str(status or "")
        dec = str(decision or "")
        created_ts = float(created or 0.0)
        decided_ts = float(decided_at) if decided_at is not None else None
        if st == "pending":
            pending += 1
            if window_start <= created_ts <= window_end:
                requested += 1
            continue
        if window_start <= created_ts <= window_end or (
            decided_ts is not None and window_start <= decided_ts <= window_end
        ):
            requested += 1
        if decided_ts is None or (window_start <= decided_ts <= window_end):
            if dec in ("allow", "allowed", "allow_read", "session"):
                allowed += 1
            elif dec in ("deny", "denied"):
                denied += 1
    return requested, allowed, denied, pending


def _count_audit_refusals(
    audit_path: Path,
    *,
    employee: str,
    employee_id: str,
    task_ids: set[str] | frozenset[str] = frozenset(),
    session_ids: set[str] | frozenset[str] = frozenset(),
    window_start: int,
    window_end: int,
    expected_owner_uid: int | None = None,
) -> dict[str, int]:
    if not audit_path.is_file() or audit_path.is_symlink():
        return {}
    raw = _read_text_nofollow(audit_path, max_mode=0o644, expected_owner_uid=expected_owner_uid)
    counts: dict[str, int] = {}
    for line in raw.splitlines():
        text = line.strip()
        if not text:
            continue
        try:
            row = json.loads(text)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        row_eid = row.get("employee_id")
        row_emp = row.get("employee")
        if row_eid is not None:
            if row_eid != employee_id:
                continue
        elif row_emp is not None:
            if row_emp != employee:
                continue
        else:
            row_sid = row.get("session_id")
            row_tid = row.get("task_id")
            if not (
                (isinstance(row_sid, str) and row_sid in session_ids)
                or (isinstance(row_tid, str) and row_tid in task_ids)
            ):
                continue
        raw_ts = row.get("ts")
        if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool):
            if not (window_start <= float(raw_ts) <= window_end):
                continue
        verdict = str(row.get("verdict") or "").lower()
        dec = str(row.get("decision") or "").lower()
        if verdict not in _DENY_DECISIONS and dec not in _DENY_DECISIONS and row.get("allowed") is not False:
            continue
        raw_code = row.get("code")
        raw_reason = row.get("reason")
        if isinstance(raw_code, str) and _SAFE_REFUSAL_CODE_RE.fullmatch(raw_code):
            key = raw_code
        elif isinstance(raw_reason, str) and raw_reason in SHAREABLE_REASONS:
            key = raw_reason
        else:
            key = "policy_refusal"
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


def _compute_period_spend(
    emp_settings: Any,
    price_spec: Any,
    *,
    window_start: int,
    window_end: int,
) -> Decimal:
    from ..usage import _folder, _read_state_checked

    folder = _folder(emp_settings)
    if not folder.exists():
        return Decimal("0")
    state = _read_state_checked(emp_settings)
    if state is None:
        return Decimal("0")

    t_start = time.localtime(window_start)
    t_end = time.localtime(window_end)
    cur_y, cur_m = t_start.tm_year, t_start.tm_mon
    end_y, end_m = t_end.tm_year, t_end.tm_mon
    months: list[str] = []
    while (cur_y, cur_m) <= (end_y, end_m):
        months.append(f"{cur_y:04d}-{cur_m:02d}")
        if cur_m == 12:
            cur_y += 1
            cur_m = 1
        else:
            cur_m += 1
    total = Decimal("0")
    recorded_months = state.get("months") or {}
    reconciled_months = {
        str(r.get("ym"))
        for r in (state.get("reconciled_calls") or [])
        if isinstance(r, dict) and r.get("ym")
    }
    for ym in months:
        if ym not in recorded_months and ym not in reconciled_months and not (folder / f"{ym}.jsonl").exists():
            continue
        rows, reconciled = _load_employee_rows_and_reconciled(emp_settings, ym)
        for row in rows:
            ts = float(row.get("ts") or 0.0)
            if window_start <= ts <= window_end:
                total += decimal_cost(
                    price_spec,
                    row["input"],
                    row["cached"],
                    row["output"],
                    cache_write_count(row),
                )
        for item in reconciled:
            ts = float(item.get("ts") or 0.0)
            if window_start <= ts <= window_end:
                total += Decimal(str(item.get("cost_usd", "0")))
    return total


def build_employee_daily_summary(
    *,
    employee: str,
    base_dir: Path = Path("/Library/Atlas"),
    hours: int = 24,
    now: int | None = None,
    approvals_db_path: Path | None = None,
    audit_jsonl_path: Path | None = None,
) -> EmployeeDailySummary:
    """Build a strictly owner-record-derived summary with zero LLM calls or outside text."""
    if hours <= 0:
        raise ValueError("hours must be positive")
    end_ts = int(now if now is not None else time.time())
    start_ts = end_ts - int(hours) * 3600

    paths = _employee_paths(base_dir, employee)
    owner_uid = _resolve_expected_owner_uid(paths["control_dir"], paths["trust_keys"])
    task_starts_db = paths["owner_control"] / "task-starts.db"
    task_counter = _make_readonly_task_counter(task_starts_db, owner_uid)

    hire = load_and_verify_hire(
        control_dir=paths["control_dir"],
        owner_keys_path=paths["trust_keys"],
        decisions_path=paths["decisions"],
        hire_json_path=paths["hire_json"],
        config_path=paths["config_toml"],
        offboarded_ids_path=paths["offboarded_ids"],
        expected_owner_uid=owner_uid,
        task_counter=task_counter,
        require_active=False,
        now=end_ts,
    )
    emp_id = hire.spec.employee_id

    susp_store = EmployeeSuspensionStore(
        owner_suspensions_dir=paths["owner_suspensions"],
        owner_keys_path=paths["trust_keys"],
        key_store=KeychainKeyStore(),
        key_id="",
    )
    susp = susp_store.read_authoritative(
        employee=employee,
        employee_id=emp_id,
        employee_suspension_path=paths["suspension"],
        expected_owner_uid=owner_uid,
    )

    completed, active, stopped = _count_tasks(
        task_starts_db,
        employee_id=emp_id,
        window_start=start_ts,
        window_end=end_ts,
    )

    task_ids, session_ids = _employee_task_and_session_ids(
        task_starts_db,
        employee_id=emp_id,
    )
    eff_approvals_db = Path(approvals_db_path) if approvals_db_path is not None else (paths["owner_control"] / "approvals.db")
    requested, allowed, denied, pending = _count_approvals(
        eff_approvals_db,
        employee=employee,
        employee_id=emp_id,
        task_ids=task_ids,
        session_ids=session_ids,
        window_start=start_ts,
        window_end=end_ts,
    )

    eff_audit_path = Path(audit_jsonl_path) if audit_jsonl_path is not None else (paths["owner_control"] / "audit.jsonl")
    refusals = _count_audit_refusals(
        eff_audit_path,
        employee=employee,
        employee_id=emp_id,
        task_ids=task_ids,
        session_ids=session_ids,
        window_start=start_ts,
        window_end=end_ts,
        expected_owner_uid=owner_uid,
    )

    emp_settings = _employee_settings_from_hire_spec(employee, paths, hire.spec)
    month_spend = employee_month_spend(emp_settings, now=end_ts)
    period_spend = _compute_period_spend(
        emp_settings,
        hire.spec.model_price_usd.to_model_price(),
        window_start=start_ts,
        window_end=end_ts,
    )
    monthly_budget = hire.spec.monthly_budget_usd
    if monthly_budget > Decimal("0"):
        budget_pct = ((month_spend * Decimal("100")) / monthly_budget).quantize(Decimal("0.01"))
        warning_80 = (month_spend * Decimal("100")) >= (monthly_budget * Decimal("80"))
    else:
        budget_pct = Decimal("0.00")
        warning_80 = False

    return EmployeeDailySummary(
        employee=employee,
        employee_id=emp_id,
        window_start=start_ts,
        window_end=end_ts,
        tasks_completed=completed,
        tasks_active=active,
        tasks_stopped_or_failed=stopped,
        approvals_requested=requested,
        approvals_allowed=allowed,
        approvals_denied=denied,
        approvals_pending=pending,
        refusals_by_code=refusals,
        period_spend_usd=period_spend,
        month_spend_usd=month_spend,
        monthly_budget_usd=monthly_budget,
        budget_pct=budget_pct,
        budget_warning_80pct=warning_80,
        suspended=bool(susp.fail_closed or susp.suspended),
        suspension_trigger=str(susp.trigger or ""),
        suspension_count=int(susp.count),
    )


def daily_summary_to_dict(summary: EmployeeDailySummary) -> dict[str, Any]:
    """Serialize `EmployeeDailySummary` into a JSON-safe dictionary with exact decimal strings."""
    return {
        "employee": summary.employee,
        "employee_id": summary.employee_id,
        "window_start": summary.window_start,
        "window_end": summary.window_end,
        "tasks_completed": summary.tasks_completed,
        "tasks_active": summary.tasks_active,
        "tasks_stopped_or_failed": summary.tasks_stopped_or_failed,
        "approvals_requested": summary.approvals_requested,
        "approvals_allowed": summary.approvals_allowed,
        "approvals_denied": summary.approvals_denied,
        "approvals_pending": summary.approvals_pending,
        "refusals_by_code": dict(summary.refusals_by_code),
        "period_spend_usd": str(summary.period_spend_usd.quantize(Decimal("0.0001"))),
        "month_spend_usd": str(summary.month_spend_usd.quantize(Decimal("0.0001"))),
        "monthly_budget_usd": str(summary.monthly_budget_usd.quantize(Decimal("0.01"))),
        "budget_pct": str(summary.budget_pct),
        "budget_warning_80pct": summary.budget_warning_80pct,
        "suspended": summary.suspended,
        "suspension_trigger": summary.suspension_trigger,
        "suspension_count": summary.suspension_count,
    }


def render_daily_summary_text(summary: EmployeeDailySummary) -> str:
    """Format a plain-English daily summary safe for CLI, cockpit, and Telegram."""
    raw_trigger = str(summary.suspension_trigger or "").strip()
    safe_trigger = raw_trigger if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", raw_trigger) else "owner"
    state_label = f"SUSPENDED ({safe_trigger})" if summary.suspended else "ACTIVE"
    refusal_parts = (
        ", ".join(f"{code}={count}" for code, count in summary.refusals_by_code.items())
        if summary.refusals_by_code
        else "none"
    )
    lines = [
        f"Employee: {summary.employee} ({summary.employee_id}) — {state_label}",
        f"Tasks: completed={summary.tasks_completed}, active={summary.tasks_active}, stopped_or_failed={summary.tasks_stopped_or_failed}",
        f"Approvals: requested={summary.approvals_requested}, allowed={summary.approvals_allowed}, denied={summary.approvals_denied}, pending={summary.approvals_pending}",
        f"Refusals: {refusal_parts}",
        (
            f"Spend: period=${summary.period_spend_usd:.2f}, month=${summary.month_spend_usd:.2f} "
            f"/ ${summary.monthly_budget_usd:.2f} ({summary.budget_pct:.1f}%)"
        ),
    ]
    if summary.budget_warning_80pct:
        lines.append("Budget warning: monthly spend has reached >= 80% of cap.")
    return "\n".join(lines)
