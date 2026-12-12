"""Uniform fail-closed pre-action checks enforced across all employee execution surfaces."""
from __future__ import annotations

import os
import posixpath
import json
import time
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, Callable
from urllib.parse import unquote, urlsplit

from ..config import Settings
from ..safety.policy import _host_allowed, tool_allowed
from ..usage import UsageIntegrityError, employee_month_spend, employee_task_spend
from .hire import load_and_verify_hire
from .registry import EmployeeSuspensionStore, read_verified_suspension
from .signing import SigningError
from .tripwire import startup_tripwire_check

PRE_ACTION_SURFACES: tuple[str, ...] = (
    "interactive",
    "task",
    "scheduled_job",
    "tool",
    "broker",
    "outbound",
)


class EmployeeActionDenied(SigningError):
    """Raised when a mandatory employee pre-action safety check denies execution."""

    def __init__(self, result: PreActionCheckResult) -> None:
        self.result = result
        super().__init__(result.code, result.detail)


@dataclass(frozen=True)
class _DecimalPrice:
    """Exact-Decimal model pricing compatible with `usage.decimal_cost`."""

    input: Decimal
    cached_input: Decimal
    output: Decimal
    cache_write: Decimal | None = None


@dataclass(frozen=True)
class PreActionCheckResult:
    """Structured outcome of uniform fail-closed employee pre-action gating."""

    allowed: bool
    code: str
    detail: str
    surface: str
    autonomy_level: str = "probation"
    month_spend_usd: Decimal | None = None
    monthly_budget_usd: Decimal | None = None


def _has_dot_or_bad_segments(path_str: str) -> bool:
    decoded1 = unquote(path_str)
    decoded2 = unquote(decoded1)
    for variant in (path_str, decoded1, decoded2):
        if "\\" in variant or "\x00" in variant:
            return True
        for seg in variant.split("/"):
            if seg in (".", ".."):
                return True
    return False


def _parse_http_url_target(raw: str) -> tuple[str, str, int, str] | None:
    text = raw.strip()
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        return None
    try:
        parsed = urlsplit(text)
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    eff_port = port if port is not None else (443 if scheme == "https" else 80)
    raw_path = parsed.path or "/"
    if _has_dot_or_bad_segments(raw_path):
        return None
    decoded_path = unquote(raw_path)
    norm_path = posixpath.normpath(decoded_path)
    if not norm_path.startswith("/"):
        norm_path = "/" + norm_path
    if len(norm_path) > 1:
        norm_path = norm_path.rstrip("/")
    return (scheme, host, eff_port, norm_path)


def _target_in_scope(target: str, approved_targets: tuple[str, ...]) -> bool:
    raw = target.strip()
    if not raw or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw) or "\\" in raw:
        return False

    if "://" in raw:
        parsed_t = _parse_http_url_target(raw)
        if parsed_t is None:
            return False
        t_scheme, t_host, t_port, t_path = parsed_t
        for approved in approved_targets:
            if "://" not in approved:
                continue
            parsed_b = _parse_http_url_target(approved)
            if parsed_b is None:
                continue
            b_scheme, b_host, b_port, b_path = parsed_b
            if (t_scheme, t_host, t_port) != (b_scheme, b_host, b_port):
                continue
            if b_path == "/":
                return True
            if t_path == b_path or t_path.startswith(b_path + "/"):
                return True
        return False

    base_part = raw.split("#", 1)[0].split(":", 1)[0]
    if _has_dot_or_bad_segments(base_part):
        return False
    norm = raw.lower().rstrip("/")
    for approved in approved_targets:
        if "://" in approved:
            continue
        base = approved.strip().lower().rstrip("/")
        if not base:
            continue
        if norm == base or norm.startswith(base + "/") or norm.startswith(base + "#") or norm.startswith(base + ":"):
            return True
    return False


def _decision_view(eff: Any) -> tuple:
    """The parts of an effective decision state an action is judged by."""
    return (
        eff.status, eff.employee_id, eff.highest_seq,
        json.dumps(eff.latest_hire, sort_keys=True, default=str),
        eff.autonomy_level, str(eff.monthly_budget_usd), eff.widening_valid_until, eff.budget_widening_required,
    )


def check_employee_action(
    *,
    surface: str,
    settings: Settings,
    control_dir: Path,
    owner_keys_path: Path,
    tripwire_dir: Path | None = None,
    work_dir: Path | None = None,
    suspension_store: EmployeeSuspensionStore | None = None,
    offboarded_ids_path: Path | None = None,
    records_dir: Path | None = None,
    decisions_path: Path | None = None,
    hire_json_path: Path | None = None,
    config_path: Path | None = None,
    template_decisions_path: Path | None = None,
    require_config_match: bool = False,
    expected_owner_uid: int | None = None,
    owner_arm_state_path: Path | None = None,
    verify_tripwire: bool = True,
    verify_role_pack: bool = True,
    expected_role_pack_sha256: str | None = None,
    expected_latest_hire: dict | None = None,
    expected_effective_state: Any = None,
    task_counter: Callable[[str, int], int] | None = None,
    owner_verified_tasks_completed: int | None = None,
    owner_verified_suspensions_since_hire: int | None = None,
    has_post_widening_suspension_or_failed_eval: bool = False,
    tool_name: str | None = None,
    target: str | None = None,
    scheduled_job_name: str | None = None,
    session_id: str | None = None,
    task_since: float | None = None,
    task_spend_cap_usd: Decimal | None = None,
    now: int | None = None,
) -> PreActionCheckResult:
    """Enforce active hire, end date, suspension, tripwire, budget, tool allowlist, and target scope."""
    if surface not in PRE_ACTION_SURFACES:
        return PreActionCheckResult(
            allowed=False,
            code="unknown_surface",
            detail=f"Unknown execution surface: {surface!r}",
            surface=surface,
        )

    if not getattr(getattr(settings, "employee", None), "enabled", False):
        return PreActionCheckResult(
            allowed=False,
            code="employee_mode_disabled",
            detail="Employee runtime mode must be enabled",
            surface=surface,
        )

    if getattr(settings.employee, "offboarding_sealed", False):
        return PreActionCheckResult(
            allowed=False,
            code="offboarding_sealed",
            detail="Employee runtime is sealed for offboarding",
            surface=surface,
        )

    if settings.policy.shell_sandbox != "employee" or settings.policy.tool_allowlist is None:
        return PreActionCheckResult(
            allowed=False,
            code="invalid_settings",
            detail="Employee mode requires A3 shell_sandbox='employee' and explicit tool_allowlist",
            surface=surface,
        )

    if settings.state_dir.resolve(strict=False) != control_dir.resolve(strict=False):
        return PreActionCheckResult(
            allowed=False,
            code="invalid_settings",
            detail=(
                f"Employee state_dir ({settings.state_dir}) must equal owner-owned "
                f"control_dir ({control_dir}) so usage accounting is not employee-writable"
            ),
            surface=surface,
        )

    ts = int(now) if now is not None else int(time.time())
    d_path = decisions_path if decisions_path is not None else (control_dir / "decisions.jsonl")

    try:
        hire = load_and_verify_hire(
            control_dir=control_dir,
            owner_keys_path=owner_keys_path,
            decisions_path=d_path,
            hire_json_path=hire_json_path,
            config_path=config_path,
            template_decisions_path=template_decisions_path,
            offboarded_ids_path=offboarded_ids_path,
            records_dir=records_dir,
            expected_owner_uid=expected_owner_uid,
            task_counter=task_counter,
            owner_verified_tasks_completed=owner_verified_tasks_completed,
            owner_verified_suspensions_since_hire=owner_verified_suspensions_since_hire,
            has_post_widening_suspension_or_failed_eval=has_post_widening_suspension_or_failed_eval,
            now=ts,
            require_active=True,
            require_config_match=require_config_match,
        )
    except SigningError as exc:
        return PreActionCheckResult(
            allowed=False,
            code=exc.code or "invalid_hire",
            detail=str(exc),
            surface=surface,
        )

    spec = hire.spec
    eff = hire.effective_state

    if settings.employee.name != spec.employee:
        return PreActionCheckResult(
            allowed=False,
            code="identity_mismatch",
            detail=f"Settings employee.name {settings.employee.name!r} != {spec.employee!r}",
            surface=surface,
        )
    if settings.employee.employee_id != spec.employee_id:
        return PreActionCheckResult(
            allowed=False,
            code="identity_mismatch",
            detail=f"Settings employee.employee_id {settings.employee.employee_id!r} != {spec.employee_id!r}",
            surface=surface,
        )
    if settings.model != spec.model:
        return PreActionCheckResult(
            allowed=False,
            code="model_mismatch",
            detail=f"Settings model {settings.model!r} != signed hire model {spec.model!r}",
            surface=surface,
        )

    if ts >= spec.valid_until or ts < spec.issued_at:
        return PreActionCheckResult(
            allowed=False,
            code="hire_expired",
            detail=f"Outside hire window [{spec.issued_at}, {spec.valid_until}) at now={ts}",
            surface=surface,
            autonomy_level=eff.autonomy_level,
        )

    if eff.budget_widening_required:
        return PreActionCheckResult(
            allowed=False,
            code="budget_widening_required",
            detail="Budget exhaustion requires a signed budget widening decision",
            surface=surface,
            autonomy_level=eff.autonomy_level,
        )

    if expected_latest_hire is not None and (
        json.dumps(eff.latest_hire, sort_keys=True, default=str)
        != json.dumps(expected_latest_hire, sort_keys=True, default=str)
    ):
        # E7: a caller that already verified the decision chain (the broker) must be judging the same hire.
        return PreActionCheckResult(
            allowed=False,
            code="role_pack_mismatch",
            detail="The hire record changed between two checks of the same request",
            surface=surface,
            autonomy_level=eff.autonomy_level,
        )

    if expected_effective_state is not None and _decision_view(eff) != _decision_view(expected_effective_state):
        # E7: the caller's own reading of the decisions (the broker's) must give the same state as this one,
        # or the request would be judged by one state and run under another (e.g. a widening that expired).
        return PreActionCheckResult(
            allowed=False,
            code="decision_state_changed",
            detail="The employee's signed decisions changed between two checks of the same request",
            surface=surface,
            autonomy_level=eff.autonomy_level,
        )

    if expected_role_pack_sha256 is not None and spec.role_pack_sha256 != expected_role_pack_sha256:
        # E7: a caller that already verified a pack (the broker) must be checking the same hire.
        return PreActionCheckResult(
            allowed=False,
            code="role_pack_mismatch",
            detail="The hire record changed between two checks of the same request",
            surface=surface,
            autonomy_level=eff.autonomy_level,
        )

    if verify_role_pack:
        # E7: the mounted role pack must be the exact owner-signed pack the hire record names.
        from .role_pack import RolePackError, verify_and_load_role_pack
        from .role_pack_tree import control_group_gid

        try:
            verify_and_load_role_pack(
                control_dir / "role-pack",
                owner_keys_path=owner_keys_path,
                expected_owner_uid=expected_owner_uid,
                expected_manifest_sha256=spec.role_pack_sha256,
                now=ts,
                mounted=True,
                expected_gid=control_group_gid(spec.employee),
            )
        except RolePackError as exc:
            return PreActionCheckResult(
                allowed=False,
                code=exc.code or "role_pack_invalid",
                detail=str(exc),
                surface=surface,
                autonomy_level=eff.autonomy_level,
            )

    emp_susp_path = control_dir / "suspension.json"
    if suspension_store is not None:
        susp = suspension_store.read_authoritative(
            employee=spec.employee,
            employee_id=spec.employee_id,
            employee_suspension_path=emp_susp_path,
        )
    else:
        susp = read_verified_suspension(
            emp_susp_path,
            owner_keys_path=owner_keys_path,
            expected_employee_id=spec.employee_id,
            expected_employee=spec.employee,
            expected_owner_uid=expected_owner_uid,
        )

    if susp.fail_closed or susp.suspended:
        return PreActionCheckResult(
            allowed=False,
            code="suspended",
            detail=susp.reason,
            surface=surface,
            autonomy_level=eff.autonomy_level,
        )

    if susp.count > 0:
        resumes = list(getattr(hire, "resumes", ()) or ())
        if not resumes or int((resumes[-1].get("payload") or {}).get("resumes_suspension_count", -1)) != susp.count:
            return PreActionCheckResult(
                allowed=False,
                code="suspended",
                detail=f"Cleared suspension count {susp.count} lacks matching resume decision in chain",
                surface=surface,
                autonomy_level=eff.autonomy_level,
            )
        expected_since: int | None = None
        for hist in reversed(getattr(susp, "history", ()) or ()):
            if isinstance(hist, dict) and hist.get("count") == susp.count and hist.get("since") is not None:
                expected_since = int(hist["since"])
                break
        if expected_since is not None and int((resumes[-1].get("payload") or {}).get("resumes_since", -1)) != expected_since:
            return PreActionCheckResult(
                allowed=False,
                code="suspended",
                detail=f"Cleared suspension resumes_since mismatch for count={susp.count}",
                surface=surface,
                autonomy_level=eff.autonomy_level,
            )

    if verify_tripwire:
        t_dir = tripwire_dir if tripwire_dir is not None else (control_dir.parent / "tripwire")
        w_dir = work_dir if work_dir is not None else (control_dir.parent / "work")
        owner_uid = expected_owner_uid if expected_owner_uid is not None else os.geteuid()
        tw_res = startup_tripwire_check(
            tripwire_dir=t_dir,
            work_dir=w_dir,
            owner_keys_path=owner_keys_path,
            expected_owner_uid=owner_uid,
            employee_id=spec.employee_id,
            expected_seq=hire.armed_seq,
            expected_suspension_count=susp.count,
            acknowledged_hashes=frozenset(susp.acknowledged_tripwire_hashes),
            owner_arm_state_path=owner_arm_state_path,
            require_arm_state=(owner_arm_state_path is not None),
            now=ts,
        )
        if not tw_res.ok:
            return PreActionCheckResult(
                allowed=False,
                code=tw_res.code or "tripwire_failed",
                detail=tw_res.detail,
                surface=surface,
                autonomy_level=eff.autonomy_level,
            )

    signed_price = _DecimalPrice(
        input=spec.model_price_usd.input,
        cached_input=spec.model_price_usd.cached_input,
        output=spec.model_price_usd.output,
        cache_write=spec.model_price_usd.cache_write,
    )
    eff_settings = settings.model_copy(
        update={
            "state_dir": control_dir,
            "employee": settings.employee.model_copy(update={"model_price_usd": signed_price}),
        }
    )

    signed_budget = eff.monthly_budget_usd
    local_budget = Decimal(str(settings.lifecycle.monthly_budget_usd))
    effective_budget = min(signed_budget, local_budget) if local_budget > 0 else Decimal("0")
    if effective_budget <= 0:
        return PreActionCheckResult(
            allowed=False,
            code="budget_exhausted",
            detail="Effective monthly budget is zero or negative",
            surface=surface,
            autonomy_level=eff.autonomy_level,
            monthly_budget_usd=effective_budget,
        )

    try:
        spend = employee_month_spend(eff_settings, now=float(ts))
    except UsageIntegrityError as exc:
        return PreActionCheckResult(
            allowed=False,
            code=exc.code or "usage_corrupt",
            detail=exc.detail,
            surface=surface,
            autonomy_level=eff.autonomy_level,
            monthly_budget_usd=effective_budget,
        )

    if spend >= effective_budget:
        return PreActionCheckResult(
            allowed=False,
            code="budget_exhausted",
            detail=f"Monthly spend ${spend} reached budget ${effective_budget}",
            surface=surface,
            autonomy_level=eff.autonomy_level,
            month_spend_usd=spend,
            monthly_budget_usd=effective_budget,
        )

    if session_id is not None and task_since is not None and task_spend_cap_usd is not None:
        try:
            task_spend = employee_task_spend(eff_settings, session_id, task_since)
        except UsageIntegrityError as exc:
            return PreActionCheckResult(
                allowed=False,
                code=exc.code or "usage_corrupt",
                detail=exc.detail,
                surface=surface,
                autonomy_level=eff.autonomy_level,
                month_spend_usd=spend,
                monthly_budget_usd=effective_budget,
            )
        if task_spend >= task_spend_cap_usd:
            return PreActionCheckResult(
                allowed=False,
                code="task_budget_exhausted",
                detail=f"Task spend ${task_spend} reached task cap ${task_spend_cap_usd}",
                surface=surface,
                autonomy_level=eff.autonomy_level,
                month_spend_usd=spend,
                monthly_budget_usd=effective_budget,
            )

    if surface == "scheduled_job":
        if not scheduled_job_name:
            return PreActionCheckResult(
                allowed=False,
                code="job_denied",
                detail="scheduled_job surface requires scheduled_job_name",
                surface=surface,
                autonomy_level=eff.autonomy_level,
                month_spend_usd=spend,
                monthly_budget_usd=effective_budget,
            )
        matching_jobs = [j for j in settings.jobs if j.name == scheduled_job_name]
        heartbeat_enabled = scheduled_job_name == "heartbeat" and bool(
            getattr(getattr(settings, "heartbeat", None), "enabled", False)
        )
        if not heartbeat_enabled and (not matching_jobs or not matching_jobs[0].enabled):
            return PreActionCheckResult(
                allowed=False,
                code="job_denied",
                detail=f"Scheduled job {scheduled_job_name!r} is missing or disabled",
                surface=surface,
                autonomy_level=eff.autonomy_level,
                month_spend_usd=spend,
                monthly_budget_usd=effective_budget,
            )

    if surface == "tool" and not tool_name:
        return PreActionCheckResult(
            allowed=False,
            code="tool_denied",
            detail="tool surface requires tool_name",
            surface=surface,
            autonomy_level=eff.autonomy_level,
            month_spend_usd=spend,
            monthly_budget_usd=effective_budget,
        )

    if tool_name is not None:
        if tool_name not in set(spec.tool_allowlist) or not tool_allowed(tool_name, settings):
            return PreActionCheckResult(
                allowed=False,
                code="tool_denied",
                detail=f"Tool {tool_name!r} is outside default-deny allowlist on surface {surface!r}",
                surface=surface,
                autonomy_level=eff.autonomy_level,
                month_spend_usd=spend,
                monthly_budget_usd=effective_budget,
            )

    if surface == "outbound" and (target is None or not str(target).strip()):
        return PreActionCheckResult(
            allowed=False,
            code="target_out_of_scope",
            detail="outbound surface requires a non-empty target",
            surface=surface,
            autonomy_level=eff.autonomy_level,
            month_spend_usd=spend,
            monthly_budget_usd=effective_budget,
        )

    if target is not None:
        if surface == "outbound" and "://" in target and not _host_allowed(target, settings):
            return PreActionCheckResult(
                allowed=False,
                code="host_denied",
                detail=f"Outbound URL host {target!r} is outside browser_allowlist",
                surface=surface,
                autonomy_level=eff.autonomy_level,
                month_spend_usd=spend,
                monthly_budget_usd=effective_budget,
            )
        if not _target_in_scope(target, spec.targets):
            return PreActionCheckResult(
                allowed=False,
                code="target_out_of_scope",
                detail=f"Target {target!r} is outside hire targets {spec.targets}",
                surface=surface,
                autonomy_level=eff.autonomy_level,
                month_spend_usd=spend,
                monthly_budget_usd=effective_budget,
            )

    return PreActionCheckResult(
        allowed=True,
        code="ok",
        detail="All employee pre-action checks passed",
        surface=surface,
        autonomy_level=eff.autonomy_level,
        month_spend_usd=spend,
        monthly_budget_usd=effective_budget,
    )


def require_employee_action(**kwargs: object) -> PreActionCheckResult:
    """Run `check_employee_action` and raise `EmployeeActionDenied` on denial."""
    result = check_employee_action(**kwargs)  # type: ignore[arg-type]
    if not result.allowed:
        raise EmployeeActionDenied(result)
    return result
