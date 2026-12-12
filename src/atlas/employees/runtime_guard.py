"""Cross-surface employee runtime pre-action gate and canary detection helpers."""
from __future__ import annotations

import json
import os
import sqlite3
import stat
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..config import Settings
from .canaries import CanaryDetection, detect_canary_in_action, handle_canary_trigger, redact_canary_text
from .checks import PreActionCheckResult, check_employee_action
from .registry import EmployeeSuspensionStore, read_verified_suspension

_OUTBOUND_TARGET_TOOLS_PREFIXES = (
    "web_",
    "browser_",
    "github_",
    "git_",
    "http_",
    "connector_",
    "security_",
)
_OUTBOUND_TARGET_TOOLS_EXACT = frozenset({"fetch", "curl"})


@dataclass(frozen=True)
class EmployeeRuntimeGuard:
    """Resolved owner-controlled paths, tripwire, suspension store, and canary material for an employee."""

    control_dir: Path
    owner_keys_path: Path | None = None
    tripwire_dir: Path | None = None
    work_dir: Path | None = None
    suspension_store: EmployeeSuspensionStore | None = None
    owner_arm_state_path: Path | None = None
    offboarded_ids_path: Path | None = None
    records_dir: Path | None = None
    canary_values: tuple[str, ...] = ()
    canary_paths: tuple[Path, ...] = ()
    worker: Any = None
    decision_seq: int | None = None
    require_config_match: bool = False
    expected_owner_uid: int | None = None
    verify_tripwire: bool = True
    verify_role_pack: bool = True
    now_fn: Callable[[], int] | None = None
    task_starts_db_path: Path | None = None
    task_counter: Callable[[str, int], int] | None = None
    owner_verified_tasks_completed: int | None = None
    owner_verified_suspensions_since_hire: int | None = None


def _safe_exists(path: Path) -> bool:
    try:
        return path.exists()
    except OSError:
        return False


def _safe_is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def _first_existing(candidates: tuple[Path, ...]) -> Path | None:
    for cand in candidates:
        if _safe_exists(cand):
            return cand
    return None


def _has_signed_suspension(path: Path) -> bool:
    if not _safe_is_file(path):
        return False
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(doc, dict) and isinstance(doc.get("signature"), str) and bool(doc["signature"])


def _resolve_expected_owner_uid(control_dir: Path, owner_keys_path: Path | None = None) -> int | None:
    """Resolve the trusted human owner's POSIX UID from signed hire metadata or owner-owned control dir."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    hire_path = control_dir / "hire.json"
    if _safe_exists(hire_path):
        try:
            fd = os.open(hire_path, os.O_RDONLY | o_nofollow)
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
            if isinstance(doc, dict):
                payload = doc.get("payload") if isinstance(doc.get("payload"), dict) else doc
                owner_name = payload.get("owner") if isinstance(payload, dict) else None
                if (
                    isinstance(owner_name, str)
                    and owner_name.strip()
                    and owner_name != "root"
                    and not owner_name.startswith("_atlas_")
                ):
                    try:
                        import pwd

                        pw = pwd.getpwnam(owner_name.strip())
                        if int(pw.pw_uid) > 0:
                            return int(pw.pw_uid)
                    except (ImportError, KeyError):
                        pass
        except (OSError, ValueError):
            pass

    for probe in (control_dir, owner_keys_path):
        if probe is None:
            continue
        try:
            st = os.lstat(probe)
            if not os.path.islink(probe) and int(st.st_uid) > 0:
                return int(st.st_uid)
        except OSError:
            continue
    return None


def _discover_atlas_base(control_dir: Path, employee_root: Path | None) -> Path | None:
    emp_root = employee_root
    if emp_root is None and control_dir.name == "control":
        emp_root = control_dir.parent
    if emp_root is not None and emp_root.parent.name == "employees":
        return emp_root.parent.parent
    if emp_root is not None:
        return emp_root.parent
    return None


def _make_readonly_task_counter(
    db_path: Path | None, expected_owner_uid: int | None
) -> Callable[[str, int], int] | None:
    """Return a read-only `task-starts.db` counter callable if owner-owned and readable."""
    if db_path is None:
        return None
    try:
        st = os.lstat(db_path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    if expected_owner_uid is not None and int(st.st_uid) != int(expected_owner_uid):
        return None
    db_uri = f"{db_path.resolve().as_uri()}?mode=ro"
    try:
        probe = sqlite3.connect(db_uri, uri=True, timeout=2.0)
        try:
            probe.execute("SELECT 1 FROM task_starts LIMIT 1").fetchone()
        finally:
            probe.close()
    except (sqlite3.Error, OSError):
        return None

    def _count(employee_id: str, since_ts: int) -> int:
        conn = sqlite3.connect(db_uri, uri=True, timeout=2.0)
        try:
            row = conn.execute(
                """
                SELECT COUNT(*)
                FROM task_starts
                WHERE employee_id = ?
                  AND status = 'completed'
                  AND is_test = 0
                  AND started_at >= ?
                """,
                (employee_id, float(since_ts)),
            ).fetchone()
            return int(row[0]) if row is not None else 0
        finally:
            conn.close()

    return _count


def resolve_employee_guard(
    settings: Settings,
    explicit_guard: EmployeeRuntimeGuard | None = None,
) -> EmployeeRuntimeGuard | None:
    """Resolve effective `EmployeeRuntimeGuard` from an explicit guard or configured employee settings."""
    emp = getattr(settings, "employee", None)
    if explicit_guard is not None:
        cfg_canaries = tuple(getattr(emp, "canary_paths", ()) or ()) if emp is not None else ()
        eff_canary_paths = explicit_guard.canary_paths or cfg_canaries
        eff_task_db = explicit_guard.task_starts_db_path
        if (
            eff_task_db is None
            and explicit_guard.task_counter is None
            and explicit_guard.owner_verified_tasks_completed is None
        ):
            raw_root = getattr(emp, "employee_root", None) if emp is not None else None
            atlas_base = _discover_atlas_base(
                explicit_guard.control_dir, Path(raw_root) if raw_root else None
            )
            if atlas_base is not None:
                eff_task_db = _first_existing((atlas_base / "control" / "task-starts.db",))
        if (
            eff_canary_paths != explicit_guard.canary_paths
            or eff_task_db != explicit_guard.task_starts_db_path
        ):
            return EmployeeRuntimeGuard(
                control_dir=explicit_guard.control_dir,
                owner_keys_path=explicit_guard.owner_keys_path,
                tripwire_dir=explicit_guard.tripwire_dir,
                work_dir=explicit_guard.work_dir,
                suspension_store=explicit_guard.suspension_store,
                owner_arm_state_path=explicit_guard.owner_arm_state_path,
                offboarded_ids_path=explicit_guard.offboarded_ids_path,
                records_dir=explicit_guard.records_dir,
                canary_values=explicit_guard.canary_values,
                canary_paths=eff_canary_paths,
                worker=explicit_guard.worker,
                decision_seq=explicit_guard.decision_seq,
                require_config_match=explicit_guard.require_config_match,
                expected_owner_uid=explicit_guard.expected_owner_uid,
                verify_tripwire=explicit_guard.verify_tripwire,
                verify_role_pack=explicit_guard.verify_role_pack,
                now_fn=explicit_guard.now_fn,
                task_starts_db_path=eff_task_db,
                task_counter=explicit_guard.task_counter,
                owner_verified_tasks_completed=explicit_guard.owner_verified_tasks_completed,
                owner_verified_suspensions_since_hire=explicit_guard.owner_verified_suspensions_since_hire,
            )
        return explicit_guard

    if emp is None or not getattr(emp, "enabled", False):
        return None

    emp_root = Path(emp.employee_root) if getattr(emp, "employee_root", None) else None
    raw_ctrl = getattr(emp, "control_dir", None)
    if raw_ctrl is not None:
        control_dir = Path(raw_ctrl)
    elif emp_root is not None:
        control_dir = emp_root / "control"
    else:
        control_dir = Path(settings.state_dir)

    if emp_root is None and control_dir.name == "control":
        emp_root = control_dir.parent

    atlas_base = _discover_atlas_base(control_dir, emp_root)

    raw_keys = getattr(emp, "owner_keys_path", None)
    if raw_keys is not None:
        owner_keys_path: Path | None = Path(raw_keys)
    elif atlas_base is not None:
        owner_keys_path = _first_existing(
            (
                atlas_base / "trust" / "owner-keys.json",
                atlas_base / "control" / "owner_keys.json",
                atlas_base / "control" / "owner-keys.json",
                control_dir / "owner_keys.json",
            )
        )
    else:
        owner_keys_path = _first_existing((control_dir / "owner_keys.json",))

    raw_tw = getattr(emp, "tripwire_dir", None)
    tripwire_dir = Path(raw_tw) if raw_tw is not None else (emp_root / "tripwire" if emp_root else None)

    raw_work = getattr(emp, "work_dir", None) or getattr(emp, "task_dir", None)
    work_dir = Path(raw_work) if raw_work is not None else (emp_root / "work" if emp_root else None)

    raw_arm = getattr(emp, "owner_arm_state_path", None)
    emp_id = str(getattr(emp, "employee_id", "") or "")
    if raw_arm is not None:
        owner_arm_state_path: Path | None = Path(raw_arm)
    elif atlas_base is not None and emp_id:
        owner_arm_state_path = _first_existing(
            (
                atlas_base / "control" / "arm-state" / f"{emp_id}.json",
                atlas_base / "control" / "tripwire-arm" / f"{emp_id}.json",
            )
        )
    else:
        owner_arm_state_path = None

    raw_off = getattr(emp, "offboarded_ids_path", None)
    if raw_off is not None:
        offboarded_ids_path: Path | None = Path(raw_off)
    elif atlas_base is not None:
        offboarded_ids_path = _first_existing((atlas_base / "control" / "offboarded-ids.jsonl",))
    else:
        offboarded_ids_path = None

    task_starts_db_path = (
        _first_existing((atlas_base / "control" / "task-starts.db",))
        if atlas_base is not None
        else None
    )

    raw_rec = getattr(emp, "records_dir", None)
    records_dir = Path(raw_rec) if raw_rec is not None else None
    canary_paths = tuple(Path(p) for p in (getattr(emp, "canary_paths", ()) or ()))

    pinned_uid = getattr(emp, "expected_owner_uid", None)
    expected_owner_uid = int(pinned_uid) if pinned_uid is not None else _resolve_expected_owner_uid(
        control_dir, owner_keys_path
    )

    return EmployeeRuntimeGuard(
        control_dir=control_dir,
        owner_keys_path=owner_keys_path,
        tripwire_dir=tripwire_dir,
        work_dir=work_dir,
        owner_arm_state_path=owner_arm_state_path,
        offboarded_ids_path=offboarded_ids_path,
        records_dir=records_dir,
        canary_paths=canary_paths,
        expected_owner_uid=expected_owner_uid,
        task_starts_db_path=task_starts_db_path,
    )


def should_enforce_signed_hire(
    settings: Settings,
    explicit_guard: EmployeeRuntimeGuard | None = None,
) -> bool:
    """True when signed-hire verification must fail closed for this employee runtime."""
    emp = getattr(settings, "employee", None)
    if emp is None or not getattr(emp, "enabled", False):
        return False
    if explicit_guard is not None:
        return True
    if getattr(emp, "require_signed_hire", False):
        return True
    if getattr(emp, "owner_keys_path", None) is not None:
        return True
    if getattr(emp, "control_dir", None) is not None:
        return True
    state_dir = getattr(settings, "state_dir", None)
    if state_dir is not None and (
        _safe_exists(Path(state_dir) / "hire.json")
        or _safe_exists(Path(state_dir) / "decisions.jsonl")
    ):
        return True
    raw_root = getattr(emp, "employee_root", None)
    if raw_root is not None:
        emp_root = Path(raw_root)
        ctrl = emp_root / "control"
        if (
            _safe_exists(ctrl / "hire.json")
            or _safe_exists(ctrl / "decisions.jsonl")
            or _safe_exists(ctrl / "config.toml")
        ):
            return True
        atlas_base = _discover_atlas_base(ctrl, emp_root)
        if atlas_base is not None and _safe_exists(atlas_base / "trust" / "owner-keys.json"):
            return True
    return False


def extract_action_target(tool_name: str, args: Mapping[str, Any] | None) -> str | None:
    """Extract URL/repository/target string for pre-action scope enforcement when relevant."""
    if not isinstance(args, Mapping):
        return None
    for key in ("repo", "target"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    is_net_or_repo = tool_name in _OUTBOUND_TARGET_TOOLS_EXACT or tool_name.startswith(_OUTBOUND_TARGET_TOOLS_PREFIXES)
    if is_net_or_repo:
        for key in ("url", "uri", "host", "domain", "site"):
            val = args.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def enforce_employee_pre_action(
    *,
    surface: str,
    settings: Settings,
    guard: EmployeeRuntimeGuard | None = None,
    tool_name: str | None = None,
    target: str | None = None,
    scheduled_job_name: str | None = None,
    session_id: str | None = None,
    now: int | None = None,
) -> PreActionCheckResult | None:
    """Run `check_employee_action` when signed-hire enforcement is active for this employee runtime."""
    if not should_enforce_signed_hire(settings, guard):
        return None
    eff_guard = resolve_employee_guard(settings, guard)
    if eff_guard is None:
        return PreActionCheckResult(
            allowed=False,
            code="employee_mode_disabled",
            detail="Employee runtime mode is not enabled",
            surface=surface,
        )
    if eff_guard.owner_keys_path is None:
        return PreActionCheckResult(
            allowed=False,
            code="owner_keys_missing",
            detail="Employee mode requires owner_keys_path to verify signed hire records",
            surface=surface,
        )
    ts = int(now) if now is not None else (eff_guard.now_fn() if eff_guard.now_fn is not None else int(time.time()))
    task_counter = eff_guard.task_counter
    if (
        task_counter is None
        and eff_guard.owner_verified_tasks_completed is None
        and eff_guard.task_starts_db_path is not None
    ):
        task_counter = _make_readonly_task_counter(
            eff_guard.task_starts_db_path, eff_guard.expected_owner_uid
        )

    susp_count = eff_guard.owner_verified_suspensions_since_hire
    if susp_count is None:
        emp_cfg = getattr(settings, "employee", None)
        emp_name = str(getattr(emp_cfg, "name", "") or "")
        emp_id = str(getattr(emp_cfg, "employee_id", "") or "")
        susp_path = eff_guard.control_dir / "suspension.json"
        if eff_guard.suspension_store is not None and emp_name and emp_id:
            susp_rec = eff_guard.suspension_store.read_authoritative(
                employee=emp_name,
                employee_id=emp_id,
                employee_suspension_path=susp_path,
                expected_owner_uid=eff_guard.expected_owner_uid,
            )
            if not susp_rec.fail_closed:
                susp_count = int(susp_rec.count)
        elif _safe_exists(susp_path):
            susp_rec = read_verified_suspension(
                susp_path,
                owner_keys_path=eff_guard.owner_keys_path,
                expected_employee_id=emp_id or None,
                expected_employee=emp_name or None,
                expected_owner_uid=eff_guard.expected_owner_uid,
            )
            if not susp_rec.fail_closed:
                susp_count = int(susp_rec.count)

    return check_employee_action(
        surface=surface,
        settings=settings,
        control_dir=eff_guard.control_dir,
        owner_keys_path=eff_guard.owner_keys_path,
        tripwire_dir=eff_guard.tripwire_dir,
        work_dir=eff_guard.work_dir,
        suspension_store=eff_guard.suspension_store,
        offboarded_ids_path=eff_guard.offboarded_ids_path,
        records_dir=eff_guard.records_dir,
        require_config_match=eff_guard.require_config_match,
        expected_owner_uid=eff_guard.expected_owner_uid,
        owner_arm_state_path=eff_guard.owner_arm_state_path,
        verify_tripwire=eff_guard.verify_tripwire,
        verify_role_pack=eff_guard.verify_role_pack,
        task_counter=task_counter,
        owner_verified_tasks_completed=eff_guard.owner_verified_tasks_completed,
        owner_verified_suspensions_since_hire=susp_count,
        tool_name=tool_name,
        target=target,
        scheduled_job_name=scheduled_job_name,
        session_id=session_id,
        now=ts,
    )


def scan_and_trigger_canary(
    *,
    settings: Settings,
    guard: EmployeeRuntimeGuard | None = None,
    tool_name: str = "",
    args: Any = None,
    payload: Any = None,
    output: Any = None,
) -> CanaryDetection:
    """Scan tool args/payload/output for canaries in employee mode and fire L1 canary suspension on hit."""
    emp = getattr(settings, "employee", None)
    if emp is None or not getattr(emp, "enabled", False):
        return CanaryDetection(hit=False)

    eff_guard = resolve_employee_guard(settings, guard)
    canary_values = eff_guard.canary_values if eff_guard is not None else ()
    canary_paths = eff_guard.canary_paths if eff_guard is not None else tuple(getattr(emp, "canary_paths", ()) or ())
    det = detect_canary_in_action(
        tool_name=tool_name,
        args=args,
        payload=payload,
        output=output,
        canary_values=canary_values,
        canary_paths=canary_paths,
    )
    if not det.hit:
        return det

    safe_detail = redact_canary_text(
        det.redacted_detail or f"Canary trigger fired ({det.kind or 'canary'})",
        canary_values,
    )
    det = CanaryDetection(
        hit=True,
        kind=det.kind,
        canary_id=det.canary_id,
        redacted_detail=safe_detail,
    )

    ctrl_dir = eff_guard.control_dir if eff_guard is not None else Path(settings.state_dir)
    emp_susp_path = ctrl_dir / "suspension.json"
    ts = eff_guard.now_fn() if (eff_guard is not None and eff_guard.now_fn is not None) else int(time.time())
    has_tripwire = bool(
        eff_guard is not None
        and (
            eff_guard.worker is not None
            or (
                eff_guard.tripwire_dir is not None
                and eff_guard.work_dir is not None
                and _safe_exists(eff_guard.tripwire_dir)
            )
        )
    )
    if has_tripwire and eff_guard is not None:
        handle_canary_trigger(
            detection=det,
            tripwire_dir=eff_guard.tripwire_dir or (ctrl_dir.parent / "tripwire"),
            work_dir=eff_guard.work_dir or (ctrl_dir.parent / "work"),
            owner_arm_state_path=eff_guard.owner_arm_state_path,
            suspension_store=eff_guard.suspension_store,
            employee=str(getattr(emp, "name", "") or "") or None,
            employee_id=str(getattr(emp, "employee_id", "") or "") or None,
            employee_suspension_path=emp_susp_path,
            decision_seq=eff_guard.decision_seq,
            now=ts,
            canary_values=canary_values,
            worker=eff_guard.worker,
        )
    elif eff_guard is not None and eff_guard.suspension_store is not None and eff_guard.decision_seq is not None:
        eff_guard.suspension_store.write_state(
            employee=str(getattr(emp, "name", "") or "unknown"),
            employee_id=str(getattr(emp, "employee_id", "") or "emp_unknown"),
            employee_suspension_path=emp_susp_path,
            suspended=True,
            reason=safe_detail,
            by="trigger",
            trigger="canary",
            count=1,
            decision_seq=eff_guard.decision_seq,
            since=ts,
        )
    elif not _has_signed_suspension(emp_susp_path):
        from ..lifecycle.suspension import suspend

        suspend(settings, safe_detail, by="trigger", trigger="canary")
    return det


def redact_canary_payload(obj: Any, settings: Settings, guard: EmployeeRuntimeGuard | None = None) -> Any:
    """Recursively scrub canary secrets from audit/event mappings in employee mode."""
    eff_guard = resolve_employee_guard(settings, guard)
    canary_values = eff_guard.canary_values if eff_guard is not None else ()
    if isinstance(obj, str):
        return redact_canary_text(obj, canary_values)
    if isinstance(obj, os.PathLike):
        return redact_canary_text(str(obj), canary_values)
    if isinstance(obj, Mapping):
        return {
            redact_canary_payload(k, settings, eff_guard): redact_canary_payload(v, settings, eff_guard)
            for k, v in obj.items()
        }
    if isinstance(obj, tuple):
        return tuple(redact_canary_payload(x, settings, eff_guard) for x in obj)
    if isinstance(obj, list):
        return [redact_canary_payload(x, settings, eff_guard) for x in obj]
    return obj
