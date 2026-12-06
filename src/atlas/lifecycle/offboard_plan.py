"""Offboarding Step 0 (plan), Step 1 (freeze + suspend), pointers, and tombstones (L2a)."""
from __future__ import annotations

import json
import os
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from .._filelock import exclusive_lock
from .identity import candidate_config_and_state_locations, ensure_install_identity, read_install_identity
from .records_volume import VolumeProbeInfo, check_records_volume, ensure_records_dir

OFFBOARDING_FILENAME = "offboarding.json"
OFFBOARDED_IDS_FILENAME = "offboarded-ids.jsonl"
PURGE_LEDGER_FILENAME = "purge-ledger.jsonl"
POINTER_PREFIX = "current-offboarding-"

STAGES: tuple[str, ...] = (
    "freeze_plan",
    "stop_everything",
    "revoke_keys",
    "accounts",
    "export",
    "wipe",
    "verify_nothing_left",
    "certificate",
)


class OffboardError(RuntimeError):
    """Plain-English refusal during offboarding planning or execution."""


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".writing", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        if os.name != "nt":
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def record_dir_for(
    records_root: Path,
    *,
    install_id: str | None = None,
    employee: str | None = None,
    employee_id: str | None = None,
) -> Path:
    """Return ``<records_root>/<employee>/<employee_id>`` or ``<records_root>/<install_id>``."""
    records_root = Path(records_root)
    if employee_id:
        if not employee or not employee.strip():
            raise OffboardError("Managed employee offboarding requires an employee slug.")
        slug = employee.strip()
        eid = employee_id.strip()
        if "/" in slug or "\\" in slug or slug in (".", "..") or "/" in eid or "\\" in eid or eid in (".", ".."):
            raise OffboardError("Invalid employee slug or employee_id.")
        return records_root / slug / eid
    if not install_id or not install_id.strip():
        raise OffboardError("Single-install offboarding requires an install_id.")
    iid = install_id.strip()
    if "/" in iid or "\\" in iid or iid in (".", ".."):
        raise OffboardError("Invalid install_id.")
    return records_root / iid


def pointer_path_for(default_records_root: Path, target_id: str) -> Path:
    return Path(default_records_root) / f"{POINTER_PREFIX}{target_id}"


def state_marker_path(settings) -> Path:
    """Small marker in state_dir recording that offboarding has started for this install."""
    return Path(settings.state_dir) / "offboarding-pointer.json"


def record_offboarded_id(
    tombstones_path: Path,
    *,
    employee_id: str,
    employee: str = "",
    records_dir: str = "",
) -> None:
    """Append an immutable retired ID entry to ``offboarded-ids.jsonl``."""
    tombstones_path = Path(tombstones_path)
    tombstones_path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "employee_id": employee_id,
        "employee": employee,
        "offboarded_at": time.time(),
        "records_dir": records_dir,
    }
    with exclusive_lock(tombstones_path.parent / ".offboarded-ids.lock"):
        with tombstones_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        if os.name != "nt":
            try:
                os.chmod(tombstones_path, 0o600)
            except OSError:
                pass


def is_id_offboarded(tombstones_path: Path, target_id: str) -> bool:
    """True if ``target_id`` appears in ``offboarded-ids.jsonl``; fails closed on corrupt file."""
    p = Path(tombstones_path)
    if not p.exists():
        return False
    try:
        lines = p.read_text(encoding="utf-8").splitlines()
    except OSError:
        # Fail closed when tombstones file exists but cannot be read.
        return True
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            return True
        if isinstance(row, dict) and row.get("employee_id") == target_id:
            return True
    return False


def _discover_key_names(settings) -> list[str]:
    """Return every key *name* Atlas knows about (never values)."""
    from ..secrets import known_secret_names, read_key_name_index

    names: list[str] = []
    for n in [*known_secret_names(settings), *read_key_name_index(settings)]:
        if n and n not in names:
            names.append(n)
    # Also scan .env files in candidate config locations for KEY= names only (never values)
    locs = candidate_config_and_state_locations(settings)
    env_files = [Path(p) for p in locs["extra_files"] if Path(p).name == ".env"]
    for cdir in locs["config_dirs"]:
        cand = Path(cdir) / ".env"
        if cand.is_file() and cand not in env_files:
            env_files.append(cand)
    for ef in env_files:
        try:
            for raw in ef.read_text(encoding="utf-8", errors="replace").splitlines():
                s = raw.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k = s.split("=", 1)[0].strip()
                if k.startswith("export "):
                    k = k[len("export "):].strip()
                if k and k not in names:
                    names.append(k)
        except OSError:
            continue
    return names


def _classify_workspace_files(settings, first_started_at: float) -> dict[str, list[str]]:
    """Classify files in workspace/allowed roots using the L2b file record (if present)."""
    from .file_record import classify_tracked_files

    return classify_tracked_files(settings, first_started_at=first_started_at)


def build_plan(
    settings,
    *,
    records_root: Path | None = None,
    export_dir: Path | None = None,
    employee: str | None = None,
    employee_id: str | None = None,
    keep_keys: list[str] | None = None,
    pin_path: Path | None = None,
    probe_fn: Callable[[Path], VolumeProbeInfo] | None = None,
    require_external_check: bool = False,
    managed_paths: dict[str, Any] | None = None,
    retention_days: int | None = None,
) -> dict[str, Any]:
    """Step 0: Read everything, verify volume prerequisite, change nothing."""
    root = Path(records_root) if records_root is not None else settings.records_root
    check_records_volume(
        root,
        pin_path=pin_path or (Path(settings.lifecycle.records_volume_pin) if settings.lifecycle.records_volume_pin else None),
        require_external_check=require_external_check,
        probe_fn=probe_fn,
    )

    managed = bool(employee_id)
    ident = read_install_identity(settings)
    if not managed:
        install_id = ident.install_id if ident is not None else f"pending-{os.getpid()}"
        first_started_at = ident.first_started_at if ident is not None else 0.0
    else:
        install_id = ""
        first_started_at = ident.first_started_at if ident is not None else 0.0

    target_id = employee_id if managed else install_id
    rec_dir = record_dir_for(
        root,
        install_id=None if managed else install_id,
        employee=employee,
        employee_id=employee_id,
    )

    locations = candidate_config_and_state_locations(settings)
    key_names = _discover_key_names(settings) if not managed else []
    kept = [k for k in (keep_keys or []) if k]

    # Classify workspace files without mutating anything.
    try:
        ws_files = _classify_workspace_files(settings, first_started_at)
    except Exception:  # noqa: BLE001
        ws_files = {"atlas_created": [], "changed_by_atlas": [], "changed_while_atlas_worked": [], "not_atlas": []}

    days = retention_days if retention_days is not None else settings.lifecycle.retention_days
    now = time.time()
    delete_by = (datetime.fromtimestamp(now, tz=timezone.utc) + timedelta(days=days)).date().isoformat()

    plan: dict[str, Any] = {
        "schema_version": 1,
        "mode": "managed-employee" if managed else "single-install",
        "status": "planned",
        "created_at": now,
        "install_id": install_id,
        "first_started_at": first_started_at,
        "employee": employee or "",
        "employee_id": employee_id or "",
        "target_id": target_id,
        "records_root": str(root),
        "records_dir": str(rec_dir),
        "export_dir": str(Path(export_dir).resolve(strict=False)) if export_dir else str(rec_dir),
        "retention_days": days,
        "delete_by": delete_by,
        "workspace": str(Path(settings.workspace).resolve(strict=False)),
        "state_dir": str(Path(settings.state_dir).resolve(strict=False)),
        "browser_dir": str(Path(settings.browser_dir).resolve(strict=False)),
        "allowed_roots": [str(Path(r).resolve(strict=False)) for r in settings.allowed_roots()],
        "cockpit_host": settings.web.host,
        "cockpit_port": settings.web.port,
        "locations": locations,
        "key_names": key_names,
        "kept_keys": kept,
        "workspace_files": ws_files,
        "managed": dict(managed_paths or {}),
        "stages": {stage: {"status": "pending"} for stage in STAGES},
        "key_results": {},
        "broker_leases": [],
        "archive": {},
        "audit_checksums": {},
        "human_checklist": [
            "Review and revoke macOS privacy permissions if granted (Accessibility, Automation, Screen Recording, Full Disk Access, Microphone).",
            "Empty any files Atlas previously moved to the Trash if you no longer want them.",
            "Rotate or uninstall long-lived vendor keys/Apps (e.g. GitHub App installation, model provider keys not marked kept).",
            "Remove downloaded tool caches (Playwright browser engine, Whisper speech models) if nothing else uses them.",
        ],
    }
    return plan


def freeze_plan(
    settings,
    plan: dict[str, Any],
    *,
    pin_path: Path | None = None,
    probe_fn: Callable[[Path], VolumeProbeInfo] | None = None,
    require_external_check: bool = False,
    tombstones_path: Path | None = None,
    registry_path: Path | None = None,
    by: str = "terminal",
) -> tuple[dict[str, Any], Path]:
    """Step 1: Re-check volume, write frozen ``offboarding.json``, refuse overwrite, suspend L1."""
    from . import suspension

    records_root = Path(plan["records_root"])
    check_records_volume(
        records_root,
        pin_path=pin_path or (Path(settings.lifecycle.records_volume_pin) if settings.lifecycle.records_volume_pin else None),
        require_external_check=require_external_check,
        probe_fn=probe_fn,
    )

    managed = plan.get("mode") == "managed-employee"
    plan = json.loads(json.dumps(plan))  # deep copy so caller dict is never mutated in place

    if not managed:
        ident = ensure_install_identity(settings)
        plan["install_id"] = ident.install_id
        plan["first_started_at"] = ident.first_started_at
        plan["target_id"] = ident.install_id
        rec_dir = record_dir_for(records_root, install_id=ident.install_id)
        plan["records_dir"] = str(rec_dir)
        if not plan.get("export_dir") or plan["export_dir"].endswith("pending-" + str(os.getpid())):
            plan["export_dir"] = str(rec_dir)
    else:
        rec_dir = record_dir_for(
            records_root,
            employee=plan.get("employee"),
            employee_id=plan.get("employee_id"),
        )
        plan["records_dir"] = str(rec_dir)

    target_id = plan["target_id"]

    if tombstones_path is not None and is_id_offboarded(tombstones_path, target_id):
        raise OffboardError(f"ID {target_id!r} is already permanently offboarded.")

    ensure_records_dir(records_root)
    plan_path = rec_dir / OFFBOARDING_FILENAME

    # Refuse overwrite of existing/completed records; only allow resuming an in-progress plan for the exact same ID.
    if plan_path.exists():
        try:
            existing = json.loads(plan_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise OffboardError(
                f"Existing offboarding record at {plan_path} is unreadable; refusing to overwrite."
            ) from exc
        if not isinstance(existing, dict):
            raise OffboardError(f"Existing offboarding record at {plan_path} is damaged; refusing to overwrite.")
        existing_id = existing.get("employee_id") if managed else existing.get("install_id")
        if existing_id != target_id:
            raise OffboardError(
                f"Records folder {rec_dir} already belongs to a different ID ({existing_id!r}); refusing to overwrite."
            )
        if existing.get("status") == "complete":
            raise OffboardError(
                f"Offboarding for {target_id!r} is already complete at {plan_path}; refusing to overwrite."
            )
        if existing.get("status") != "in progress":
            raise OffboardError(
                f"Unexpected offboarding status {existing.get('status')!r} at {plan_path}; refusing to overwrite."
            )
        # Ensure L1 remains suspended on resume.
        if not suspension.is_suspended(settings):
            suspension.suspend(settings, "offboarding", by=by, trigger="offboarding")
        return existing, plan_path

    # Refuse if directory already exists with files (e.g. archived prior hire collision).
    if rec_dir.exists() and any(rec_dir.iterdir()):
        raise OffboardError(
            f"Records folder {rec_dir} already exists and is non-empty; refusing to overwrite."
        )

    rec_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(rec_dir, 0o700)
        except OSError:
            pass

    plan["status"] = "in progress"
    plan["frozen_at"] = time.time()
    plan["stages"]["freeze_plan"] = {"status": "done", "at": plan["frozen_at"]}
    _atomic_write_json(plan_path, plan)

    # Write per-ID pointer in default records root when using a custom records root,
    # plus a small marker in state_dir so single-install resume() always detects active offboarding
    # even before settings/state are wiped or if offboarding.json is later deleted.
    ptr_payload = {
        "target_id": target_id,
        "plan_path": str(plan_path),
        "records_dir": str(rec_dir),
        "state_dir": plan["state_dir"],
    }
    default_root = settings.records_root
    if Path(records_root).resolve(strict=False) != Path(default_root).resolve(strict=False):
        try:
            ensure_records_dir(default_root)
            ptr = pointer_path_for(default_root, target_id)
            _atomic_write_json(ptr, ptr_payload)
        except OSError:
            pass
    else:
        ptr = pointer_path_for(records_root, target_id)
        _atomic_write_json(ptr, ptr_payload)

    if not managed:
        _atomic_write_json(state_marker_path(settings), {
            "target_id": target_id,
            "plan_path": str(plan_path),
            "records_dir": str(rec_dir),
            "started_at": plan["frozen_at"],
        })

    if managed and registry_path is not None and Path(registry_path).exists():
        _mark_registry_offboarding_started(Path(registry_path), target_id)

    # Suspend Atlas for good with reason "offboarding".
    suspension.suspend(settings, "offboarding", by=by, trigger="offboarding")
    return plan, plan_path


def _mark_registry_offboarding_started(registry_path: Path, employee_id: str) -> None:
    try:
        data = json.loads(registry_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if not isinstance(data, dict):
        return
    employees = data.get("employees")
    if isinstance(employees, dict):
        for entry in employees.values():
            if isinstance(entry, dict) and entry.get("employee_id") == employee_id:
                entry["offboarding_started"] = True
                _atomic_write_json(registry_path, data)
                return


def load_frozen_plan(plan_path: Path) -> dict[str, Any]:
    """Load and validate an existing ``offboarding.json``; raises OffboardError on damage."""
    try:
        data = json.loads(Path(plan_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise OffboardError(f"Offboarding record at {plan_path} could not be read.") from exc
    if not isinstance(data, dict) or "stages" not in data or "status" not in data:
        raise OffboardError(f"Offboarding record at {plan_path} is damaged.")
    return data


def save_frozen_plan(plan_path: Path, plan: dict[str, Any]) -> None:
    _atomic_write_json(Path(plan_path), plan)


def offboarding_block_reason(
    settings,
    *,
    employee_id: str | None = None,
    tombstones_path: Path | None = None,
    registry_path: Path | None = None,
) -> str | None:
    """Return a plain-English reason why ``resume`` must be refused, or None if not offboarding.

    Fails closed when:
    - ``employee_id`` is in ``offboarded-ids.jsonl``;
    - ``registry.json`` marks ``offboarding_started: true`` for ``employee_id``;
    - a state marker or pointer indicates offboarding started, even if ``offboarding.json``
      is missing or damaged;
    - ``offboarding.json`` exists for this install/employee with status ``in progress`` or
      ``complete``, or is unreadable/corrupt.
    """
    if tombstones_path is not None and employee_id and is_id_offboarded(tombstones_path, employee_id):
        return "This employee has been permanently offboarded and cannot be resumed."

    if registry_path is not None and employee_id and Path(registry_path).exists():
        try:
            reg = json.loads(Path(registry_path).read_text(encoding="utf-8"))
            for entry in (reg.get("employees") or {}).values():
                if isinstance(entry, dict) and entry.get("employee_id") == employee_id and entry.get("offboarding_started"):
                    return "Offboarding has started for this employee; Atlas cannot be resumed."
        except (OSError, ValueError, TypeError):
            return "The employee registry could not be read; resume is refused."

    candidate_plans: list[Path] = []
    marker_present = False

    marker = state_marker_path(settings)
    if marker.exists():
        marker_present = True
        try:
            mdata = json.loads(marker.read_text(encoding="utf-8"))
            if isinstance(mdata, dict) and mdata.get("plan_path"):
                candidate_plans.append(Path(mdata["plan_path"]))
            else:
                return "Offboarding record marker is damaged; Atlas cannot be resumed."
        except (OSError, ValueError, TypeError):
            return "Offboarding record marker could not be read; Atlas cannot be resumed."

    ident = read_install_identity(settings)
    target_id = employee_id or (ident.install_id if ident is not None else "")
    rec_root = settings.records_root
    resolved_state = str(Path(settings.state_dir).resolve(strict=False))

    if target_id:
        ptr = pointer_path_for(rec_root, target_id)
        if ptr.exists():
            marker_present = True
            try:
                pdata = json.loads(ptr.read_text(encoding="utf-8"))
                if isinstance(pdata, dict) and pdata.get("plan_path"):
                    p = Path(pdata["plan_path"])
                    if p not in candidate_plans:
                        candidate_plans.append(p)
                else:
                    return "Offboarding pointer is damaged; Atlas cannot be resumed."
            except (OSError, ValueError, TypeError):
                return "Offboarding pointer could not be read; Atlas cannot be resumed."

        direct = rec_root / target_id / OFFBOARDING_FILENAME
        if direct.exists() and direct not in candidate_plans:
            candidate_plans.append(direct)

    # After Step 6 wipes state_dir (including install.json), match any pointer in records_root
    # created for this state_dir so resume stays refused even if Step 7 failed after wipe.
    if rec_root.is_dir():
        for ptr in sorted(rec_root.glob(f"{POINTER_PREFIX}*")):
            if not ptr.is_file():
                continue
            try:
                pdata = json.loads(ptr.read_text(encoding="utf-8"))
            except (OSError, ValueError, TypeError):
                continue
            if not isinstance(pdata, dict):
                continue
            if pdata.get("state_dir") == resolved_state:
                marker_present = True
                if pdata.get("plan_path"):
                    p = Path(pdata["plan_path"])
                    if p not in candidate_plans:
                        candidate_plans.append(p)

    if marker_present and not candidate_plans:
        return "Offboarding was started, but its record is missing; Atlas cannot be resumed."

    for plan_path in candidate_plans:
        if not plan_path.exists():
            if marker_present:
                return "Offboarding was started, but offboarding.json is missing; Atlas cannot be resumed."
            continue
        try:
            data = json.loads(plan_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return "The offboarding record is damaged or unreadable; Atlas cannot be resumed."
        if not isinstance(data, dict):
            return "The offboarding record is damaged; Atlas cannot be resumed."
        st = data.get("status")
        if st == "complete":
            return "Offboarding is complete; this Atlas install cannot be resumed."
        if st == "in progress":
            return "Offboarding is in progress; Atlas cannot be resumed."
        return f"Offboarding record has unexpected status ({st!r}); Atlas cannot be resumed."

    return None
