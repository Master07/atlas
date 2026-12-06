"""Offboarding Step 0 (plan), Step 1 (freeze + suspend), pointers, and tombstones (L2a)."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import time
from contextlib import contextmanager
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


_held_target_locks = threading.local()


def _preserve_leaf_path(p: Path) -> str:
    """Resolve ancestor directories without following a symlink/junction at the final leaf."""
    expanded = Path(os.path.expanduser(str(p)))
    if not expanded.name:
        return str(expanded.resolve(strict=False))
    return str(expanded.parent.resolve(strict=False) / expanded.name)


def _target_lock_dir(fallback_root: Path) -> Path:
    """Return a user-private directory outside the wipe tree and independent of ``--records-dir``.

    Ensures concurrent runs for the same target using different ``--records-dir`` values serialize
    on the exact same lock file. Falls back to ``fallback_root`` if the temp dir cannot be verified.
    """
    uid = os.getuid() if hasattr(os, "getuid") else 0
    cand = Path(tempfile.gettempdir()) / f"atlas-offboard-locks-{uid}"
    try:
        cand.mkdir(parents=True, exist_ok=True)
        if _is_link_or_junction_plan(cand):
            return fallback_root
        if os.name != "nt":
            st = os.lstat(cand)
            if st.st_uid != uid or not os.path.isdir(cand):
                return fallback_root
            try:
                os.chmod(cand, 0o700)
            except OSError:
                pass
        return cand
    except OSError:
        return fallback_root


def _is_link_or_junction_plan(path: Path) -> bool:
    if os.path.islink(path):
        return True
    isj = getattr(os.path, "isjunction", None)
    if isj is not None:
        try:
            return bool(isj(path))
        except OSError:
            pass
    return False


@contextmanager
def target_offboard_lock(
    records_root: Path,
    *,
    employee_id: str | None = None,
    state_dir: str | Path = "",
):
    """Serialize concurrent offboarding runs for the same target independently of ``--records-dir``.

    Keyed by ``employee_id`` for managed employees or normalized ``state_dir`` hash for
    single-install targets so concurrent runs (even with different ``--records-dir`` values)
    share the exact same lock. Re-entrant within the same thread.
    """
    root = Path(records_root).expanduser().resolve(strict=False)
    ensure_records_dir(root)
    lock_dir = _target_lock_dir(root)
    if employee_id:
        safe_key = f"emp-{hashlib.sha256(employee_id.encode('utf-8')).hexdigest()[:16]}"
    else:
        norm_state = os.path.normcase(str(Path(os.path.expanduser(str(state_dir))).resolve(strict=False)))
        safe_key = f"state-{hashlib.sha256(norm_state.encode('utf-8')).hexdigest()[:16]}"
    lock_path = lock_dir / f".offboard-{safe_key}.lock"
    lock_id = str(lock_path)
    held: set[str] | None = getattr(_held_target_locks, "paths", None)
    if held is None:
        held = set()
        _held_target_locks.paths = held
    if lock_id in held:
        yield
        return
    with exclusive_lock(lock_path):
        held.add(lock_id)
        try:
            yield
        finally:
            held.discard(lock_id)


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


def check_id_offboarded(tombstones_path: Path, target_id: str) -> tuple[bool, bool, str]:
    """Validate ``offboarded-ids.jsonl`` and report ``(ledger_ok, found, detail)``.

    Separates "ID was found" from "ledger could not be read or parsed" so:
    - admission checks can fail closed (`not ledger_ok or found`), while
    - Step 6/7 offboarding halts cleanly on a damaged/unreadable ledger instead of assuming retirement.
    """
    p = Path(tombstones_path)
    if not p.exists():
        return True, False, "tombstones ledger not created yet"
    try:
        lines = p.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        return False, False, f"could not read tombstones ledger {p}: {exc}"
    found = False
    for idx, line in enumerate(lines, start=1):
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError as exc:
            return False, False, f"corrupt JSON in tombstones ledger {p}:{idx}: {exc}"
        if not isinstance(row, dict):
            return False, False, f"non-object entry in tombstones ledger {p}:{idx}"
        if row.get("employee_id") == target_id:
            found = True
    return True, found, "found" if found else "not found"


def is_id_offboarded(tombstones_path: Path, target_id: str) -> bool:
    """True if ``target_id`` appears in ``offboarded-ids.jsonl``; fails closed on corrupt/unreadable file."""
    ok_ledger, found, _detail = check_id_offboarded(tombstones_path, target_id)
    return (not ok_ledger) or found


def _target_temp_uid(*, managed: bool, employee: str = "") -> int | None:
    """Return the POSIX UID that owns temp entries for this offboarding target, or None on Windows/missing user."""
    if os.name == "nt":
        return None
    if managed:
        if not employee:
            return None
        try:
            import pwd
            return pwd.getpwnam(f"_atlas_{employee}").pw_uid
        except (ImportError, KeyError):
            return -1  # Employee OS user does not exist -> matches no temp entries
    return os.getuid() if hasattr(os, "getuid") else None


def discover_target_temp_paths(
    *,
    managed: bool,
    employee: str = "",
    temp_root: Path | None = None,
    prefixes: tuple[str, ...] = ("atlas-tool-", "atlas-voice-", "atlas-stt-"),
) -> list[str]:
    """Discover temporary Atlas paths belonging specifically to this offboarding target."""
    troot = Path(temp_root) if temp_root is not None else Path(tempfile.gettempdir())
    if not troot.is_dir():
        return []
    want_uid = _target_temp_uid(managed=managed, employee=employee)
    if want_uid == -1:
        return []
    found: list[str] = []
    try:
        for entry in sorted(troot.iterdir(), key=lambda x: x.name):
            if not any(entry.name.startswith(pfx) for pfx in prefixes):
                continue
            if want_uid is not None:
                try:
                    if os.lstat(entry).st_uid != want_uid:
                        continue
                except OSError:
                    continue
            found.append(str(entry))
    except OSError:
        return []
    return found


def _platform_default_records_root() -> Path:
    return Path(os.path.expanduser(str(Path.home() / "AtlasRecords"))).resolve(strict=False)


def find_existing_in_progress_plan(
    settings,
    *,
    records_root: Path | None = None,
    employee_id: str | None = None,
    target_id: str | None = None,
    plan_state_dir: str | None = None,
) -> tuple[dict[str, Any], Path] | None:
    """Recover an existing in-progress frozen plan via durable pointers (survives state_dir & config wipe)."""
    leaf_state = _preserve_leaf_path(Path(settings.state_dir))
    resolved_state = str(Path(settings.state_dir).resolve(strict=False))
    roots_to_check: list[Path] = []
    for cand in (records_root, settings.records_root, _platform_default_records_root()):
        if cand is not None:
            p = Path(cand).expanduser().resolve(strict=False)
            if p not in roots_to_check:
                roots_to_check.append(p)

    fallback_single_install: list[tuple[dict[str, Any], Path]] = []

    for root in roots_to_check:
        if not root.is_dir():
            continue
        for ptr in sorted(root.glob(f"{POINTER_PREFIX}*")):
            if not ptr.is_file():
                continue
            try:
                pdata = json.loads(ptr.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(pdata, dict):
                continue
            plan_path = Path(str(pdata.get("plan_path", "")))
            if not plan_path.is_file():
                continue
            try:
                plan_data = json.loads(plan_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not (isinstance(plan_data, dict) and plan_data.get("status") == "in progress"):
                continue

            if employee_id:
                if pdata.get("target_id") == employee_id:
                    return plan_data, plan_path
            else:
                if target_id and (pdata.get("target_id") == target_id or plan_data.get("target_id") == target_id):
                    return plan_data, plan_path
                if plan_state_dir and pdata.get("state_dir") == plan_state_dir:
                    return plan_data, plan_path
                if pdata.get("state_dir") in (leaf_state, resolved_state):
                    return plan_data, plan_path
                # After custom config.toml is deleted in Step 6, a bare retry (`records_root is None` and
                # empty config `records_dir`) sees the default state_dir instead of the deleted custom
                # state_dir; only match when the caller's state_dir has no install.json of its own AND
                # either default_state_dir or workspace matches the frozen plan.
                if (
                    records_root is None
                    and not settings.lifecycle.records_dir
                    and plan_data.get("mode") == "single-install"
                    and not os.path.exists(str(pdata.get("state_dir", "")))
                    and not (Path(settings.state_dir) / "install.json").exists()
                    and (
                        pdata.get("default_state_dir") in (leaf_state, resolved_state)
                        or pdata.get("workspace") == str(Path(settings.workspace).resolve(strict=False))
                    )
                ):
                    pair = (plan_data, plan_path)
                    if all(existing_p != plan_path for _, existing_p in fallback_single_install):
                        fallback_single_install.append(pair)

    if not employee_id and len(fallback_single_install) == 1:
        return fallback_single_install[0]
    return None


def _key_roles_for(settings) -> dict[str, str]:
    """Map configured secret env names to their logical verification role."""
    from ..providers import PROVIDERS

    roles: dict[str, str] = {}
    for pname, spec in PROVIDERS.items():
        env = spec.get("api_key_env")
        if env:
            roles[env] = pname
    if settings.web.token_env:
        roles[settings.web.token_env] = "web"
    if settings.telegram.token_env:
        roles[settings.telegram.token_env] = "telegram"
    return roles


def _discover_key_names(settings) -> list[str]:
    """Return every key *name* Atlas knows about (never values)."""
    from ..secrets import known_secret_names, read_key_name_index

    names: list[str] = []
    for n in [*known_secret_names(settings), *read_key_name_index(settings)]:
        if n and n not in names:
            names.append(n)
    locs = candidate_config_and_state_locations(settings)
    env_files = [Path(p) for p in locs["extra_files"] if Path(p).name == ".env"]
    for sf in locs.get("shared_env_files") or []:
        sp = Path(sf)
        if sp.is_file() and sp not in env_files:
            env_files.append(sp)
    for cdir in locs["config_dirs"]:
        cand = Path(cdir) / ".env"
        if cand.is_file() and cand not in env_files:
            env_files.append(cand)
    # Only harvest Atlas-recognized or known-indexed keys from shared repo .env files;
    # harvest all keys from Atlas's own config-dir .env files using python-dotenv's parser.
    from dotenv import dotenv_values

    shared_set = {str(Path(p).resolve(strict=False)) for p in (locs.get("shared_env_files") or [])}
    atlas_known = set(names)
    for ef in env_files:
        is_shared = str(ef.resolve(strict=False)) in shared_set
        try:
            parsed = dotenv_values(ef)
        except OSError:
            continue
        for k in parsed.keys():
            if not k or k in names:
                continue
            if is_shared and k not in atlas_known and not k.startswith("ATLAS_"):
                continue
            names.append(k)
    return names


def _classify_workspace_files(settings, first_started_at: float) -> dict[str, Any]:
    """Classify files in workspace/allowed roots using the L2b file record."""
    from .file_record import classify_tracked_files

    return classify_tracked_files(settings, first_started_at=first_started_at)


def _path_is_within(child: Path, parent: Path) -> bool:
    c = Path(os.path.normcase(str(child.resolve(strict=False))))
    p = Path(os.path.normcase(str(parent.resolve(strict=False))))
    return c == p or p in c.parents


def _validate_destinations_outside_wipe(
    records_dir: Path,
    export_dir: Path,
    *,
    state_dir: Path,
    browser_dir: Path,
    workspace: Path,
    locations: dict[str, list[str]],
    managed: dict[str, Any],
    pin_path: Path | None = None,
) -> None:
    """Refuse records_dir, export_dir, or records_volume_pin if inside a folder Step 6 will wipe."""
    wipe_dirs: list[Path] = [
        state_dir,
        browser_dir,
        workspace / "memory",
        workspace / "skills",
        workspace / "tasks",
    ]
    for group in ("config_dirs", "state_dirs", "legacy_dirs"):
        for d in locations.get(group) or []:
            wipe_dirs.append(Path(d))
    for d in managed.get("owner_dirs") or []:
        wipe_dirs.append(Path(d))

    targets: list[tuple[str, Path]] = [("records_dir", records_dir), ("export_dir", export_dir)]
    if pin_path is not None:
        targets.append(("records_volume_pin", pin_path))
    for label, dest in targets:
        for wdir in wipe_dirs:
            if _path_is_within(dest, wdir):
                raise OffboardError(
                    f"{label} ({dest}) is inside wipe target {wdir}; choose a path outside Atlas's wiped folders."
                )
        for ef in locations.get("extra_files") or []:
            if _path_is_within(dest, Path(ef)):
                raise OffboardError(
                    f"{label} ({dest}) matches wiped file {ef}; choose a path outside Atlas's wiped files."
                )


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
    # Pass raw `records_root` (`None` when omitted by caller) so bare configless retry recovery
    # distinguishes an omitted root from an explicit `--records-dir` override.
    recovered = find_existing_in_progress_plan(settings, records_root=records_root, employee_id=employee_id)
    if recovered is not None:
        root = Path(recovered[0]["records_root"]).expanduser().resolve(strict=False)
    else:
        root = (
            Path(records_root).expanduser().resolve(strict=False)
            if records_root is not None
            else settings.records_root.resolve(strict=False)
        )

    frozen_pin_str = recovered[0].get("records_volume_pin", "") if recovered is not None else ""
    effective_pin = (
        pin_path
        or (Path(frozen_pin_str) if frozen_pin_str else None)
        or (Path(settings.lifecycle.records_volume_pin) if settings.lifecycle.records_volume_pin else None)
    )
    resolved_pin = effective_pin.expanduser().resolve(strict=False) if effective_pin is not None else None
    check_records_volume(
        root,
        pin_path=resolved_pin,
        require_external_check=require_external_check,
        probe_fn=probe_fn,
    )

    if recovered is not None:
        existing = json.loads(json.dumps(recovered[0]))
        req_kept = [k for k in (keep_keys or []) if k]
        if req_kept:
            existing_kept = list(existing.get("kept_keys") or [])
            added_kept = [k for k in req_kept if k not in existing_kept]
            if added_kept:
                wipe_status = (existing.get("stages") or {}).get("wipe", {}).get("status", "pending")
                if wipe_status in ("started", "done", "failed"):
                    raise OffboardError(
                        "Cannot change --keep-key after wipe has started; re-run `atlas offboard` without changing --keep-key."
                    )
                existing["pending_keep_keys"] = sorted(set(existing.get("pending_keep_keys") or []) | set(added_kept))
        return existing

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
    resolved_export = Path(export_dir).resolve(strict=False) if export_dir else rec_dir

    locations = candidate_config_and_state_locations(settings)
    # Keep only existing config/legacy dirs in wipe targets (always keep active state_dir)
    if not managed:
        locations = {
            "config_dirs": [d for d in locations["config_dirs"] if os.path.lexists(d)],
            "state_dirs": [d for d in locations["state_dirs"] if os.path.lexists(d) or d == _preserve_leaf_path(Path(settings.state_dir))],
            "legacy_dirs": [d for d in locations["legacy_dirs"] if os.path.lexists(d)],
            "legacy_workspaces": [d for d in (locations.get("legacy_workspaces") or []) if os.path.lexists(d)],
            "extra_files": [f for f in locations["extra_files"] if os.path.lexists(f)],
            "shared_env_files": [f for f in (locations.get("shared_env_files") or []) if os.path.lexists(f)],
        }
    else:
        locations = {
            "config_dirs": [],
            "state_dirs": [],
            "legacy_dirs": [],
            "legacy_workspaces": [],
            "extra_files": [],
            "shared_env_files": [],
        }

    _validate_destinations_outside_wipe(
        rec_dir,
        resolved_export,
        state_dir=Path(settings.state_dir),
        browser_dir=Path(_preserve_leaf_path(Path(settings.browser_dir))),
        workspace=Path(settings.workspace),
        locations=locations,
        managed=dict(managed_paths or {}),
        pin_path=resolved_pin,
    )

    key_names = _discover_key_names(settings) if not managed else []
    key_roles = _key_roles_for(settings) if not managed else {}
    kept = [k for k in (keep_keys or []) if k]

    try:
        ws_files = _classify_workspace_files(settings, first_started_at)
    except Exception:  # noqa: BLE001
        ws_files = {
            "atlas_created": [],
            "atlas_created_dirs": [],
            "atlas_created_identities": {},
            "changed_by_atlas": [],
            "changed_while_atlas_worked": [],
            "not_atlas": [],
        }

    # Capture audit chain anchor for Step 7 verification before certifying (respecting no-follow on state_dir).
    from .. import audit as audit_mod
    state_dir_leaf = Path(_preserve_leaf_path(Path(settings.state_dir)))
    state_is_link = os.path.islink(state_dir_leaf) or bool(getattr(os.path, "isjunction", lambda _p: False)(state_dir_leaf))
    if state_is_link:
        audit_anchor = {"ok": True, "detail": "state_dir is a link", "count": 0, "first_hash": "", "last_hash": ""}
    else:
        chain_ok, chain_detail, chain_count, first_h, last_h = audit_mod.verify_chain(settings)
        audit_anchor = {
            "ok": chain_ok,
            "detail": chain_detail,
            "count": chain_count,
            "first_hash": first_h,
            "last_hash": last_h,
        }

    days = retention_days if retention_days is not None else settings.lifecycle.retention_days
    now = time.time()
    delete_by = (datetime.fromtimestamp(now, tz=timezone.utc) + timedelta(days=days)).date().isoformat()

    temp_paths = discover_target_temp_paths(
        managed=managed,
        employee=employee or "",
        temp_root=Path(managed_paths["temp_dir"]) if managed and (managed_paths or {}).get("temp_dir") else None,
    )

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
        "records_volume_pin": str(resolved_pin) if resolved_pin is not None else "",
        "export_dir": str(resolved_export),
        "retention_days": days,
        "delete_by": delete_by,
        "workspace": str(Path(settings.workspace).resolve(strict=False)),
        "state_dir": _preserve_leaf_path(Path(settings.state_dir)),
        "browser_dir": _preserve_leaf_path(Path(settings.browser_dir)),
        "browser_dir_resolved": str(Path(settings.browser_dir).resolve(strict=False)),
        "allowed_roots": [str(Path(r).resolve(strict=False)) for r in settings.allowed_roots()],
        "cockpit_host": settings.web.host,
        "cockpit_port": settings.web.port,
        "locations": locations,
        "temp_paths": temp_paths,
        "key_names": key_names,
        "key_roles": key_roles,
        "kept_keys": kept,
        "workspace_files": ws_files,
        "managed": dict(managed_paths or {}),
        "stages": {stage: {"status": "pending"} for stage in STAGES},
        "key_results": {},
        "broker_leases": [],
        "archive": {},
        "audit_anchor": audit_anchor,
        "audit_checksums": {},
        "skipped_replaced_files": [],
        "omitted_binary_files": [],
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

    records_root = Path(plan["records_root"]).expanduser().resolve(strict=False)
    plan = json.loads(json.dumps(plan))
    plan["records_root"] = str(records_root)
    effective_pin = (
        pin_path
        or (Path(plan["records_volume_pin"]) if plan.get("records_volume_pin") else None)
        or (Path(settings.lifecycle.records_volume_pin) if settings.lifecycle.records_volume_pin else None)
    )
    resolved_pin = effective_pin.expanduser().resolve(strict=False) if effective_pin is not None else None
    if resolved_pin is not None:
        plan["records_volume_pin"] = str(resolved_pin)
    check_records_volume(
        records_root,
        pin_path=resolved_pin,
        require_external_check=require_external_check,
        probe_fn=probe_fn,
    )

    managed = plan.get("mode") == "managed-employee"

    def _apply_pending_keep_keys(existing_plan: dict[str, Any], existing_path: Path) -> None:
        pending_keep = [k for k in (plan.get("pending_keep_keys") or []) if k]
        if not pending_keep:
            return
        wipe_status = (existing_plan.get("stages") or {}).get("wipe", {}).get("status", "pending")
        if wipe_status in ("started", "done", "failed"):
            raise OffboardError("Cannot change --keep-key after wipe has started.")
        cur_kept = list(existing_plan.get("kept_keys") or [])
        changed = False
        for k in pending_keep:
            if k not in cur_kept:
                cur_kept.append(k)
                changed = True
        if changed:
            existing_plan["kept_keys"] = cur_kept
            existing_plan["keep_keys_updated_at"] = time.time()
            save_frozen_plan(existing_path, existing_plan)

    with target_offboard_lock(
        records_root,
        employee_id=plan.get("employee_id") if managed else None,
        state_dir=plan.get("state_dir") or settings.state_dir,
    ):
        # First check if an in-progress frozen plan already exists (survives state_dir wipe AND post-Step-6 ID retirement).
        recovered = find_existing_in_progress_plan(
            settings,
            records_root=None if (plan.get("status") != "in progress" and not settings.lifecycle.records_dir) else records_root,
            employee_id=plan.get("employee_id") if managed else None,
            target_id=plan.get("target_id") if plan.get("status") == "in progress" else None,
            plan_state_dir=plan.get("state_dir") if plan.get("status") == "in progress" else None,
        )
        if recovered is not None:
            existing, existing_path = recovered
            _apply_pending_keep_keys(existing, existing_path)
            wipe_done = (existing.get("stages") or {}).get("wipe", {}).get("status") == "done"
            if not wipe_done and not suspension.is_suspended(settings):
                suspension.suspend(settings, "offboarding", by=by, trigger="offboarding")
            return existing, existing_path

        # If a concurrent run already completed offboarding under another --records-dir, refuse cleanly!
        completed_block = offboarding_block_reason(
            settings,
            employee_id=plan.get("employee_id") if managed else None,
            tombstones_path=tombstones_path,
            registry_path=registry_path,
        )
        if completed_block is not None and "complete" in completed_block.lower():
            raise OffboardError(f"Offboarding is already complete ({completed_block}); refusing to overwrite.")

        plan = json.loads(json.dumps(plan))
        plan.pop("pending_keep_keys", None)

        if not managed:
            ident = ensure_install_identity(settings)
            plan["install_id"] = ident.install_id
            plan["first_started_at"] = ident.first_started_at
            plan["target_id"] = ident.install_id
            rec_dir = record_dir_for(records_root, install_id=ident.install_id)
            old_rec_dir = plan.get("records_dir", "")
            plan["records_dir"] = str(rec_dir)
            if not plan.get("export_dir") or plan["export_dir"] == old_rec_dir:
                plan["export_dir"] = str(rec_dir)
        else:
            rec_dir = record_dir_for(
                records_root,
                employee=plan.get("employee"),
                employee_id=plan.get("employee_id"),
            )
            plan["records_dir"] = str(rec_dir)

        _validate_destinations_outside_wipe(
            Path(plan["records_dir"]),
            Path(plan["export_dir"]),
            state_dir=Path(plan["state_dir"]),
            browser_dir=Path(plan["browser_dir"]),
            workspace=Path(plan["workspace"]),
            locations=plan.get("locations") or {},
            managed=plan.get("managed") or {},
            pin_path=resolved_pin,
        )

        target_id = plan["target_id"]
        ensure_records_dir(records_root)
        plan_path = rec_dir / OFFBOARDING_FILENAME

        # Check existing plan_path BEFORE checking tombstones so an in-progress managed offboarding
        # that already retired its ID in Step 6 can finish Steps 7 & 8 cleanly!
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
            _apply_pending_keep_keys(existing, plan_path)
            if not suspension.is_suspended(settings):
                suspension.suspend(settings, "offboarding", by=by, trigger="offboarding")
            return existing, plan_path

        # Brand-new offboarding: refuse if this ID is already retired in offboarded-ids.jsonl.
        if tombstones_path is not None and is_id_offboarded(tombstones_path, target_id):
            raise OffboardError(f"ID {target_id!r} is already permanently offboarded.")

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

        # Serialize writing durable offboarding markers with suspension.resume() under the suspension lock.
        with suspension._lock_file(settings):
            _atomic_write_json(plan_path, plan)

            from ..platform import current as current_platform

            ptr_payload: dict[str, Any] = {
                "target_id": target_id,
                "mode": plan.get("mode", "single-install"),
                "plan_path": str(plan_path),
                "records_dir": str(rec_dir),
                "state_dir": plan["state_dir"],
                "workspace": plan["workspace"],
            }
            if not managed:
                ptr_payload["default_state_dir"] = str(current_platform().state_dir().resolve(strict=False))
            ptr_roots: list[Path] = [Path(records_root).resolve(strict=False)]
            for extra_root in (settings.records_root, _platform_default_records_root()):
                er = Path(extra_root).resolve(strict=False)
                if er not in ptr_roots:
                    ptr_roots.append(er)
            for proot in ptr_roots:
                try:
                    ensure_records_dir(proot)
                    _atomic_write_json(pointer_path_for(proot, target_id), ptr_payload)
                except OSError:
                    pass

            if not managed:
                _atomic_write_json(state_marker_path(settings), {
                    "target_id": target_id,
                    "plan_path": str(plan_path),
                    "records_dir": str(rec_dir),
                    "started_at": plan["frozen_at"],
                })

            if managed and registry_path is not None and Path(registry_path).exists():
                _mark_registry_offboarding_started(Path(registry_path), target_id)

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

    Uses low-level ``os.path`` / ``os.scandir`` calls so background watcher threads
    stay fast and never perturb ``pathlib.Path`` counters on other threads.
    """
    if tombstones_path is not None and employee_id and is_id_offboarded(tombstones_path, employee_id):
        return "This employee has been permanently offboarded and cannot be resumed."

    if registry_path is not None and employee_id and os.path.exists(registry_path):
        try:
            with open(registry_path, "r", encoding="utf-8") as fh:
                reg = json.load(fh)
            for entry in (reg.get("employees") or {}).values():
                if isinstance(entry, dict) and entry.get("employee_id") == employee_id and entry.get("offboarding_started"):
                    return "Offboarding has started for this employee; Atlas cannot be resumed."
        except (OSError, ValueError, TypeError):
            return "The employee registry could not be read; resume is refused."

    candidate_plans: list[str] = []
    marker_present = False

    state_str = os.path.abspath(os.path.expanduser(str(settings.state_dir)))
    marker_str = os.path.join(state_str, "offboarding-pointer.json")
    if os.path.exists(marker_str):
        marker_present = True
        try:
            with open(marker_str, "r", encoding="utf-8") as fh:
                mdata = json.load(fh)
            if isinstance(mdata, dict) and mdata.get("plan_path"):
                candidate_plans.append(str(mdata["plan_path"]))
            else:
                return "Offboarding record marker is damaged; Atlas cannot be resumed."
        except (OSError, ValueError, TypeError):
            return "Offboarding record marker could not be read; Atlas cannot be resumed."

    ident = read_install_identity(settings)
    target_id = employee_id or (ident.install_id if ident is not None else "")
    rec_dir_cfg = settings.lifecycle.records_dir
    rec_root_str = (
        os.path.realpath(os.path.expanduser(rec_dir_cfg))
        if rec_dir_cfg
        else os.path.realpath(os.path.join(os.path.expanduser("~"), "AtlasRecords"))
    )
    resolved_state = os.path.realpath(state_str)
    resolved_workspace = os.path.realpath(os.path.abspath(os.path.expanduser(str(settings.workspace))))

    if target_id:
        ptr_str = os.path.join(rec_root_str, f"{POINTER_PREFIX}{target_id}")
        if os.path.exists(ptr_str):
            marker_present = True
            try:
                with open(ptr_str, "r", encoding="utf-8") as fh:
                    pdata = json.load(fh)
                if isinstance(pdata, dict) and pdata.get("plan_path"):
                    p = str(pdata["plan_path"])
                    if p not in candidate_plans:
                        candidate_plans.append(p)
                else:
                    return "Offboarding pointer is damaged; Atlas cannot be resumed."
            except (OSError, ValueError, TypeError):
                return "Offboarding pointer could not be read; Atlas cannot be resumed."

        direct_str = os.path.join(rec_root_str, target_id, OFFBOARDING_FILENAME)
        if os.path.exists(direct_str) and direct_str not in candidate_plans:
            candidate_plans.append(direct_str)

    if os.path.isdir(rec_root_str):
        try:
            with os.scandir(rec_root_str) as it:
                for entry in it:
                    if not entry.name.startswith(POINTER_PREFIX) or not entry.is_file():
                        continue
                    try:
                        with open(entry.path, "r", encoding="utf-8") as fh:
                            pdata = json.load(fh)
                    except (OSError, ValueError, TypeError):
                        continue
                    if not isinstance(pdata, dict):
                        continue
                    if employee_id:
                        exact_match = pdata.get("target_id") == employee_id
                    else:
                        ptr_state = pdata.get("state_dir")
                        ptr_state_real = os.path.realpath(ptr_state) if isinstance(ptr_state, str) and ptr_state else ""
                        exact_match = ptr_state in (resolved_state, state_str) or (ptr_state_real and ptr_state_real == resolved_state)
                    # Fallback for single-install whose config was wiped (selecting a custom state_dir):
                    # only match when the loaded state_dir has no install.json of its own AND the frozen
                    # offboarding.json still exists, avoiding false positives on unrelated installs.
                    fallback_match = False
                    if (
                        not exact_match
                        and not employee_id
                        and ident is None
                        and pdata.get("mode", "single-install") == "single-install"
                        and isinstance(pdata.get("plan_path"), str)
                        and os.path.exists(pdata["plan_path"])
                    ):
                        ptr_def_state = pdata.get("default_state_dir") or ""
                        ptr_ws = pdata.get("workspace") or ""
                        if ptr_def_state and (
                            ptr_def_state in (resolved_state, state_str)
                            or os.path.realpath(ptr_def_state) == resolved_state
                        ):
                            fallback_match = True
                        elif ptr_ws and os.path.realpath(ptr_ws) == resolved_workspace:
                            fallback_match = True
                    if exact_match or fallback_match:
                        marker_present = True
                        if pdata.get("plan_path"):
                            p = str(pdata["plan_path"])
                            if p not in candidate_plans:
                                candidate_plans.append(p)
        except OSError:
            pass

    if marker_present and not candidate_plans:
        return "Offboarding was started, but its record is missing; Atlas cannot be resumed."

    for plan_str in candidate_plans:
        if not os.path.exists(plan_str):
            if marker_present:
                return "Offboarding was started, but offboarding.json is missing; Atlas cannot be resumed."
            continue
        try:
            with open(plan_str, "r", encoding="utf-8") as fh:
                data = json.load(fh)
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
