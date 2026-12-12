"""Owner-only `atlas emp` lifecycle CLI operations and `emp-worker` runner (A2, E1, E3b, E3c)."""
from __future__ import annotations

import dataclasses
import getpass
import json
import contextlib
import os
import shutil
import socket
import stat
import tempfile
import threading
import time
from decimal import Decimal
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from .hire import HireSpec, ModelPriceSpec, hire_spec_from_envelope, load_and_verify_hire, sign_and_write_hire
from .provisioning import EmployeeAccountHook, allocate_account_ids, verify_isolation
from .registry import EmployeeSuspensionStore, OwnerRegistry
from .report import build_provisioning_report, render_provisioning_report_text, write_provisioning_report
from .runtime_guard import _make_readonly_task_counter, _resolve_expected_owner_uid
from .signing import DecisionSigner, DecisionVerifier, KeyStore, KeychainKeyStore, load_owner_keys, validate_safe_identifier
from .templates import JUNO_PILOT_TEMPLATE, compile_role_template
from .tripwire import (
    LATCH_FILENAME,
    arm_tripwire_token,
    clear_tripwire_append_flag,
    ensure_tripwire_events_file,
    read_tripwire_events,
)
from .worker import EmployeeWorker

if TYPE_CHECKING:
    from ..broker import OwnerKeyBroker
    from .protocol import ControlSocketServer

_ACTIVE_BROKERS_LOCK = threading.Lock()
_ACTIVE_BROKERS: dict[tuple[Path, str], Any] = {}
_ACTIVE_SERVERS_LOCK = threading.Lock()
_ACTIVE_SERVERS: dict[tuple[Path, str], Any] = {}


def _registry_base_key(base_dir: Path) -> Path:
    return Path(base_dir).resolve(strict=False)


def register_active_owner_broker(base_dir: Path, employee_id: str, broker: Any) -> None:
    """Register the live in-process `OwnerKeyBroker` so offboarding drains real in-flight calls."""
    key = (_registry_base_key(base_dir), str(employee_id))
    with _ACTIVE_BROKERS_LOCK:
        _ACTIVE_BROKERS[key] = broker


def unregister_active_owner_broker(
    base_dir: Path, employee_id: str, broker: Any | None = None
) -> None:
    """Unregister a stopped in-process `OwnerKeyBroker` (only if matching when `broker` is given)."""
    key = (_registry_base_key(base_dir), str(employee_id))
    with _ACTIVE_BROKERS_LOCK:
        if broker is None or _ACTIVE_BROKERS.get(key) is broker:
            _ACTIVE_BROKERS.pop(key, None)


def get_active_owner_broker(base_dir: Path, employee_id: str) -> Any | None:
    """Return the live registered `OwnerKeyBroker` for `(base_dir, employee_id)`, or None."""
    key = (_registry_base_key(base_dir), str(employee_id))
    with _ACTIVE_BROKERS_LOCK:
        return _ACTIVE_BROKERS.get(key)


def register_active_control_server(base_dir: Path, employee: str, server: Any) -> None:
    """Register a running owner `ControlSocketServer` for non-disruptive live status queries."""
    key = (_registry_base_key(base_dir), str(employee))
    with _ACTIVE_SERVERS_LOCK:
        _ACTIVE_SERVERS[key] = server


def unregister_active_control_server(
    base_dir: Path, employee: str, server: Any | None = None
) -> None:
    """Unregister a stopped owner `ControlSocketServer`."""
    key = (_registry_base_key(base_dir), str(employee))
    with _ACTIVE_SERVERS_LOCK:
        if server is None or _ACTIVE_SERVERS.get(key) is server:
            _ACTIVE_SERVERS.pop(key, None)


def get_active_control_server(base_dir: Path, employee: str) -> Any | None:
    """Return the live registered `ControlSocketServer` for `(base_dir, employee)`, or None."""
    key = (_registry_base_key(base_dir), str(employee))
    with _ACTIVE_SERVERS_LOCK:
        return _ACTIVE_SERVERS.get(key)


def _control_socket_has_active_listener(socket_path: Path) -> bool:
    """True if an active AF_UNIX listener is bound at `socket_path` (fails closed on probe error)."""
    try:
        st = os.lstat(socket_path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    if not stat.S_ISSOCK(st.st_mode):
        return False
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(0.25)
        sock.connect(str(socket_path))
        return True
    except (FileNotFoundError, ConnectionRefusedError, NotADirectoryError):
        return False
    except OSError:
        return True
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _service_lock_is_held(lock_path: Path) -> bool:
    """True when the owner service lock file is actively held by another live process."""
    if not lock_path.exists():
        return False
    try:
        import fcntl
    except ImportError:
        return False
    try:
        fd = os.open(lock_path, os.O_RDONLY)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        except OSError:
            return False
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        return False
    finally:
        os.close(fd)


def assert_owner_cli_account(*, username: str | None = None, uid: int | None = None) -> str:
    """Refuse running owner-side `atlas emp` commands from root or any `_atlas_*` service account."""
    if username is None:
        try:
            import pwd

            eff_uid = os.geteuid() if uid is None else int(uid)
            resolved_user = pwd.getpwuid(eff_uid).pw_name
        except Exception:  # noqa: BLE001
            resolved_user = getpass.getuser()
    else:
        resolved_user = str(username).strip()

    eff_uid_val = os.geteuid() if uid is None else int(uid)
    if eff_uid_val == 0 and username is None:
        raise PermissionError("Owner CLI commands cannot run as root")
    if resolved_user == "root" or resolved_user.startswith("_atlas_"):
        raise PermissionError(
            f"Owner CLI commands must run under the owner account, not {resolved_user!r}"
        )
    return resolved_user


def _default_signing_key_id(trust_keys_path: Path, explicit_key_id: str | None = None) -> str:
    """Resolve an active non-revoked Ed25519 owner signing key ID from `owner-keys.json`."""
    if explicit_key_id:
        return explicit_key_id
    keys = load_owner_keys(trust_keys_path)
    for kid, rec in keys.items():
        if rec.algorithm == "ed25519" and rec.revoked_at is None and rec.revoked_at_seq is None:
            return kid
    raise ValueError(f"No active Ed25519 owner signing keys found in {trust_keys_path}")


def _employee_paths(base_dir: Path, employee: str) -> dict[str, Path]:
    validate_safe_identifier(employee, "employee")
    base = Path(base_dir)
    emp_root = base / "employees" / employee
    return {
        "base": base,
        "trust_keys": base / "trust" / "owner-keys.json",
        "owner_control": base / "control",
        "owner_suspensions": base / "control" / "suspensions",
        "owner_keys_dir": base / "control" / "keys",
        "registry": base / "control" / "employees.json",
        "offboarded_ids": base / "control" / "offboarded-ids.jsonl",
        "emp_root": emp_root,
        "control_dir": emp_root / "control",
        "decisions": emp_root / "control" / "decisions.jsonl",
        "hire_json": emp_root / "control" / "hire.json",
        "config_toml": emp_root / "control" / "config.toml",
        "suspension": emp_root / "control" / "suspension.json",
        "tripwire_dir": emp_root / "tripwire",
        "armed_dir": emp_root / "tripwire" / "armed",
        "events_jsonl": emp_root / "tripwire" / "events.jsonl",
        "work_dir": emp_root / "work",
        "run_dir": base / "run" / employee,
        "socket": base / "run" / employee / "control.sock",
        "report": emp_root / "control" / "provisioning-report.json",
    }


def _safe_exists(path: Path) -> bool:
    try:
        return path.exists()
    except OSError:
        return False


def _arm_state_path(base_dir: Path, employee_id: str) -> Path:
    safe_id = validate_safe_identifier(employee_id, "employee_id")
    return Path(base_dir) / "control" / "arm-state" / f"{safe_id}.json"


def emp_status(
    *,
    employee: str,
    base_dir: Path = Path("/Library/Atlas"),
    owner: str | None = None,
    control_server: Any | None = None,
) -> dict[str, Any]:
    """Return owner-verified status of an employee from signed decisions, registry, and live server if running."""
    owner_name = assert_owner_cli_account(username=owner)
    paths = _employee_paths(base_dir, employee)
    registry = OwnerRegistry(paths["registry"])
    entry = registry.get(employee)
    out: dict[str, Any] = {
        "employee": employee,
        "owner": owner_name,
        "registered": entry is not None,
        "employee_id": entry.employee_id if entry is not None else "",
        "role": entry.role if entry is not None else "",
        "status": "unprovisioned",
    }
    if paths["trust_keys"].exists() and paths["decisions"].exists():
        try:
            owner_uid = _resolve_expected_owner_uid(paths["control_dir"], paths["trust_keys"])
            task_counter = _make_readonly_task_counter(
                paths["owner_control"] / "task-starts.db", owner_uid
            )
            emp_id_hint = out["employee_id"]
            if not emp_id_hint and paths["hire_json"].is_file():
                try:
                    hire_doc = json.loads(paths["hire_json"].read_text(encoding="utf-8"))
                    if isinstance(hire_doc, dict):
                        emp_id_hint = str(hire_doc.get("employee_id") or "")
                except (OSError, ValueError):
                    emp_id_hint = ""
            susp_store: EmployeeSuspensionStore | None = None
            pre_susp = None
            susp_count: int | None = None
            if emp_id_hint:
                owner_susp_hint = paths["owner_suspensions"] / f"{emp_id_hint}.json"
                if paths["suspension"].exists() or owner_susp_hint.exists():
                    susp_store = EmployeeSuspensionStore(
                        owner_suspensions_dir=paths["owner_suspensions"],
                        owner_keys_path=paths["trust_keys"],
                        key_store=KeychainKeyStore(),
                        key_id="",
                    )
                    pre_susp = susp_store.read_authoritative(
                        employee=employee,
                        employee_id=emp_id_hint,
                        employee_suspension_path=paths["suspension"],
                        expected_owner_uid=owner_uid,
                    )
                    if not pre_susp.fail_closed:
                        susp_count = int(pre_susp.count)

            hire = load_and_verify_hire(
                control_dir=paths["control_dir"],
                owner_keys_path=paths["trust_keys"],
                decisions_path=paths["decisions"],
                hire_json_path=paths["hire_json"],
                config_path=paths["config_toml"],
                offboarded_ids_path=paths["offboarded_ids"],
                expected_owner_uid=owner_uid,
                task_counter=task_counter,
                owner_verified_suspensions_since_hire=susp_count,
            )
            out["status"] = hire.effective_state.status
            out["employee_id"] = out["employee_id"] or hire.spec.employee_id
            out["role"] = out["role"] or hire.spec.role
            out["autonomy_level"] = hire.effective_state.autonomy_level
            out["valid_until"] = hire.spec.valid_until
            owner_susp_file = paths["owner_suspensions"] / f"{hire.spec.employee_id}.json"
            if paths["suspension"].exists() or owner_susp_file.exists():
                if pre_susp is not None and emp_id_hint == hire.spec.employee_id:
                    susp = pre_susp
                else:
                    if susp_store is None:
                        susp_store = EmployeeSuspensionStore(
                            owner_suspensions_dir=paths["owner_suspensions"],
                            owner_keys_path=paths["trust_keys"],
                            key_store=KeychainKeyStore(),
                            key_id="",
                        )
                    susp = susp_store.read_authoritative(
                        employee=employee,
                        employee_id=hire.spec.employee_id,
                        employee_suspension_path=paths["suspension"],
                        expected_owner_uid=owner_uid,
                    )
                if susp.fail_closed or susp.suspended:
                    out["status"] = "suspended"
                    out["suspension_reason"] = susp.reason
        except Exception as exc:  # noqa: BLE001
            out["status"] = "invalid"
            out["detail"] = str(exc)
    srv = control_server if control_server is not None else get_active_control_server(paths["base"], employee)
    if srv is not None:
        try:
            out["live"] = srv.request_worker("status", {}, timeout=2.0)
        except Exception as exc:  # noqa: BLE001
            out["live_error"] = str(exc)
    elif paths["socket"].exists():
        out["control_socket_present"] = True
    return out


def emp_summary(
    *,
    employee: str,
    base_dir: Path = Path("/Library/Atlas"),
    hours: int = 24,
    owner: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Return an owner-record-derived summary dict + plain-English digest for `atlas emp summary`."""
    from .daily_summary import (
        build_employee_daily_summary,
        daily_summary_to_dict,
        render_daily_summary_text,
    )

    assert_owner_cli_account(username=owner)
    summary = build_employee_daily_summary(
        employee=employee,
        base_dir=base_dir,
        hours=hours,
        now=now,
    )
    out = daily_summary_to_dict(summary)
    out["text"] = render_daily_summary_text(summary)
    return out


def emp_open(*, employee: str, base_dir: Path = Path("/Library/Atlas")) -> Path:
    """Resolve and validate the owner-accessible employee work directory path for opening."""
    assert_owner_cli_account()
    paths = _employee_paths(base_dir, employee)
    if not paths["work_dir"].exists():
        raise FileNotFoundError(f"Employee work directory does not exist: {paths['work_dir']}")
    return paths["work_dir"]


def emp_hire(
    *,
    employee: str,
    client: str,
    role: str = "swe",
    listed_people: tuple[int, ...] = (),
    targets: tuple[str, ...] = (),
    monthly_budget_usd: Decimal | None = None,
    duration_days: int = 30,
    key_id: str | None = None,
    key_store: KeyStore | None = None,
    base_dir: Path = Path("/Library/Atlas"),
    apply_provisioning_report: bool = False,
    role_pack_source: Path | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Compile role settings, sign the role pack and the initial hire decision in `<owner>`.

    The role pack (`role_pack_source`, default the checkout's `role-packs/juno`) is signed with the
    same owner key as the hire, installed read-only at `control/role-pack/`, and its manifest hash
    becomes the hire record's `role_pack_sha256` (E7).
    """
    owner_name = assert_owner_cli_account()
    paths = _employee_paths(base_dir, employee)
    from .hire_attempt import hire_lock

    with hire_lock(paths["owner_control"], employee):
        return _emp_hire_locked(
            paths=paths, owner_name=owner_name, employee=employee, client=client, role=role,
            listed_people=listed_people, targets=targets, monthly_budget_usd=monthly_budget_usd,
            duration_days=duration_days, key_id=key_id, key_store=key_store,
            apply_provisioning_report=apply_provisioning_report, role_pack_source=role_pack_source, now=now,
        )


def _emp_hire_locked(
    *,
    paths: dict[str, Path],
    owner_name: str,
    employee: str,
    client: str,
    role: str,
    listed_people: tuple[int, ...],
    targets: tuple[str, ...],
    monthly_budget_usd: Decimal | None,
    duration_days: int,
    key_id: str | None,
    key_store: KeyStore | None,
    apply_provisioning_report: bool,
    role_pack_source: Path | None,
    now: int | None,
) -> dict[str, Any]:
    """`emp_hire` while holding the per-employee hire lock: nothing else can hire this employee now."""
    from .hire_attempt import recover_interrupted_hire

    recovered = recover_interrupted_hire(
        paths, employee=employee, arm_state_for=lambda old_id: _arm_state_path(paths["base"], old_id)
    )
    if (
        paths["hire_json"].exists()
        or paths["decisions"].exists()
        or paths["config_toml"].exists()
        or paths["suspension"].exists()
    ):
        raise FileExistsError(
            f"Employee {employee!r} already exists at {paths['control_dir']}; "
            "refusing to overwrite an existing hire"
        )
    existing_entry = OwnerRegistry(paths["registry"]).get(employee)
    if existing_entry is not None and existing_entry.status != "offboarded":
        raise FileExistsError(
            f"Employee {employee!r} is already registered (employee_id={existing_entry.employee_id}, "
            f"status={existing_entry.status}); offboard before hiring again"
        )
    ts = int(time.time()) if now is None else int(now)
    if role not in ("swe", JUNO_PILOT_TEMPLATE.role):
        raise ValueError(f"Unsupported employee role template: {role!r}")
    tpl = JUNO_PILOT_TEMPLATE
    budget = monthly_budget_usd if monthly_budget_usd is not None else tpl.monthly_budget_usd
    effective_tpl = dataclasses.replace(tpl, monthly_budget_usd=budget)
    emp_id = f"emp_{employee}_{ts}"

    # Validate signing prerequisites and compiled spec in memory BEFORE writing any disk state.
    verifier = DecisionVerifier(paths["trust_keys"])
    eff_key_store = key_store if key_store is not None else KeychainKeyStore()
    signer = DecisionSigner(eff_key_store, verifier)
    eff_key_id = _default_signing_key_id(paths["trust_keys"], key_id)
    preview = compile_role_template(
        effective_tpl,
        employee=employee,
        employee_id=emp_id,
        base_dir=paths["base"],
        output_path=None,
    )
    from .role_pack_install import default_role_pack_source, install_role_pack, stage_signed_role_pack

    pack_dir = paths["control_dir"] / "role-pack"
    if pack_dir.is_symlink():
        raise FileExistsError(f"{pack_dir} is a link; refusing to hire over it")
    staging_root = Path(tempfile.mkdtemp(prefix="atlas-role-pack-"))
    try:
        result = _hire_with_staged_pack(
            staging_root, paths=paths, employee=employee, emp_id=emp_id, owner_name=owner_name, client=client,
            listed_people=listed_people, targets=targets, budget=budget, effective_tpl=effective_tpl,
            preview=preview, role_pack_source=role_pack_source, eff_key_store=eff_key_store,
            eff_key_id=eff_key_id, signer=signer, duration_days=duration_days,
            apply_provisioning_report=apply_provisioning_report, ts=ts,
            stage=stage_signed_role_pack, install=install_role_pack, default_source=default_role_pack_source,
        )
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)
    if recovered is not None:
        result["recovered_interrupted_hire"] = recovered
    return result


def _hire_with_staged_pack(
    staging_root: Path,
    *,
    paths: dict[str, Path],
    employee: str,
    emp_id: str,
    owner_name: str,
    client: str,
    listed_people: Any,
    targets: Any,
    budget: Decimal,
    effective_tpl: Any,
    preview: Any,
    role_pack_source: Path | None,
    eff_key_store: Any,
    eff_key_id: str,
    signer: Any,
    duration_days: int,
    apply_provisioning_report: bool,
    ts: int,
    stage: Any,
    install: Any,
    default_source: Any,
) -> dict[str, Any]:
    """The disk-writing half of `emp_hire`. `staging_root` is removed by the caller whatever happens.

    The role pack is installed before the hire is signed, so an interruption never leaves a hire with
    no pack. A durable in-progress marker (`hire_attempt`) is written before anything else and removed
    last, so the next attempt can put an interrupted one aside. On failure this undoes only what this
    attempt wrote, and puts back a pack it moved aside, byte for byte (E7).
    """
    from .hire_attempt import begin_attempt, discard, finish_attempt, note_step, read_attempt, remove_tree_or_move_aside

    staged_pack_dir = staging_root / "pack"
    staged_pack_dir.mkdir(mode=0o755)
    staged_pack = stage(
        Path(role_pack_source) if role_pack_source is not None else default_source("juno"),
        staged_pack_dir,
        pack_id="juno",
        version=effective_tpl.template_version,
        role=effective_tpl.role,
        tools=list(effective_tpl.tool_allowlist),
        key_store=eff_key_store,
        owner_keys_path=paths["trust_keys"],
        key_id=eff_key_id,
        now=ts,
    )
    spec = HireSpec(
        employee=employee,
        employee_id=emp_id,
        role=effective_tpl.role,
        client=client,
        owner=owner_name,
        listed_people=tuple(listed_people) or (1,),
        targets=tuple(targets) or ("local/practice",),
        model=effective_tpl.model,
        model_price_usd=effective_tpl.model_price_usd,
        monthly_budget_usd=budget,
        tool_allowlist=effective_tpl.tool_allowlist,
        config_sha256=preview.config_sha256,
        role_pack_sha256=staged_pack.manifest_sha256,
        issued_at=ts,
        valid_until=ts + int(duration_days) * 86400,
    )

    emp_root_existed = paths["emp_root"].exists()
    control_dir_existed = paths["control_dir"].exists()
    armed_dir_existed = paths["armed_dir"].exists()
    events_existed = paths["events_jsonl"].exists()
    arm_state = _arm_state_path(paths["base"], emp_id)
    owner_susp = paths["owner_suspensions"] / f"{emp_id}.json"
    pack_dir = paths["control_dir"] / "role-pack"
    reports = (paths["report"], paths["control_dir"] / "provisioning-report.txt")
    reports_existed = {r: r.exists() or r.is_symlink() for r in reports}
    # Anything already there, broken links included, is never this attempt's to remove or archive.
    control_files = [paths["config_toml"], paths["hire_json"], paths["decisions"], paths["suspension"], *reports]
    existed_before = {p.name for p in control_files if p.exists() or p.is_symlink()}
    token_path = paths["armed_dir"] / "token.json"
    token_existed = token_path.exists() or token_path.is_symlink()
    leftover_pack = pack_dir  # replaced by the attempt's own backup name once the attempt is recorded
    pack_moved_aside = False
    pack_installed = False
    began = False
    published = False
    try:
        preexisting = sorted(existed_before | ({"token.json"} if token_existed else set()))
        if pack_dir.exists() or pack_dir.is_symlink():
            preexisting.append("role-pack")
        attempt = begin_attempt(paths["control_dir"], employee=employee, employee_id=emp_id, started_at=ts,
                                preexisting=preexisting)
        began = True
        leftover_pack = paths["control_dir"] / attempt["pack_backup"]
        if pack_dir.exists() or pack_dir.is_symlink():
            # No hire exists (checked above), so this is what an interrupted hire left behind.
            note_step(paths["control_dir"], attempt, "move_old_pack")
            os.replace(pack_dir, leftover_pack)
            pack_moved_aside = True
        # From here anything at role-pack/ is this attempt's (an older pack was moved aside above), so a
        # failure inside the installer, even after it renamed the new pack into place, is undone.
        note_step(paths["control_dir"], attempt, "install_pack")
        pack_installed = True
        install(
            staged_pack_dir,
            pack_dir,
            owner_keys_path=paths["trust_keys"],
            expected_manifest_sha256=staged_pack.manifest_sha256,
            now=ts,
        )
        note_step(paths["control_dir"], attempt, "write_config")
        compiled = compile_role_template(
            effective_tpl,
            employee=employee,
            employee_id=emp_id,
            base_dir=paths["base"],
            output_path=paths["config_toml"],
        )
        note_step(paths["control_dir"], attempt, "sign_hire")
        hire_res = sign_and_write_hire(
            control_dir=paths["control_dir"],
            decisions_path=paths["decisions"],
            signer=signer,
            key_id=eff_key_id,
            spec=spec,
            compiled_config_path=paths["config_toml"],
        )
        paths["armed_dir"].mkdir(parents=True, exist_ok=True)
        paths["work_dir"].mkdir(parents=True, exist_ok=True)
        ensure_tripwire_events_file(paths["events_jsonl"], set_uappnd=False)
        note_step(paths["control_dir"], attempt, "arm")
        arm_tripwire_token(
            paths["armed_dir"],
            key_store=eff_key_store,
            owner_keys_path=paths["trust_keys"],
            key_id=eff_key_id,
            employee_id=emp_id,
            armed_for_seq=int(hire_res.envelope["seq"]),
            armed_for_suspension_count=0,
            issued_at=ts,
            owner_arm_state_path=arm_state,
        )
        paths["owner_suspensions"].mkdir(parents=True, exist_ok=True)
        susp_store = EmployeeSuspensionStore(
            owner_suspensions_dir=paths["owner_suspensions"],
            owner_keys_path=paths["trust_keys"],
            key_store=eff_key_store,
            key_id=eff_key_id,
        )
        note_step(paths["control_dir"], attempt, "suspension")
        susp_store.write_state(
            employee=employee,
            employee_id=emp_id,
            employee_suspension_path=paths["suspension"],
            suspended=False,
            reason="Active probation",
            by="terminal",
            trigger="hire",
            count=0,
            decision_seq=int(hire_res.envelope["seq"]),
            since=ts,
        )
        try:
            note_step(paths["control_dir"], attempt, "published")  # the hire can run from here
        except BaseException:
            # The record may have landed even if syncing its folder failed: then it is published.
            with contextlib.suppress(Exception):
                published = "published" in ((read_attempt(paths["control_dir"]) or {}).get("steps") or [])
            raise
        published = True
        report_path: Path | None = None
        if apply_provisioning_report:
            note_step(paths["control_dir"], attempt, "report")
            ids = allocate_account_ids(employee=employee)
            iso = verify_isolation(employee=employee, owner=owner_name, base_dir=paths["base"])
            rep = build_provisioning_report(
                hire=load_and_verify_hire(
                    control_dir=paths["control_dir"],
                    owner_keys_path=paths["trust_keys"],
                    decisions_path=paths["decisions"],
                    hire_json_path=paths["hire_json"],
                    config_path=paths["config_toml"],
                    now=ts,
                ),
                compiled=compiled,
                account_ids=ids,
                isolation=iso,
            )
            write_provisioning_report(
                rep, json_path=paths["report"], text_path=paths["control_dir"] / "provisioning-report.txt"
            )
            report_path = paths["report"]
    except BaseException as exc:
        if published:
            # The hire can run: a later failure (the provisioning report, say) never undoes it. Its marker
            # stays so the next hire attempt finishes it in place (and removes the older pack, if any).
            exc.add_note(
                f"The hire of {employee!r} is in place and can run; only a step after it failed. "
                "Running the hire command again finishes it and then reports that the employee already exists."
            )
            raise
        rollback_complete = True
        if not events_existed:
            try:
                clear_tripwire_append_flag(paths["events_jsonl"])
            except OSError:
                pass
        if not emp_root_existed:
            shutil.rmtree(paths["emp_root"], ignore_errors=True)
        else:
            if not control_dir_existed:
                shutil.rmtree(paths["control_dir"], ignore_errors=True)
            else:
                # Safe to remove: the hire lock is held and these were checked absent before this attempt.
                created = [p for p in control_files if p.name not in existed_before]
                for ctrl_artifact in created:
                    try:
                        ctrl_artifact.unlink()
                    except FileNotFoundError:
                        pass
                    except OSError:
                        rollback_complete = False
                try:
                    if pack_installed:
                        remove_tree_or_move_aside(pack_dir, paths["control_dir"] / f".role-pack.failed-{ts}")
                    if pack_moved_aside:
                        os.replace(leftover_pack, pack_dir)
                except OSError as restore_err:
                    rollback_complete = False
                    exc.add_note(
                        f"The role pack that was installed before this hire could not be put back "
                        f"({restore_err}); it is kept at {leftover_pack}."
                    )
                if began and rollback_complete:
                    try:
                        finish_attempt(paths["control_dir"])
                    except OSError:
                        pass
            if not armed_dir_existed:
                shutil.rmtree(paths["armed_dir"], ignore_errors=True)
            elif not token_existed:
                try:
                    token_path.unlink()
                except OSError:
                    pass
            if not events_existed:
                try:
                    paths["events_jsonl"].unlink()
                except OSError:
                    pass
        for owner_artifact in (arm_state, owner_susp):
            try:
                owner_artifact.unlink()
            except OSError:
                pass
        raise
    kept_backup = None
    if pack_moved_aside and not discard(leftover_pack):
        kept_backup = str(leftover_pack)  # couldn't be removed; reported, never blocks the finished hire
    finish_attempt(paths["control_dir"])
    return {
        "older_pack_kept_at": kept_backup,
        "employee": employee,
        "employee_id": emp_id,
        "seq": int(hire_res.envelope["seq"]),
        "config_path": str(paths["config_toml"]),
        "hire_json_path": str(paths["hire_json"]),
        "role_pack_sha256": staged_pack.manifest_sha256,
        "report_path": str(report_path) if report_path else None,
    }


def emp_suspend(
    *,
    employee: str,
    reason: str = "Owner suspended employee via CLI",
    key_id: str | None = None,
    key_store: KeyStore | None = None,
    base_dir: Path = Path("/Library/Atlas"),
    now: int | None = None,
    broker: Any = None,
    control_server: Any = None,
) -> dict[str, Any]:
    """Write a signed owner suspension record and suspend any live broker/worker."""
    assert_owner_cli_account()
    paths = _employee_paths(base_dir, employee)
    verifier = DecisionVerifier(paths["trust_keys"])
    hire = load_and_verify_hire(
        control_dir=paths["control_dir"],
        owner_keys_path=paths["trust_keys"],
        decisions_path=paths["decisions"],
        hire_json_path=paths["hire_json"],
        require_active=False,
    )
    eff_key_store = key_store if key_store is not None else KeychainKeyStore()
    eff_key_id = _default_signing_key_id(paths["trust_keys"], key_id)
    store = EmployeeSuspensionStore(
        owner_suspensions_dir=paths["owner_suspensions"],
        owner_keys_path=paths["trust_keys"],
        key_store=eff_key_store,
        key_id=eff_key_id,
    )
    prev = store.read_authoritative(
        employee=employee,
        employee_id=hire.spec.employee_id,
        employee_suspension_path=paths["suspension"],
    )
    ts = int(time.time()) if now is None else int(now)
    live_broker = (
        broker
        if broker is not None
        else get_active_owner_broker(paths["base"], hire.spec.employee_id)
    )
    live_server = (
        control_server
        if control_server is not None
        else get_active_control_server(paths["base"], employee)
    )
    if live_broker is not None:
        live_broker.suspend_employee(hire.spec.employee_id, reason=reason, trigger="owner")
        rec = json.loads(paths["suspension"].read_text(encoding="utf-8"))
    else:
        rec = store.write_state(
            employee=employee,
            employee_id=hire.spec.employee_id,
            employee_suspension_path=paths["suspension"],
            suspended=True,
            reason=reason,
            by="terminal",
            trigger="",
            count=(0 if prev.fail_closed else prev.count) + 1,
            decision_seq=int(hire.envelope["seq"]),
            since=ts,
        )
    if live_server is not None:
        live_server.push_to_worker("suspend", {"reason": reason, "signed_state": rec})
    if live_broker is None and live_server is None and _control_socket_has_active_listener(paths["socket"]):
        raise RuntimeError(
            f"Signed suspension was persisted for {employee!r}, but an active external control process "
            f"is listening on {paths['socket']}; stop or signal the live control service to cancel "
            "in-flight calls and revoke leases"
        )
    return rec


def emp_resume(
    *,
    employee: str,
    reason: str,
    duration_seconds: int = 3600,
    key_id: str | None = None,
    key_store: KeyStore | None = None,
    base_dir: Path = Path("/Library/Atlas"),
    now: int | None = None,
    broker: Any = None,
    control_server: Any = None,
) -> dict[str, Any]:
    """Sign a resume decision, clear suspension state, and notify live broker/worker."""
    assert_owner_cli_account()
    ttl = int(duration_seconds)
    if ttl <= 0 or ttl > 3600:
        raise ValueError("duration_seconds must be between 1 and 3600 seconds")
    paths = _employee_paths(base_dir, employee)
    verifier = DecisionVerifier(paths["trust_keys"])
    hire = load_and_verify_hire(
        control_dir=paths["control_dir"],
        owner_keys_path=paths["trust_keys"],
        decisions_path=paths["decisions"],
        hire_json_path=paths["hire_json"],
        require_active=False,
    )
    live_broker = (
        broker
        if broker is not None
        else get_active_owner_broker(paths["base"], hire.spec.employee_id)
    )
    live_server = (
        control_server
        if control_server is not None
        else get_active_control_server(paths["base"], employee)
    )
    if live_broker is None and _control_socket_has_active_listener(paths["socket"]):
        raise RuntimeError(
            f"Active owner control process is listening on {paths['socket']}; "
            "run resume through the live control service so the running OwnerKeyBroker clears its suspended state"
        )
    eff_key_store = key_store if key_store is not None else KeychainKeyStore()
    eff_key_id = _default_signing_key_id(paths["trust_keys"], key_id)
    signer = DecisionSigner(eff_key_store, verifier)
    store = EmployeeSuspensionStore(
        owner_suspensions_dir=paths["owner_suspensions"],
        owner_keys_path=paths["trust_keys"],
        key_store=eff_key_store,
        key_id=eff_key_id,
    )
    prev = store.read_authoritative(
        employee=employee,
        employee_id=hire.spec.employee_id,
        employee_suspension_path=paths["suspension"],
    )
    if prev.fail_closed:
        raise ValueError("Employee suspension record failed verification; cannot resume")
    ts = int(time.time()) if now is None else int(now)
    ack_hashes = list(prev.acknowledged_tripwire_hashes)
    scan = (
        read_tripwire_events(paths["events_jsonl"], acknowledged_hashes=frozenset(ack_hashes))
        if paths["events_jsonl"].exists()
        else None
    )
    has_unack_events = bool(scan and (scan.unacknowledged_hashes or scan.tripwires))
    latch_path = paths["work_dir"] / LATCH_FILENAME
    latch_present = os.path.lexists(latch_path)
    token_disarmed = paths["armed_dir"].exists() and not (paths["armed_dir"] / "token.json").exists()
    has_local_tripwire = has_unack_events or latch_present or token_disarmed
    if not prev.suspended:
        if not has_local_tripwire:
            raise ValueError("Employee is not currently suspended; cannot resume an active employee")
        last_trip = scan.tripwires[-1] if scan and scan.tripwires else {}
        raw_trip_ts = last_trip.get("ts") if isinstance(last_trip, dict) else None
        trip_ts = int(raw_trip_ts) if isinstance(raw_trip_ts, (int, float)) and int(raw_trip_ts) <= ts else ts
        trip_trigger = str(last_trip.get("trigger") or "canary") if isinstance(last_trip, dict) else "canary"
        trip_reason = (
            str(last_trip.get("detail") or "Local tripwire tripped")
            if isinstance(last_trip, dict)
            else "Local tripwire tripped"
        )
        store.write_state(
            employee=employee,
            employee_id=hire.spec.employee_id,
            employee_suspension_path=paths["suspension"],
            suspended=True,
            reason=trip_reason,
            by="trigger",
            trigger=trip_trigger,
            count=int(prev.count) + 1,
            decision_seq=int(hire.envelope["seq"]),
            since=trip_ts,
            history=list(prev.history),
            acknowledged_tripwire_hashes=ack_hashes,
        )
        prev = store.read_authoritative(
            employee=employee,
            employee_id=hire.spec.employee_id,
            employee_suspension_path=paths["suspension"],
        )
    if prev.fail_closed or int(prev.count) < 1:
        raise ValueError("Employee has no valid suspension record to resume from")
    if scan is not None:
        for h in scan.unacknowledged_hashes:
            if h not in ack_hashes:
                ack_hashes.append(h)
    paths["armed_dir"].mkdir(parents=True, exist_ok=True)
    ensure_tripwire_events_file(paths["events_jsonl"], set_uappnd=False)
    env = signer.append_decision(
        paths["decisions"],
        key_id=eff_key_id,
        employee=employee,
        employee_id=hire.spec.employee_id,
        kind="resume",
        payload={
            "reason": reason,
            "resumes_suspension_count": int(prev.count),
            "resumes_since": int(prev.since if prev.since is not None else ts),
            "after_trigger": str(prev.trigger or ""),
        },
        now=ts,
        valid_until=ts + ttl,
    )
    arm_tripwire_token(
        paths["armed_dir"],
        key_store=eff_key_store,
        owner_keys_path=paths["trust_keys"],
        key_id=eff_key_id,
        employee_id=hire.spec.employee_id,
        armed_for_seq=int(env["seq"]),
        armed_for_suspension_count=int(prev.count),
        issued_at=ts,
        owner_arm_state_path=_arm_state_path(paths["base"], hire.spec.employee_id),
    )
    cleared_rec = store.write_state(
        employee=employee,
        employee_id=hire.spec.employee_id,
        employee_suspension_path=paths["suspension"],
        suspended=False,
        reason="",
        by="terminal",
        trigger="",
        count=int(prev.count),
        decision_seq=int(env["seq"]),
        since=None,
        history=list(prev.history),
        acknowledged_tripwire_hashes=ack_hashes,
    )
    if os.path.lexists(latch_path):
        os.unlink(latch_path)
    if live_broker is not None:
        live_broker.resume_employee(hire.spec.employee_id)
    if live_server is not None:
        live_server.push_to_worker("resume", {"decision": env, "signed_state": cleared_rec})
    return env


def _employee_settings_from_hire_spec(employee: str, paths: dict[str, Path], spec: HireSpec) -> Any:
    """Build isolated employee Settings purely from verified hire spec and provisioned paths."""
    from ..config import EmployeeRuntimeConfig, LifecycleConfig, ModelPrice, PolicyConfig, Settings

    return Settings(
        workspace=paths["work_dir"],
        state_dir=paths["control_dir"],
        model=spec.model,
        lifecycle=LifecycleConfig(
            monthly_budget_usd=float(spec.monthly_budget_usd),
            budget_auto_rearm=False,
        ),
        policy=PolicyConfig(
            shell_sandbox="employee",
            tool_allowlist=list(spec.tool_allowlist),
            allow_roots=[paths["work_dir"]],
        ),
        employee=EmployeeRuntimeConfig(
            enabled=True,
            employee_id=spec.employee_id,
            name=employee,
            task_dir=paths["work_dir"],
            tmp_dir=paths["emp_root"] / "tmp",
            runtime_dir=paths["base"] / "runtime",
            employee_root=paths["emp_root"],
            model_price_usd=ModelPrice(
                input=float(spec.model_price_usd.input),
                cached_input=float(spec.model_price_usd.cached_input),
                output=float(spec.model_price_usd.output),
                cache_write=(
                    float(spec.model_price_usd.cache_write)
                    if spec.model_price_usd.cache_write is not None
                    else None
                ),
            ),
        ),
    )


def _employee_settings_from_hire(employee: str, paths: dict[str, Path], hire: Any) -> Any:
    """Build isolated employee Settings purely from verified hire metadata and provisioned paths."""
    return _employee_settings_from_hire_spec(employee, paths, hire.spec)


def _find_in_progress_offboard_plan(
    employee: str,
    paths: dict[str, Path],
    records_root: Path | None,
) -> dict[str, Any] | None:
    """Scan retained records roots for an in-progress managed-employee offboarding plan."""
    roots: list[Path] = []
    if records_root is not None:
        roots.append(Path(records_root).expanduser().resolve(strict=False))
    else:
        for cand in (Path.home() / "AtlasRecords", paths["base"] / "records"):
            resolved = cand.expanduser().resolve(strict=False)
            if resolved not in roots:
                roots.append(resolved)

    best_score = -1.0
    best_plan: dict[str, Any] | None = None
    for root in roots:
        emp_rec_dir = root / employee
        if not emp_rec_dir.is_dir() or emp_rec_dir.is_symlink():
            continue
        try:
            children = sorted(emp_rec_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for child in children:
            if child.is_symlink() or not child.is_dir():
                continue
            plan_path = child / "offboarding.json"
            if plan_path.is_symlink() or not plan_path.is_file():
                continue
            try:
                data = json.loads(plan_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            if data.get("mode") != "managed-employee" or data.get("employee") != employee:
                continue
            if data.get("status") == "complete":
                continue
            try:
                score = float(data.get("created_at") or plan_path.stat().st_mtime)
            except (OSError, TypeError, ValueError):
                score = 0.0
            if score >= best_score:
                best_score = score
                best_plan = data
    return best_plan


def _load_employee_hire_for_offboard(
    employee: str,
    paths: dict[str, Path],
    *,
    records_root: Path | None = None,
) -> tuple[HireSpec, Path, dict[str, Any] | None]:
    """Load verified hire metadata, recovering from owner-retained records when post-wipe."""
    in_progress = _find_in_progress_offboard_plan(employee, paths, records_root)
    if paths["hire_json"].exists() and paths["decisions"].exists():
        hire = load_and_verify_hire(
            control_dir=paths["control_dir"],
            owner_keys_path=paths["trust_keys"],
            decisions_path=paths["decisions"],
            hire_json_path=paths["hire_json"],
            require_active=False,
        )
        return hire.spec, paths["decisions"], in_progress

    verifier = DecisionVerifier(paths["trust_keys"])
    emp_id = ""
    reg_entry = OwnerRegistry(paths["registry"]).get(employee)
    if in_progress is not None and isinstance(in_progress.get("employee_id"), str):
        emp_id = str(in_progress["employee_id"])
        if reg_entry is not None and reg_entry.employee_id and reg_entry.employee_id != emp_id:
            raise ValueError(
                f"Employee ID mismatch between registry ({reg_entry.employee_id}) "
                f"and offboarding plan ({emp_id})"
            )
    elif reg_entry is not None and reg_entry.employee_id:
        emp_id = reg_entry.employee_id

    candidate_files: list[Path] = []
    if emp_id:
        safe_id = validate_safe_identifier(emp_id, "employee_id")
        cand = paths["owner_control"] / "decisions" / f"{safe_id}.jsonl"
        if not cand.is_file() or cand.is_symlink():
            raise FileNotFoundError(
                f"Cannot resume offboarding for {employee!r}: retained owner decisions file missing at {cand}"
            )
        candidate_files = [cand]
    else:
        dec_dir = paths["owner_control"] / "decisions"
        if dec_dir.is_dir() and not dec_dir.is_symlink():
            candidate_files = sorted(
                (p for p in dec_dir.glob("*.jsonl") if p.is_file() and not p.is_symlink()),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )

    for dec_file in candidate_files:
        res, chain = verifier.load_and_verify_decisions_file(dec_file)
        if not res.ok or not chain:
            if emp_id:
                raise ValueError(f"Retained owner decisions file failed verification ({res.code}): {res.detail}")
            continue
        if any(e.get("kind") == "offboard" for e in chain) and not emp_id:
            continue
        hire_envs = [e for e in chain if e.get("kind") == "hire" and e.get("employee") == employee]
        if not hire_envs:
            continue
        latest_hire = hire_envs[-1]
        if emp_id and latest_hire.get("employee_id") != emp_id:
            raise ValueError(
                f"Retained owner decisions file {dec_file} employee_id "
                f"{latest_hire.get('employee_id')!r} != expected {emp_id!r}"
            )
        return hire_spec_from_envelope(latest_hire), dec_file, in_progress

    raise FileNotFoundError(
        f"No active hire or retained owner-controlled offboarding record found for employee {employee!r}"
    )


def build_owner_broker_for_employee(
    *,
    employee: str,
    base_dir: Path = Path("/Library/Atlas"),
    key_id: str | None = None,
    key_store: KeyStore | None = None,
    kek_store: Any = None,
    records_root: Path | None = None,
) -> Any:
    """Return the live in-process `OwnerKeyBroker` or construct an offline broker when stopped."""
    from ..broker import EmployeeBrokerContext, LeaseStore, OwnerKeyBroker, TaskStartsStore
    from ..broker.leases import KeychainKekStore

    assert_owner_cli_account()
    paths = _employee_paths(base_dir, employee)
    verifier = DecisionVerifier(paths["trust_keys"])
    spec, decisions_path_used, _in_progress = _load_employee_hire_for_offboard(
        employee, paths, records_root=records_root
    )
    live_broker = get_active_owner_broker(paths["base"], spec.employee_id)
    if live_broker is not None:
        return live_broker
    if _control_socket_has_active_listener(paths["socket"]):
        raise RuntimeError(
            f"Active owner control process is listening on {paths['socket']}; "
            "stop the live control service or pass its running OwnerKeyBroker to quiesce in-flight calls"
        )
    if _service_lock_is_held(paths["owner_control"] / "service.lock"):
        raise RuntimeError(
            f"Active owner control lock held at {paths['owner_control'] / 'service.lock'}; "
            "stop the live control service before offboarding with an offline OwnerKeyBroker"
        )
    eff_key_store = key_store if key_store is not None else KeychainKeyStore()
    eff_key_id = _default_signing_key_id(paths["trust_keys"], key_id)
    susp_store = EmployeeSuspensionStore(
        owner_suspensions_dir=paths["owner_suspensions"],
        owner_keys_path=paths["trust_keys"],
        key_store=eff_key_store,
        key_id=eff_key_id,
    )
    task_starts = TaskStartsStore(paths["owner_control"] / "task-starts.db")
    lease_store = LeaseStore(paths["owner_control"], kek_store if kek_store is not None else KeychainKekStore())
    broker = OwnerKeyBroker(
        control_dir=paths["owner_control"],
        task_starts=task_starts,
        lease_store=lease_store,
        verifier=verifier,
        suspension_store=susp_store,
    )
    emp_settings = _employee_settings_from_hire_spec(employee, paths, spec)
    broker.register_employee(
        EmployeeBrokerContext(
            employee=employee,
            employee_id=spec.employee_id,
            employee_dir=paths["emp_root"],
            decisions_path=decisions_path_used,
            suspension_path=paths["suspension"],
            settings=emp_settings,
            provider_client_factory=lambda _m, _t, _ev: (None, None),
            owner_uid=os.geteuid(),
            owner_arm_state_path=_arm_state_path(paths["base"], spec.employee_id),
        )
    )
    return broker


def emp_offboard(
    *,
    employee: str,
    reason: str = "offboarding",
    attested_by: str = "",
    broker: Any = None,
    key_id: str | None = None,
    key_store: KeyStore | None = None,
    base_dir: Path = Path("/Library/Atlas"),
    records_root: Path | None = None,
    service_hook: Any = None,
    account_hook: Any = None,
    pin_path: Path | None = None,
    probe_fn: Any = None,
    port_checker: Any = None,
    process_finder: Any = None,
    shell_rc_files: list[Path] | None = None,
    scheduler_reader: Any = None,
    temp_root: Path | None = None,
) -> dict[str, Any]:
    """Build managed-employee plan + hooks and return staged offboarding execution result."""
    from ..lifecycle.offboard import managed_employee_hooks, run_offboard
    from ..lifecycle.offboard_plan import build_plan

    owner_name = assert_owner_cli_account()
    if broker is None:
        raise ValueError("Managed employee offboarding requires a concrete BrokerHook (OwnerKeyBroker)")
    paths = _employee_paths(base_dir, employee)
    spec, decisions_path_used, in_progress_plan = _load_employee_hire_for_offboard(
        employee, paths, records_root=records_root
    )
    emp_settings = _employee_settings_from_hire_spec(employee, paths, spec)
    verifier = DecisionVerifier(paths["trust_keys"])
    eff_key_store = key_store if key_store is not None else KeychainKeyStore()
    signer = DecisionSigner(eff_key_store, verifier)
    eff_key_id = _default_signing_key_id(paths["trust_keys"], key_id)
    if in_progress_plan is not None:
        plan = in_progress_plan
    else:
        managed_paths = {
            "usage_dir": str(paths["control_dir"] / "usage"),
            "tripwire_file": str(paths["armed_dir"] / "token.json"),
            "temp_dir": str(paths["emp_root"] / "tmp"),
            "owner_dirs": [
                str(paths["emp_root"] / "logs"),
                str(paths["tripwire_dir"]),
                str(paths["run_dir"]),
            ],
            "owner_files": [
                str(paths["owner_suspensions"] / f"{spec.employee_id}.json"),
                str(_arm_state_path(paths["base"], spec.employee_id)),
            ],
        }
        plan = build_plan(
            emp_settings,
            records_root=records_root,
            employee=employee,
            employee_id=spec.employee_id,
            pin_path=pin_path,
            probe_fn=probe_fn,
            managed_paths=managed_paths,
        )
        plan["base_dir"] = str(paths["base"])
        plan["employee_root"] = str(paths["emp_root"])
        plan["run_dir"] = str(paths["run_dir"])
    rec_decisions = paths["owner_control"] / "decisions" / f"{spec.employee_id}.jsonl"
    if decisions_path_used != rec_decisions and decisions_path_used.exists() and not rec_decisions.exists():
        rec_decisions.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(rec_decisions.parent, 0o700)
        raw_chain = decisions_path_used.read_bytes()
        dfd = os.open(rec_decisions, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(dfd, "wb") as dfh:
            dfh.write(raw_chain)
            dfh.flush()
            os.fsync(dfh.fileno())
        os.chmod(rec_decisions, 0o600)
    hooks = managed_employee_hooks(
        broker=broker,
        signer=signer,
        key_id=eff_key_id,
        offboarded_ids_path=paths["offboarded_ids"],
        decisions_path_for_employee=lambda _name, p=rec_decisions: p,
        records_dir=Path(plan["records_dir"]),
        service_hook=service_hook,
        account_hook=account_hook if account_hook is not None else EmployeeAccountHook(),
    )
    res = run_offboard(
        emp_settings,
        plan,
        hooks=hooks,
        pin_path=pin_path,
        probe_fn=probe_fn,
        tombstones_path=paths["offboarded_ids"],
        registry_path=paths["registry"],
        port_checker=port_checker,
        process_finder=process_finder,
        shell_rc_files=shell_rc_files,
        scheduler_reader=scheduler_reader,
        temp_root=temp_root,
        attested_by=attested_by or owner_name,
        reason=reason,
        by="terminal",
    )
    return {
        "ok": res.ok,
        "stage": res.stage,
        "detail": res.detail,
        "plan_path": str(res.plan_path) if res.plan_path else None,
        "items": list(res.items),
    }


def run_emp_worker(
    *,
    employee: str,
    control_dir: Path | None = None,
    employee_id: str | None = None,
    role: str | None = None,
    employee_root: Path | None = None,
    owner_uid: int | None = None,
    owner_keys_path: Path | None = None,
    socket_path: Path | None = None,
    max_iterations: int | None = None,
) -> int:
    """Launch the resident 3-state `EmployeeWorker` daemon loop, resolving launchd `--control-dir` paths."""
    validate_safe_identifier(employee, "employee")
    eff_control_dir = (
        Path(control_dir)
        if control_dir is not None
        else (Path(employee_root) / "control" if employee_root is not None else None)
    )
    if eff_control_dir is None:
        raise ValueError("emp-worker requires --control-dir (or --employee-root)")
    eff_emp_root = Path(employee_root) if employee_root is not None else eff_control_dir.parent
    atlas_base = (
        eff_emp_root.parent.parent if eff_emp_root.parent.name == "employees" else eff_emp_root.parent
    )

    if owner_keys_path is not None:
        eff_keys = Path(owner_keys_path)
    else:
        candidates = (
            atlas_base / "trust" / "owner-keys.json",
            eff_control_dir / "owner-keys.json",
            eff_control_dir / "owner_keys.json",
            atlas_base / "control" / "owner_keys.json",
            atlas_base / "control" / "owner-keys.json",
        )
        eff_keys = next((p for p in candidates if _safe_exists(p)), candidates[0])
    if not _safe_exists(eff_keys):
        raise ValueError(f"Owner keys file not found for emp-worker: {eff_keys}")

    eff_socket = Path(socket_path) if socket_path is not None else (atlas_base / "run" / employee / "control.sock")
    eff_owner_uid = (
        int(owner_uid) if owner_uid is not None else _resolve_expected_owner_uid(eff_control_dir, eff_keys)
    )
    if eff_owner_uid is None:
        raise ValueError(f"Unable to determine owner POSIX UID for {eff_control_dir}")

    eff_employee_id = employee_id
    eff_role = role
    if not eff_employee_id or not eff_role:
        hire = load_and_verify_hire(
            control_dir=eff_control_dir,
            owner_keys_path=eff_keys,
            decisions_path=eff_control_dir / "decisions.jsonl",
            hire_json_path=eff_control_dir / "hire.json",
            expected_owner_uid=eff_owner_uid,
            require_active=False,
        )
        eff_employee_id = eff_employee_id or hire.spec.employee_id
        eff_role = eff_role or hire.spec.role

    worker = EmployeeWorker(
        employee=employee,
        employee_id=eff_employee_id,
        role=eff_role,
        employee_root=eff_emp_root,
        owner_uid=eff_owner_uid,
        owner_keys_path=eff_keys,
        socket_path=eff_socket,
        owner_arm_state_path=None,
        offboarded_ids_path=None,
    )
    return worker.run_loop(max_iterations=max_iterations)


# --- role packs (E7) ---------------------------------------------------------------------------

def emp_pack_sign(
    *,
    pack_dir: Path,
    version: str,
    pack_id: str = "juno",
    key_id: str | None = None,
    key_store: KeyStore | None = None,
    base_dir: Path = Path("/Library/Atlas"),
    now: int | None = None,
) -> dict[str, Any]:
    """Owner only: write `pack.toml` for a pack folder and sign it with the owner key (`pack.sig`)."""
    from .role_pack import sign_role_pack

    assert_owner_cli_account()
    trust_keys = Path(base_dir) / "trust" / "owner-keys.json"
    env = sign_role_pack(
        Path(pack_dir), pack_id=pack_id, version=version, role=JUNO_PILOT_TEMPLATE.role,
        tools=list(JUNO_PILOT_TEMPLATE.tool_allowlist),
        key_store=key_store if key_store is not None else KeychainKeyStore(),
        owner_keys_path=trust_keys, key_id=_default_signing_key_id(trust_keys, key_id), now=now,
    )
    return {"pack_dir": str(pack_dir), "pack_id": pack_id, "version": version,
            "manifest_sha256": env["payload"]["manifest_sha256"], "files": len(env["payload"]["files"]),
            "key_id": env["key_id"]}


def _installed_pack_owner_uid(base_dir: Path) -> int | None:
    """Who must own an installed pack: the owner of the Atlas owner's control folder (as the worker
    expects), so running the check from an administrator's shell doesn't expect that administrator.
    Refuses, rather than guessing, when that folder is missing or isn't a folder."""
    from .role_pack import RolePackError

    anchor = Path(base_dir) / "control"
    try:
        st = os.stat(anchor, follow_symlinks=False)
    except OSError as exc:
        raise RolePackError(
            f"can't tell who owns this Atlas install: {anchor} can't be read ({exc.strerror}). "
            "Check an installed pack from the owner's account, or pass the right --base."
        ) from exc
    if not stat.S_ISDIR(st.st_mode):
        raise RolePackError(f"can't tell who owns this Atlas install: {anchor} is not a folder")
    return st.st_uid


def emp_pack_verify(*, pack_dir: Path, base_dir: Path = Path("/Library/Atlas"),
                    expected_manifest_sha256: str | None = None, now: int | None = None,
                    installed: bool | None = None) -> dict[str, Any]:
    """Verify a signed pack; raises on any problem.

    `installed` uses the runtime's rules for a pack in an employee's control folder (modes at most
    0750/0640, the control group, opened from the control folder). None means: installed when the
    folder is `<...>/control/role-pack`, else the rules for a source pack.
    """
    from .role_pack import verify_and_load_role_pack
    from .role_pack_tree import control_group_gid

    pack_dir = Path(pack_dir)
    if installed is None:
        installed = pack_dir.name == "role-pack" and pack_dir.parent.name == "control"
    employee = pack_dir.parent.parent.name if installed else ""
    pack = verify_and_load_role_pack(
        pack_dir, owner_keys_path=Path(base_dir) / "trust" / "owner-keys.json",
        expected_manifest_sha256=expected_manifest_sha256, now=now, mounted=bool(installed),
        expected_owner_uid=_installed_pack_owner_uid(Path(base_dir)) if installed else None,
        expected_gid=control_group_gid(employee) if employee else None,
    )
    return {"pack_dir": str(pack_dir), "installed": bool(installed), "pack_id": pack.pack_id, "version": pack.version,
            "manifest_sha256": pack.manifest_sha256, "playbooks": sorted(pack.playbooks),
            "evaluation": dict(pack.pointer), "key_id": pack.key_id}


def emp_pack_diff(*, old_dir: Path, new_dir: Path) -> dict[str, list[str]]:
    """Which files a new pack version adds, removes or changes, for review before signing."""
    from .role_pack_install import diff_role_packs

    return diff_role_packs(Path(old_dir), Path(new_dir))
