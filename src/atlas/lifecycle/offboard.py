"""High-level L2 offboarding orchestrator and single-install service hook (E1)."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import subprocess
from typing import Any, Callable

from ..employees.contracts import OffboardHookResult, OffboardHooks
from .offboard_ops import (
    export_archive,
    prepare_accounts,
    revoke_and_test_keys,
    stop_everything,
    verify_nothing_left,
    wipe_targets,
    write_certificate,
)
from .offboard_plan import (
    OFFBOARDING_FILENAME,
    build_plan,
    freeze_plan,
    offboarding_block_reason,
    pointer_path_for,
    state_marker_path,
    target_offboard_lock,
)
from .records_volume import VolumeProbeInfo, check_records_volume
from .startup_record import read_startup_records


class SingleInstallServiceHook:
    """Single-install ``ServiceHook`` backed by ``atlas.service.manage``."""

    def __init__(self, settings, *, runner=None, home: Path | None = None, platform_name: str | None = None):
        self._settings = settings
        self._runner = runner
        self._home = home
        self._platform_name = platform_name

    def stop_and_unload(self, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        from ..phone.access import is_phone_on, manifest_path, turn_off
        from ..service.manage import ServiceError, uninstall_service

        details: list[str] = []
        # Tear down phone access BEFORE state_dir/manifests are wiped so Tailscale Serve is cleaned up cleanly.
        try:
            if is_phone_on(self._settings) or manifest_path(self._settings).exists():
                phone_lines = turn_off(self._settings, runner=self._runner)
                if is_phone_on(self._settings) or manifest_path(self._settings).exists():
                    return OffboardHookResult(
                        ok=False,
                        detail="phone access could not be completely turned off (serve entry or manifest remains)",
                    )
                details.extend(phone_lines or ["phone access turned off"])
        except Exception as exc:  # noqa: BLE001
            return OffboardHookResult(ok=False, detail=f"could not remove phone access before wipe: {exc}")

        try:
            lines = uninstall_service(
                self._settings,
                runner=self._runner,
                home=self._home,
                platform_name=self._platform_name,
            )
            details.extend(lines)
        except ServiceError as exc:
            return OffboardHookResult(ok=False, detail=str(exc))

        # Confirm the OS service registration is actually gone BEFORE advancing to key revocation or wipe.
        # On macOS/Linux/Windows, if a previous attempt deleted the plist/unit/task on disk before unloading,
        # run the unload command once more against any orphaned manager entry before failing.
        verify_res = self.verify_removed(frozen_plan)
        if not verify_res.ok:
            from ..platform.base import effective_platform
            from ..service.common import LABEL, TASK_NAME, UNIT_NAME, current_uid, default_runner

            name = self._platform_name or effective_platform()
            run_fn = self._runner or default_runner
            if name == "darwin":
                run_fn(["launchctl", "bootout", f"gui/{current_uid()}/{LABEL}"])
                verify_res = self.verify_removed(frozen_plan)
            elif name == "linux":
                run_fn(["systemctl", "--user", "disable", "--now", UNIT_NAME])
                verify_res = self.verify_removed(frozen_plan)
            elif name == "win32":
                run_fn(["schtasks", "/End", "/TN", TASK_NAME])
                run_fn(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])
                verify_res = self.verify_removed(frozen_plan)
        if not verify_res.ok:
            return OffboardHookResult(
                ok=False,
                detail=f"service unload could not be confirmed before wipe: {verify_res.detail}",
                items=verify_res.items,
            )
        return OffboardHookResult(ok=True, detail="; ".join(details))

    def _query_service_manager(self, argv: list[str]) -> tuple[int, str, str]:
        """Run a service-manager query while preserving stderr and distinguishing exec/timeout failures."""
        if self._runner is not None:
            code, out = self._runner(argv)
            return code, out or "", ""
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""

    def verify_removed(self, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        from ..platform.base import effective_platform
        from ..service.common import LABEL, TASK_NAME, UNIT_NAME, current_uid
        from ..service.manage import plist_path, task_xml_path, unit_path

        home = self._home if self._home is not None else Path.home()
        leftovers = [str(p) for p in (plist_path(home), unit_path(home), task_xml_path(self._settings)) if p.exists()]
        name = self._platform_name or effective_platform()
        try:
            if name == "darwin":
                code, out, err = self._query_service_manager(["launchctl", "print", f"gui/{current_uid()}/{LABEL}"])
                combined = f"{out}\n{err}".lower()
                if code == 0:
                    leftovers.append(f"launchd still has {LABEL} loaded")
                elif code not in (3, 113) and "could not find service" not in combined:
                    leftovers.append(
                        f"could not confirm launchd service absence (exit {code}): {(out or err).strip() or 'no output'}"
                    )
            elif name == "linux":
                code_a, out_a, err_a = self._query_service_manager(["systemctl", "--user", "is-active", UNIT_NAME])
                code_e, out_e, err_e = self._query_service_manager(["systemctl", "--user", "is-enabled", UNIT_NAME])
                act = out_a.strip().lower()
                ena = out_e.strip().lower()
                comb_a = f"{out_a}\n{err_a}".lower()
                comb_e = f"{out_e}\n{err_e}".lower()
                if code_a == 0 or code_e == 0:
                    leftovers.append(f"systemd still reports {UNIT_NAME} active or enabled")
                else:
                    confirmed_inactive = code_a in (3, 4) or act in ("inactive", "dead", "failed", "unknown") or "not-found" in comb_a
                    confirmed_disabled = (
                        ena in ("disabled", "masked", "static", "indirect", "not-found")
                        or "not-found" in comb_e
                        or "no such file" in comb_e
                    )
                    if not confirmed_inactive:
                        leftovers.append(f"could not confirm systemd active state for {UNIT_NAME} (exit {code_a})")
                    if not confirmed_disabled:
                        leftovers.append(f"could not confirm systemd enabled state for {UNIT_NAME} (exit {code_e})")
            elif name == "win32":
                code, out, err = self._query_service_manager(["schtasks", "/Query", "/TN", TASK_NAME, "/FO", "LIST", "/V"])
                combined = f"{out}\n{err}".lower()
                if code == 0:
                    leftovers.append(f"Windows Task Scheduler still has task {TASK_NAME} registered")
                elif not any(phrase in combined for phrase in ("cannot find", "does not exist", "cannot locate")):
                    leftovers.append(
                        f"could not confirm Windows Task Scheduler absence (exit {code}): {(out or err).strip() or 'no output'}"
                    )
        except Exception as exc:  # noqa: BLE001
            leftovers.append(f"could not verify OS service manager state: {exc}")
        try:
            from ..phone.access import is_phone_on, manifest_path
            if is_phone_on(self._settings) or manifest_path(self._settings).exists():
                leftovers.append("phone access is still enabled or manifest remains")
        except Exception as exc:  # noqa: BLE001
            leftovers.append(f"could not verify phone access removal: {exc}")
        if leftovers:
            return OffboardHookResult(ok=False, detail="service entry or registration remains", items=tuple(leftovers))
        return OffboardHookResult(ok=True, detail="no service entries")


def single_install_hooks(settings, *, runner=None, home: Path | None = None, platform_name: str | None = None) -> OffboardHooks:
    """Return ``OffboardHooks`` with ``service_hook`` wired to ``atlas.service`` for single-install."""
    base = OffboardHooks.noop()
    return OffboardHooks(
        service_hook=SingleInstallServiceHook(settings, runner=runner, home=home, platform_name=platform_name),
        broker_hook=base.broker_hook,
        signing_hook=base.signing_hook,
        account_hook=base.account_hook,
    )


def managed_employee_hooks(
    *,
    broker: Any = None,
    signer: Any = None,
    key_id: str | None = None,
    offboarded_ids_path: Path | None = None,
    decisions_path_for_employee: Callable[[str], Path] | None = None,
    records_dir: Path | None = None,
    service_hook: Any = None,
    account_hook: Any = None,
) -> OffboardHooks:
    """Return ``OffboardHooks`` wired to concrete E3b/E3c service, broker, signing, and account hooks."""
    from ..employees.daemon import EmployeeServiceHook
    from ..employees.provisioning import EmployeeAccountHook
    from ..employees.signing import EmployeeSigningHook

    if broker is None:
        raise ValueError("managed_employee_hooks requires a concrete BrokerHook (OwnerKeyBroker)")
    if signer is None or not key_id or offboarded_ids_path is None or decisions_path_for_employee is None:
        raise ValueError(
            "managed_employee_hooks requires signer, key_id, offboarded_ids_path, and decisions_path_for_employee"
        )

    eff_service = service_hook if service_hook is not None else EmployeeServiceHook()
    eff_signing = EmployeeSigningHook(
        signer=signer,
        key_id=key_id,
        decisions_path_for_employee=decisions_path_for_employee,
        offboarded_ids_path=offboarded_ids_path,
        records_dir=records_dir,
    )
    eff_account = account_hook if account_hook is not None else EmployeeAccountHook()
    return OffboardHooks(
        service_hook=eff_service,
        broker_hook=broker,
        signing_hook=eff_signing,
        account_hook=eff_account,
    )


@dataclass
class OffboardResult:
    ok: bool
    stage: str
    detail: str
    plan: dict[str, Any]
    plan_path: Path | None = None
    items: tuple[str, ...] = ()


def offboarding_status(settings) -> dict[str, Any]:
    """Read-only offboarding status for ``GET /api/lifecycle`` and ``atlas status``."""
    reason = offboarding_block_reason(settings)
    if reason is None:
        return {"active": False, "complete": False, "status": "none", "reason": ""}

    # Try to read status from state marker or pointer
    import json
    status_val = "in progress"
    for p in (state_marker_path(settings),):
        if p.is_file():
            try:
                m = json.loads(p.read_text(encoding="utf-8"))
                if not isinstance(m, dict) or not isinstance(m.get("plan_path"), str) or not m["plan_path"]:
                    status_val = "damaged"
                    continue
                pp = Path(m["plan_path"])
                if pp.is_file():
                    data = json.loads(pp.read_text(encoding="utf-8"))
                    if isinstance(data, dict) and data.get("status") in ("in progress", "complete"):
                        status_val = data["status"]
                    else:
                        status_val = "damaged"
            except (OSError, ValueError, TypeError):
                status_val = "damaged"
    reason_low = reason.lower()
    if "complete" in reason_low:
        status_val = "complete"
    elif any(w in reason_low for w in ("damaged", "unreadable", "missing", "unexpected status")):
        status_val = "damaged"
    return {
        "active": True,
        "complete": status_val == "complete",
        "status": status_val,
        "reason": reason,
    }


def run_offboard(
    settings,
    plan: dict[str, Any],
    *,
    hooks: OffboardHooks | None = None,
    pin_path: Path | None = None,
    probe_fn: Callable[[Path], VolumeProbeInfo] | None = None,
    require_external_check: bool = False,
    tombstones_path: Path | None = None,
    registry_path: Path | None = None,
    key_tester: Callable[[str], tuple[int, str]] | None = None,
    port_checker: Callable[[str, int], bool] | None = None,
    process_finder: Callable[[dict[str, Any]], list[int]] | None = None,
    shell_rc_files: list[Path] | None = None,
    scheduler_reader: Callable[[], dict[str, str]] | None = None,
    startup_home: Path | None = None,
    startup_platform: str | None = None,
    temp_root: Path | None = None,
    scrub_pii: bool = False,
    attested_by: str = "",
    reason: str = "offboarding",
    by: str = "terminal",
) -> OffboardResult:
    """Execute staged L2 offboarding (Steps 1–8), resuming cleanly from the first unfinished stage."""
    effective_hooks = hooks if hooks is not None else single_install_hooks(settings)

    # Validate the planned records mount BEFORE creating/chmoding any lock directory on it.
    managed = plan.get("mode") == "managed-employee"
    lock_records_root = Path(plan["records_root"]).expanduser().resolve(strict=False)
    pre_pin = (
        pin_path
        or (Path(plan["records_volume_pin"]) if plan.get("records_volume_pin") else None)
        or (Path(settings.lifecycle.records_volume_pin) if settings.lifecycle.records_volume_pin else None)
    )
    check_records_volume(
        lock_records_root,
        pin_path=pre_pin.expanduser().resolve(strict=False) if pre_pin is not None else None,
        require_external_check=require_external_check,
        probe_fn=probe_fn,
    )

    # Serialize concurrent offboarding runs for the same target outside the wipe tree.
    with target_offboard_lock(
        lock_records_root,
        employee_id=plan.get("employee_id") if managed else None,
        state_dir=plan.get("state_dir") or settings.state_dir,
    ):
        # Snapshot recorded startup entries into the plan before Step 6 deletes state_dir
        if "recorded_startup_entries" not in plan:
            plan = dict(plan)
            plan["recorded_startup_entries"] = read_startup_records(settings)

        frozen, plan_path = freeze_plan(
            settings,
            plan,
            pin_path=pin_path,
            probe_fn=probe_fn,
            require_external_check=require_external_check,
            tombstones_path=tombstones_path,
            registry_path=registry_path,
            by=by,
        )

        steps: list[tuple[str, Callable[[], OffboardHookResult]]] = [
            ("stop_everything", lambda: stop_everything(
                settings, frozen, plan_path, hooks=effective_hooks,
                port_checker=port_checker, process_finder=process_finder,
            )),
            ("revoke_keys", lambda: revoke_and_test_keys(
                settings, frozen, plan_path, hooks=effective_hooks, key_tester=key_tester,
            )),
            ("accounts", lambda: prepare_accounts(settings, frozen, plan_path, hooks=effective_hooks)),
            ("export", lambda: export_archive(settings, frozen, plan_path, scrub_pii=scrub_pii)),
            ("wipe", lambda: wipe_targets(
                settings, frozen, plan_path, hooks=effective_hooks,
                tombstones_path=tombstones_path, registry_path=registry_path,
            )),
            ("verify_nothing_left", lambda: verify_nothing_left(
                settings, frozen, plan_path, hooks=effective_hooks,
                pin_path=pin_path, probe_fn=probe_fn,
                require_external_check=require_external_check,
                port_checker=port_checker, process_finder=process_finder,
                shell_rc_files=shell_rc_files, scheduler_reader=scheduler_reader,
                startup_home=startup_home, startup_platform=startup_platform,
                tombstones_path=tombstones_path,
                registry_path=registry_path, temp_root=temp_root,
            )),
            ("certificate", lambda: write_certificate(
                settings, frozen, plan_path, hooks=effective_hooks,
                attested_by=attested_by, reason=reason,
            )),
        ]

        for stage_name, fn in steps:
            res = fn()
            if not res.ok:
                return OffboardResult(
                    ok=False, stage=stage_name, detail=res.detail,
                    plan=frozen, plan_path=plan_path, items=res.items,
                )

        return OffboardResult(
            ok=True, stage="certificate", detail="Offboarding complete.",
            plan=frozen, plan_path=plan_path,
        )
