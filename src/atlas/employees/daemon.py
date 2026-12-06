"""macOS LaunchDaemon plist builder and L2 `ServiceHook` implementation (A2 §4.1, §11)."""
from __future__ import annotations

import os
import plistlib
import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .contracts import OffboardHookResult, ServiceHook

_VALID_SLUG_RE = re.compile(r"^[a-z0-9]{1,16}$")


@dataclass(frozen=True)
class EmployeeDaemonSpec:
    """LaunchDaemon configuration specification for one Atlas employee account (`_atlas_<name>`)."""

    employee: str
    python_bin: Path = Path("/Library/Atlas/runtime/venv/bin/python3")
    control_dir: Path | None = None
    working_dir: Path | None = None
    logs_path: Path | None = None
    plist_path: Path | None = None
    user_name: str | None = None
    group_name: str | None = None
    label: str | None = None
    path_env: str = "/usr/bin:/bin:/usr/sbin:/sbin"

    def resolved_label(self) -> str:
        return self.label or f"dev.atlas.emp.{self.employee}"

    def resolved_user(self) -> str:
        return self.user_name or f"_atlas_{self.employee}"

    def resolved_group(self) -> str:
        return self.group_name or f"_atlas_ctl_{self.employee}"

    def resolved_control_dir(self) -> Path:
        return Path(self.control_dir) if self.control_dir is not None else Path(f"/Library/Atlas/employees/{self.employee}/control")

    def resolved_working_dir(self) -> Path:
        return Path(self.working_dir) if self.working_dir is not None else Path(f"/Library/Atlas/employees/{self.employee}/work")

    def resolved_logs_path(self) -> Path:
        return Path(self.logs_path) if self.logs_path is not None else Path(f"/Library/Atlas/employees/{self.employee}/logs/service.log")

    def resolved_plist_path(self) -> Path:
        return Path(self.plist_path) if self.plist_path is not None else Path(f"/Library/LaunchDaemons/{self.resolved_label()}.plist")


def _is_same_or_child(path: Path, parent: Path) -> bool:
    p_norm = os.path.realpath(path)
    par_norm = os.path.realpath(parent)
    return p_norm == par_norm or p_norm.startswith(par_norm.rstrip("/") + "/")


def build_launchd_plist_dict(spec: EmployeeDaemonSpec) -> dict[str, Any]:
    """Validate §4.1 LaunchDaemon invariants and return plist dictionary."""
    if not _VALID_SLUG_RE.fullmatch(spec.employee):
        raise ValueError(f"Invalid employee slug: {spec.employee!r}")
    expected_label = f"dev.atlas.emp.{spec.employee}"
    expected_user = f"_atlas_{spec.employee}"
    expected_group = f"_atlas_ctl_{spec.employee}"
    if spec.resolved_label() != expected_label:
        raise ValueError(f"LaunchDaemon label must be pinned to {expected_label!r}")
    if spec.resolved_user() != expected_user:
        raise ValueError(f"LaunchDaemon UserName must be pinned to {expected_user!r}")
    if spec.resolved_group() != expected_group:
        raise ValueError(f"LaunchDaemon GroupName must be pinned to {expected_group!r}")
    work_dir = spec.resolved_working_dir()
    logs_path = spec.resolved_logs_path()
    control_dir = spec.resolved_control_dir()
    if _is_same_or_child(logs_path, work_dir):
        raise ValueError(
            f"LaunchDaemon log path {logs_path} cannot live inside employee-owned working dir {work_dir}"
        )
    if logs_path.is_symlink() or logs_path.parent.is_symlink():
        raise ValueError(f"LaunchDaemon log path/parent cannot be a symlink: {logs_path}")

    return {
        "Label": spec.resolved_label(),
        "UserName": spec.resolved_user(),
        "GroupName": spec.resolved_group(),
        "ProgramArguments": [
            str(spec.python_bin),
            "-m",
            "atlas",
            "emp-worker",
            "--employee",
            spec.employee,
            "--control-dir",
            str(control_dir),
        ],
        "WorkingDirectory": str(work_dir),
        "Umask": 23,  # 0o027 -> work/ files group-readable by _atlas_ctl_<name>, never world-readable
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 5,
        "ProcessType": "Background",
        "Nice": 10,
        "LowPriorityIO": True,
        "EnvironmentVariables": {
            "PATH": spec.path_env,
            "PYTHONDONTWRITEBYTECODE": "1",
        },
        "StandardOutPath": str(logs_path),
        "StandardErrorPath": str(logs_path),
    }


def render_launchd_plist(spec: EmployeeDaemonSpec) -> bytes:
    """Render deterministic macOS XML launchd plist bytes with zero secrets."""
    return plistlib.dumps(build_launchd_plist_dict(spec), fmt=plistlib.FMT_XML, sort_keys=True)


def _default_cmd_runner(argv: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
    return int(proc.returncode), proc.stdout, proc.stderr


class EmployeeServiceHook(ServiceHook):
    """L2 offboarding `ServiceHook` managing `dev.atlas.emp.<name>` launchctl unload & verification."""

    def __init__(
        self,
        *,
        plist_path_for_employee: Callable[[str], Path] | None = None,
        label_for_employee: Callable[[str], str] | None = None,
        cmd_runner: Callable[[list[str]], tuple[int, str, str]] = _default_cmd_runner,
        process_checker: Callable[[str], list[str]] | None = None,
    ) -> None:
        self._plist_path_for_employee = plist_path_for_employee or (
            lambda name: Path(f"/Library/LaunchDaemons/dev.atlas.emp.{name}.plist")
        )
        self._label_for_employee = label_for_employee or (lambda name: f"dev.atlas.emp.{name}")
        self._cmd_runner = cmd_runner
        self._process_checker = process_checker

    def _employee_from_plan(self, frozen_plan: dict[str, Any]) -> tuple[str, str, Path]:
        emp = str(frozen_plan.get("employee") or frozen_plan.get("slug") or frozen_plan.get("target") or "")
        if not _VALID_SLUG_RE.fullmatch(emp):
            raise ValueError(f"Invalid employee slug in offboard plan: {emp!r}")
        expected_label = self._label_for_employee(emp)
        raw_label = frozen_plan.get("service_label")
        if raw_label is not None and str(raw_label) != expected_label:
            raise ValueError(
                f"Untrusted service_label in offboard plan: {raw_label!r} != {expected_label!r}"
            )
        label = expected_label
        default_plist = self._plist_path_for_employee(emp)
        plist_raw = frozen_plan.get("plist_path")
        if plist_raw:
            cand = Path(str(plist_raw))
            if cand.is_symlink() or ".." in cand.parts or cand.name != f"{label}.plist":
                raise ValueError(f"Unsafe plist_path in offboard plan: {plist_raw!r}")
            if os.path.realpath(cand.parent) != os.path.realpath(default_plist.parent):
                raise ValueError(
                    f"plist_path {cand} escapes LaunchDaemons dir {default_plist.parent}"
                )
            plist_path = cand
        else:
            plist_path = default_plist
        return emp, label, plist_path

    def stop_and_unload(self, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        try:
            emp, label, plist_path = self._employee_from_plan(frozen_plan)
        except ValueError as exc:
            return OffboardHookResult(ok=False, detail=str(exc))
        del emp
        try:
            rc, _out, err = self._cmd_runner(["/bin/launchctl", "bootout", f"system/{label}"])
        except (subprocess.TimeoutExpired, OSError) as exc:
            return OffboardHookResult(ok=False, detail=f"launchctl bootout error for {label}: {exc}")
        # rc == 3 / "No such process" / "Could not find service" means already unloaded
        low_err = err.lower()
        if rc not in (0, 3) and "could not find service" not in low_err and "no such process" not in low_err:
            return OffboardHookResult(ok=False, detail=f"launchctl bootout failed ({rc}): {err.strip()}")
        removed: list[str] = []
        if plist_path.exists() or plist_path.is_symlink():
            if plist_path.is_symlink():
                return OffboardHookResult(ok=False, detail=f"Refusing to remove symlink plist: {plist_path}")
            try:
                plist_path.unlink()
                removed.append(str(plist_path))
            except OSError as exc:
                return OffboardHookResult(ok=False, detail=f"Could not unlink plist {plist_path}: {exc}")
        return OffboardHookResult(ok=True, detail=f"unloaded {label}", items=tuple(removed))

    def verify_removed(self, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        try:
            emp, label, plist_path = self._employee_from_plan(frozen_plan)
        except ValueError as exc:
            return OffboardHookResult(ok=False, detail=str(exc))
        leftovers: list[str] = []
        if plist_path.exists() or plist_path.is_symlink():
            leftovers.append(f"plist:{plist_path}")
        if label:
            try:
                rc, _out, _err = self._cmd_runner(["/bin/launchctl", "print", f"system/{label}"])
            except (subprocess.TimeoutExpired, OSError) as exc:
                return OffboardHookResult(ok=False, detail=f"launchctl print error for {label}: {exc}")
            if rc == 0:
                leftovers.append(f"launchd_job:{label}")
        if emp and self._process_checker is not None:
            for proc_desc in self._process_checker(emp):
                leftovers.append(f"process:{proc_desc}")
        if leftovers:
            return OffboardHookResult(ok=False, detail="Employee service leftovers remain", items=tuple(leftovers))
        return OffboardHookResult(ok=True, detail="employee launchd service and processes cleanly removed")
