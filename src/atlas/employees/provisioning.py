"""OS account/group provisioning commands, fail-closed isolation verifier, and AccountHook."""
from __future__ import annotations

import os
import re
import shlex
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

from ..config import _is_under_user_or_volume
from .contracts import OffboardHookResult
from .daemon import _VALID_SLUG_RE
from .hire import HireValidationError
from .signing import validate_safe_identifier

_OWNER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_PRIVILEGED_GROUPS = ("admin", "wheel", "staff")


class ProvisioningError(HireValidationError):
    """Raised on unsafe or incomplete employee OS provisioning / isolation setup."""

    def __init__(self, detail: str, *, code: str = "provisioning_error") -> None:
        super().__init__(detail, code=code)


@dataclass(frozen=True)
class ProvisioningAccountIds:
    """Explicit non-admin macOS UIDs/GIDs reserved for employee isolation."""

    employee_uid: int = 351
    employee_gid: int = 351
    ctl_gid: int = 352
    verify_uid: int = 350
    verify_gid: int = 350

    def __post_init__(self) -> None:
        for name in ("employee_uid", "employee_gid", "ctl_gid", "verify_uid", "verify_gid"):
            val = getattr(self, name)
            if type(val) is not int or val <= 0:
                raise ProvisioningError(f"{name} must be a positive non-zero integer (got {val!r})")
        if self.employee_uid == self.verify_uid:
            raise ProvisioningError("employee_uid and verify_uid must be distinct")
        if self.ctl_gid in (0, 20, 80, self.verify_gid):
            raise ProvisioningError("ctl_gid must be distinct from system/verify GIDs")


@dataclass(frozen=True)
class SystemAccountRecord:
    """Observed OS user account metadata."""

    name: str
    uid: int
    gid: int
    shell: str
    home: str
    is_hidden: bool


@dataclass(frozen=True)
class SystemGroupRecord:
    """Observed OS group metadata."""

    name: str
    gid: int
    members: tuple[str, ...]


@dataclass(frozen=True)
class IsolationCheckItem:
    """Single named isolation verification assertion."""

    name: str
    ok: bool
    detail: str


@dataclass(frozen=True)
class IsolationVerificationReport:
    """Structured result from fail-closed OS/directory isolation verification."""

    employee: str
    owner: str
    base_dir: Path
    ok: bool
    checks: tuple[IsolationCheckItem, ...]


def _validate_employee_and_owner(employee: str, owner: str) -> None:
    if not isinstance(employee, str) or not _VALID_SLUG_RE.fullmatch(employee):
        raise ProvisioningError(f"Unsafe employee slug: {employee!r}")
    if not isinstance(owner, str) or not _OWNER_NAME_RE.fullmatch(owner) or owner == "root":
        raise ProvisioningError(f"Unsafe non-root owner username: {owner!r}")


def _validate_base_dir(base_dir: Path) -> Path:
    raw = str(base_dir)
    if any(ch in raw for ch in ("\n", "\r", "\x00")):
        raise ProvisioningError("base_dir contains control characters")
    if raw.startswith("~"):
        raise ProvisioningError(f"base_dir cannot use '~' user home expansion: {base_dir}")
    resolved = Path(base_dir)
    if not resolved.is_absolute():
        raise ProvisioningError(f"base_dir must be an absolute path: {base_dir}")
    if ".." in resolved.parts:
        raise ProvisioningError(f"base_dir cannot contain '..': {base_dir}")
    if len(resolved.parts) < 2:
        raise ProvisioningError(f"base_dir cannot be filesystem root '/': {base_dir}")
    if _is_under_user_or_volume(resolved):
        raise ProvisioningError(f"base_dir cannot live under /Users or /Volumes: {base_dir}")
    return resolved


def prepare_provision_commands(
    *,
    employee: str,
    owner: str,
    base_dir: Path = Path("/Library/Atlas"),
    ids: ProvisioningAccountIds = ProvisioningAccountIds(),
) -> tuple[str, ...]:
    """Generate ordered macOS admin provisioning commands for employee accounts, groups, and folders."""
    _validate_employee_and_owner(employee, owner)
    bdir = _validate_base_dir(base_dir)

    emp_user = f"_atlas_{employee}"
    ctl_group = f"_atlas_ctl_{employee}"
    verify_user = "_atlas_verify"

    emp_root = bdir / "employees" / employee
    home_dir = emp_root / "home"
    work_dir = emp_root / "work"
    tmp_dir = emp_root / "tmp"
    ctrl_dir = emp_root / "control"
    logs_dir = emp_root / "logs"
    trip_dir = emp_root / "tripwire"
    armed_dir = trip_dir / "armed"
    events_file = trip_dir / "events.jsonl"
    runtime_dir = bdir / "runtime"
    run_emp_dir = bdir / "run" / employee
    owner_ctrl_dir = bdir / "control"
    eval_archive_dir = owner_ctrl_dir / "eval-archive"

    q = shlex.quote
    cmds: list[str] = [
        # 1. Dedicated unprivileged groups
        f"dscl . -create /Groups/{emp_user}",
        f"dscl . -create /Groups/{emp_user} PrimaryGroupID {ids.employee_gid}",
        f"dscl . -create /Groups/{ctl_group}",
        f"dscl . -create /Groups/{ctl_group} PrimaryGroupID {ids.ctl_gid}",
        f"dscl . -append /Groups/{ctl_group} GroupMembership {q(owner)}",
        f"dscl . -append /Groups/{ctl_group} GroupMembership {q(emp_user)}",
        f"dscl . -create /Groups/{verify_user}",
        f"dscl . -create /Groups/{verify_user} PrimaryGroupID {ids.verify_gid}",
        # 2. Hidden non-login employee & verification accounts
        f"dscl . -create /Users/{emp_user}",
        f"dscl . -create /Users/{emp_user} UniqueID {ids.employee_uid}",
        f"dscl . -create /Users/{emp_user} PrimaryGroupID {ids.employee_gid}",
        f"dscl . -create /Users/{emp_user} UserShell /usr/bin/false",
        f"dscl . -create /Users/{emp_user} NFSHomeDirectory {q(str(home_dir))}",
        f"dscl . -create /Users/{emp_user} IsHidden 1",
        f"dscl . -create /Users/{verify_user}",
        f"dscl . -create /Users/{verify_user} UniqueID {ids.verify_uid}",
        f"dscl . -create /Users/{verify_user} PrimaryGroupID {ids.verify_gid}",
        f"dscl . -create /Users/{verify_user} UserShell /usr/bin/false",
        f"dscl . -create /Users/{verify_user} NFSHomeDirectory /var/empty",
        f"dscl . -create /Users/{verify_user} IsHidden 1",
        # 3. Root-owned shared & runtime directories (never writable by employees)
        f"install -d -m 0755 -o root -g wheel {q(str(bdir))}",
        f"install -d -m 0755 -o root -g wheel {q(str(runtime_dir))}",
        f"install -d -m 0755 -o root -g wheel {q(str(bdir / 'trust'))}",
        f"install -d -m 0755 -o root -g wheel {q(str(bdir / 'employees'))}",
        f"install -d -m 0755 -o root -g wheel {q(str(emp_root))}",
        # 4. Owner-only control & eval archive directories
        f"install -d -m 0700 -o {q(owner)} {q(str(owner_ctrl_dir))}",
        f"install -d -m 0700 -o {q(owner)} {q(str(eval_archive_dir))}",
        # 5. Control-group shared directories and tripwire
        f"install -d -m 0750 -o {q(owner)} -g {ctl_group} {q(str(run_emp_dir))}",
        f"install -d -m 0750 -o {q(owner)} -g {ctl_group} {q(str(ctrl_dir))}",
        f"install -d -m 0750 -o {q(owner)} -g {ctl_group} {q(str(logs_dir))}",
        f"install -d -m 0710 -o {q(owner)} -g {ctl_group} {q(str(trip_dir))}",
        f"install -d -m 0770 -o {q(owner)} -g {ctl_group} {q(str(armed_dir))}",
        f"install -m 0660 -o {q(owner)} -g {ctl_group} /dev/null {q(str(events_file))}",
        f"chflags uappnd {q(str(events_file))}",
        # 6. Employee-owned home, tmp, state, and setgid work folder
        f"install -d -m 0700 -o {emp_user} -g {emp_user} {q(str(home_dir))}",
        f"install -d -m 0700 -o {emp_user} -g {emp_user} {q(str(tmp_dir))}",
        f"install -d -m 0750 -o {emp_user} -g {ctl_group} {q(str(emp_root / 'state'))}",
        f"install -d -m 2750 -o {emp_user} -g {ctl_group} {q(str(work_dir))}",
    ]
    return tuple(cmds)


def _read_darwin_dscl_is_hidden(username: str) -> bool:
    if sys.platform != "darwin":
        return False
    try:
        proc = subprocess.run(
            ["dscl", ".", "-read", f"/Users/{username}", "IsHidden"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
    except OSError:
        return False
    if proc.returncode != 0:
        return False
    return "IsHidden: 1" in proc.stdout or proc.stdout.strip().endswith(": 1")


def _default_user_resolver(username: str) -> SystemAccountRecord | None:
    import pwd

    try:
        pw = pwd.getpwnam(username)
    except KeyError:
        return None
    hidden = _read_darwin_dscl_is_hidden(username) if sys.platform == "darwin" else False
    return SystemAccountRecord(
        name=pw.pw_name,
        uid=pw.pw_uid,
        gid=pw.pw_gid,
        shell=pw.pw_shell,
        home=pw.pw_dir,
        is_hidden=hidden,
    )


def _default_group_resolver(groupname: str) -> SystemGroupRecord | None:
    import grp

    try:
        gr = grp.getgrnam(groupname)
    except KeyError:
        return None
    return SystemGroupRecord(name=gr.gr_name, gid=gr.gr_gid, members=tuple(gr.gr_mem))


def _default_all_groups() -> list[SystemGroupRecord]:
    import grp

    return [
        SystemGroupRecord(name=gr.gr_name, gid=gr.gr_gid, members=tuple(gr.gr_mem))
        for gr in grp.getgrall()
    ]


def verify_isolation(
    *,
    employee: str,
    owner: str,
    base_dir: Path = Path("/Library/Atlas"),
    user_resolver: Callable[[str], SystemAccountRecord | None] = _default_user_resolver,
    group_resolver: Callable[[str], SystemGroupRecord | None] = _default_group_resolver,
    all_groups_provider: Callable[[], Sequence[SystemGroupRecord]] = _default_all_groups,
    lstat_fn: Callable[[Path], Any] = os.lstat,
    check_root_ownership: bool = True,
    check_distinct_uids: bool = True,
    require_uappnd: bool | None = None,
    require_work_setgid: bool = True,
) -> IsolationVerificationReport:
    """Fail-closed verifier for OS accounts, group memberships, paths, modes, and symlinks."""
    _validate_employee_and_owner(employee, owner)
    bdir = _validate_base_dir(base_dir)

    emp_user_name = f"_atlas_{employee}"
    ctl_group_name = f"_atlas_ctl_{employee}"
    verify_user_name = "_atlas_verify"
    uappnd_flag = getattr(stat, "UF_APPEND", 0x00040000)
    enforce_uappnd = (sys.platform == "darwin") if require_uappnd is None else require_uappnd

    checks: list[IsolationCheckItem] = []

    def _add(name: str, ok: bool, detail: str) -> None:
        checks.append(IsolationCheckItem(name=name, ok=ok, detail=detail))

    owner_rec = user_resolver(owner)
    emp_rec = user_resolver(emp_user_name)
    verify_rec = user_resolver(verify_user_name)
    ctl_grp = group_resolver(ctl_group_name)
    emp_grp = group_resolver(emp_user_name)
    all_groups = list(all_groups_provider())

    _add("account_owner_exists", owner_rec is not None and owner_rec.uid != 0, f"owner={owner}")

    def _check_service_account(label: str, rec: SystemAccountRecord | None, primary_grp: SystemGroupRecord | None) -> None:
        if rec is None:
            _add(f"{label}_exists", False, f"Missing account {label}")
            return
        _add(f"{label}_nonzero_uid", rec.uid > 0, f"uid={rec.uid}")
        _add(f"{label}_hidden", rec.is_hidden is True, f"IsHidden={rec.is_hidden}")
        _add(f"{label}_shell", rec.shell == "/usr/bin/false", f"UserShell={rec.shell!r}")
        if primary_grp is None:
            _add(f"{label}_primary_group", False, f"Missing primary group {label}")
        else:
            _add(
                f"{label}_primary_group",
                rec.gid == primary_grp.gid and primary_grp.gid > 0,
                f"gid={rec.gid} group_gid={primary_grp.gid}",
            )

    _check_service_account(emp_user_name, emp_rec, emp_grp)
    _check_service_account(verify_user_name, verify_rec, group_resolver(verify_user_name))

    if check_distinct_uids and emp_rec is not None and owner_rec is not None and verify_rec is not None:
        _add(
            "distinct_service_uids",
            len({owner_rec.uid, emp_rec.uid, verify_rec.uid}) == 3,
            f"owner={owner_rec.uid} emp={emp_rec.uid} verify={verify_rec.uid}",
        )

    for priv_name in _PRIVILEGED_GROUPS:
        g = group_resolver(priv_name)
        members = set(g.members) if g is not None else set()
        _add(
            f"{emp_user_name}_not_in_{priv_name}",
            emp_user_name not in members and (g is None or emp_rec is None or emp_rec.gid != g.gid),
            f"members={sorted(members)}",
        )
        _add(
            f"{verify_user_name}_not_in_{priv_name}",
            verify_user_name not in members and (g is None or verify_rec is None or verify_rec.gid != g.gid),
            f"members={sorted(members)}",
        )

    if ctl_grp is None:
        _add(f"{ctl_group_name}_exists", False, f"Missing group {ctl_group_name}")
    else:
        _add(f"{ctl_group_name}_nonzero_gid", ctl_grp.gid > 0, f"gid={ctl_grp.gid}")
        expected_members = {owner, emp_user_name}
        actual_members = set(ctl_grp.members)
        _add(
            f"{ctl_group_name}_exact_members",
            actual_members == expected_members,
            f"actual={sorted(actual_members)} expected={sorted(expected_members)}",
        )

    emp_root = bdir / "employees" / employee

    if emp_rec is not None:
        _add(
            f"{emp_user_name}_home_isolated",
            emp_rec.home == str(emp_root / "home"),
            f"home={emp_rec.home!r} expected={str(emp_root / 'home')!r}",
        )
    if verify_rec is not None:
        _add(
            f"{verify_user_name}_home_isolated",
            verify_rec.home != str(emp_root / "home") and not _is_under_user_or_volume(Path(verify_rec.home)),
            f"home={verify_rec.home!r}",
        )

    verify_in_ctl = [
        g.name
        for g in all_groups
        if (g.name.startswith("_atlas_ctl_") or (g.name.startswith("_atlas_") and g.name != verify_user_name))
        and (verify_user_name in g.members or (verify_rec is not None and verify_rec.gid == g.gid))
    ]
    _add(
        f"{verify_user_name}_isolated_from_employee_groups",
        len(verify_in_ctl) == 0,
        f"unexpected_groups={verify_in_ctl}",
    )

    emp_in_other_ctl = [
        g.name
        for g in all_groups
        if g.name.startswith("_atlas_ctl_")
        and g.name != ctl_group_name
        and (emp_user_name in g.members or (emp_rec is not None and emp_rec.gid == g.gid))
    ]
    _add(
        f"{emp_user_name}_isolated_from_other_employees",
        len(emp_in_other_ctl) == 0,
        f"unexpected_groups={emp_in_other_ctl}",
    )

    owner_uid = owner_rec.uid if owner_rec is not None else None
    emp_uid = emp_rec.uid if emp_rec is not None else None
    emp_gid = emp_rec.gid if emp_rec is not None else None
    ctl_gid = ctl_grp.gid if ctl_grp is not None else None

    def _check_path(
        label: str,
        path: Path,
        *,
        expected_uid: int | None,
        expected_gid: int | None,
        expected_mode: int,
        is_dir: bool = True,
        check_uappnd: bool = False,
        root_check: bool = False,
    ) -> None:
        try:
            st = lstat_fn(path)
        except OSError as exc:
            _add(f"path_{label}", False, f"Cannot lstat {path}: {exc}")
            return
        if stat.S_ISLNK(st.st_mode):
            _add(f"path_{label}", False, f"Refusing symlink at {path}")
            return
        type_ok = stat.S_ISDIR(st.st_mode) if is_dir else stat.S_ISREG(st.st_mode)
        if not type_ok:
            _add(f"path_{label}", False, f"Wrong file type at {path}")
            return
        actual_mode = stat.S_IMODE(st.st_mode)
        if actual_mode != expected_mode:
            _add(
                f"path_{label}_mode",
                False,
                f"{path} mode {oct(actual_mode)} != expected {oct(expected_mode)}",
            )
            return
        if (not root_check or check_root_ownership) and expected_uid is not None and st.st_uid != expected_uid:
            _add(
                f"path_{label}_owner",
                False,
                f"{path} uid {st.st_uid} != expected {expected_uid}",
            )
            return
        if (not root_check or check_root_ownership) and expected_gid is not None and st.st_gid != expected_gid:
            _add(
                f"path_{label}_group",
                False,
                f"{path} gid {st.st_gid} != expected {expected_gid}",
            )
            return
        if check_uappnd and enforce_uappnd:
            st_flags = getattr(st, "st_flags", 0)
            if (st_flags & uappnd_flag) == 0:
                _add(f"path_{label}_uappnd", False, f"{path} missing UF_APPEND (chflags uappnd)")
                return
        _add(f"path_{label}", True, f"ok ({path} {oct(actual_mode)})")

    _check_path("atlas_root", bdir, expected_uid=0, expected_gid=0, expected_mode=0o755, root_check=True)
    _check_path("runtime", bdir / "runtime", expected_uid=0, expected_gid=0, expected_mode=0o755, root_check=True)
    _check_path("owner_control", bdir / "control", expected_uid=owner_uid, expected_gid=None, expected_mode=0o700)
    _check_path(
        "eval_archive",
        bdir / "control" / "eval-archive",
        expected_uid=owner_uid,
        expected_gid=None,
        expected_mode=0o700,
    )
    _check_path("run_employee", bdir / "run" / employee, expected_uid=owner_uid, expected_gid=ctl_gid, expected_mode=0o750)
    _check_path("employee_root", emp_root, expected_uid=0, expected_gid=0, expected_mode=0o755, root_check=True)
    _check_path("emp_control", emp_root / "control", expected_uid=owner_uid, expected_gid=ctl_gid, expected_mode=0o750)
    _check_path("emp_logs", emp_root / "logs", expected_uid=owner_uid, expected_gid=ctl_gid, expected_mode=0o750)
    _check_path("emp_tripwire", emp_root / "tripwire", expected_uid=owner_uid, expected_gid=ctl_gid, expected_mode=0o710)
    _check_path(
        "emp_tripwire_armed",
        emp_root / "tripwire" / "armed",
        expected_uid=owner_uid,
        expected_gid=ctl_gid,
        expected_mode=0o770,
    )
    _check_path(
        "emp_tripwire_events",
        emp_root / "tripwire" / "events.jsonl",
        expected_uid=owner_uid,
        expected_gid=ctl_gid,
        expected_mode=0o660,
        is_dir=False,
        check_uappnd=True,
    )
    _check_path("emp_home", emp_root / "home", expected_uid=emp_uid, expected_gid=emp_gid, expected_mode=0o700)
    _check_path("emp_tmp", emp_root / "tmp", expected_uid=emp_uid, expected_gid=emp_gid, expected_mode=0o700)
    _check_path(
        "emp_work",
        emp_root / "work",
        expected_uid=emp_uid,
        expected_gid=ctl_gid,
        expected_mode=(0o2750 if require_work_setgid else 0o750),
    )

    overall_ok = all(item.ok for item in checks)
    return IsolationVerificationReport(
        employee=employee,
        owner=owner,
        base_dir=bdir,
        ok=overall_ok,
        checks=tuple(checks),
    )


def _default_user_exists(username: str) -> bool:
    import pwd

    try:
        pwd.getpwnam(username)
        return True
    except KeyError:
        return False


def _default_group_exists(groupname: str) -> bool:
    import grp

    try:
        grp.getgrnam(groupname)
        return True
    except KeyError:
        return False


class EmployeeAccountHook:
    """Concrete `contracts.AccountHook` for safe macOS employee account and directory teardown."""

    def __init__(
        self,
        *,
        user_exists_fn: Callable[[str], bool] = _default_user_exists,
        group_exists_fn: Callable[[str], bool] = _default_group_exists,
        path_exists_fn: Callable[[Path], bool] = os.path.lexists,
    ) -> None:
        self._user_exists_fn = user_exists_fn
        self._group_exists_fn = group_exists_fn
        self._path_exists_fn = path_exists_fn

    @staticmethod
    def _extract_targets(frozen_plan: dict[str, Any]) -> tuple[str, Path, Path, Path, Path | None, str]:
        if not isinstance(frozen_plan, dict):
            raise ProvisioningError("frozen_plan must be a mapping")
        employee = frozen_plan.get("employee")
        if not isinstance(employee, str) or not _VALID_SLUG_RE.fullmatch(employee):
            raise ProvisioningError(f"Invalid employee slug in frozen_plan: {employee!r}")

        emp_id = frozen_plan.get("employee_id")
        if emp_id is not None:
            validate_safe_identifier(emp_id, "employee_id")

        raw_base = frozen_plan.get("base_dir", "/Library/Atlas")
        base_dir = _validate_base_dir(Path(raw_base))

        canonical_emp_root = base_dir / "employees" / employee
        raw_emp_root = frozen_plan.get("employee_root")
        emp_root = Path(raw_emp_root) if raw_emp_root is not None else canonical_emp_root
        if (
            not emp_root.is_absolute()
            or ".." in emp_root.parts
            or emp_root != canonical_emp_root
        ):
            raise ProvisioningError(
                f"employee_root must equal canonical {canonical_emp_root} (got {emp_root})"
            )

        canonical_run_dir = base_dir / "run" / employee
        raw_run_dir = frozen_plan.get("run_dir")
        run_dir = Path(raw_run_dir) if raw_run_dir is not None else canonical_run_dir
        if (
            not run_dir.is_absolute()
            or ".." in run_dir.parts
            or run_dir != canonical_run_dir
        ):
            raise ProvisioningError(
                f"run_dir must equal canonical {canonical_run_dir} (got {run_dir})"
            )

        raw_staging = frozen_plan.get("staging_dir")
        staging_dir: Path | None = None
        if raw_staging is not None:
            raw_s = str(raw_staging)
            if any(ch in raw_s for ch in ("\n", "\r", "\x00")) or raw_s.startswith("~"):
                raise ProvisioningError("staging_dir contains disallowed characters")
            staging_dir = Path(raw_s)
            if (
                not staging_dir.is_absolute()
                or ".." in staging_dir.parts
                or len(staging_dir.parts) < 3
                or staging_dir == base_dir
            ):
                raise ProvisioningError(f"Unsafe staging_dir in frozen_plan: {staging_dir}")

        owner = str(frozen_plan.get("owner", "root") or "root")
        if owner != "root" and not _OWNER_NAME_RE.fullmatch(owner):
            raise ProvisioningError(f"Unsafe owner username in frozen_plan: {owner!r}")

        return employee, base_dir, emp_root, run_dir, staging_dir, owner

    def prepare_removal_commands(self, frozen_plan: dict[str, Any]) -> tuple[str, ...]:
        """Return ordered admin shell commands to stage export, remove directories, and delete OS accounts."""
        employee, _base, emp_root, run_dir, staging_dir, owner = self._extract_targets(frozen_plan)
        emp_user = f"_atlas_{employee}"
        ctl_group = f"_atlas_ctl_{employee}"
        q = shlex.quote

        cmds: list[str] = []
        if staging_dir is not None:
            cmds.append(f"install -d -m 0700 -o {q(owner)} {q(str(staging_dir))}")
            cmds.append(
                f"if [ -d {q(str(emp_root / 'work'))} ]; then cp -pPR {q(str(emp_root / 'work'))} {q(str(staging_dir / 'work'))}; fi"
            )
            cmds.append(
                f"if [ -d {q(str(emp_root / 'home'))} ]; then cp -pPR {q(str(emp_root / 'home'))} {q(str(staging_dir / 'home'))}; fi"
            )
            cmds.append(f"chown -hR {q(owner)} {q(str(staging_dir))}")
            cmds.append(f"chmod -R go-rwx {q(str(staging_dir))}")

        cmds.extend(
            [
                f"if [ -e {q(str(emp_root / 'tripwire'))} ]; then chflags -R nouchg,nouappnd {q(str(emp_root / 'tripwire'))}; fi",
                f"rm -rf {q(str(emp_root))} {q(str(run_dir))}",
                f"dscl . -delete /Users/{emp_user}",
                f"dscl . -delete /Groups/{ctl_group}",
                f"dscl . -delete /Groups/{emp_user}",
            ]
        )
        return tuple(cmds)

    def verify_removed(self, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        """Fail-closed check verifying OS user, groups, and directories are completely absent."""
        employee, _base, emp_root, run_dir, staging_dir, _owner = self._extract_targets(frozen_plan)
        emp_user = f"_atlas_{employee}"
        ctl_group = f"_atlas_ctl_{employee}"

        leftovers: list[str] = []
        if self._path_exists_fn(emp_root):
            leftovers.append(f"dir:{emp_root}")
        if self._path_exists_fn(run_dir):
            leftovers.append(f"dir:{run_dir}")
        if staging_dir is not None and self._path_exists_fn(staging_dir):
            leftovers.append(f"staging:{staging_dir}")
        if self._user_exists_fn(emp_user):
            leftovers.append(f"user:{emp_user}")
        if self._group_exists_fn(ctl_group):
            leftovers.append(f"group:{ctl_group}")
        if self._group_exists_fn(emp_user):
            leftovers.append(f"group:{emp_user}")

        if leftovers:
            return OffboardHookResult(
                ok=False,
                detail=f"Removal incomplete; remaining artifacts: {', '.join(leftovers)}",
                items=tuple(leftovers),
            )
        return OffboardHookResult(
            ok=True,
            detail=f"Removed {emp_user}, {ctl_group}, {emp_root}, and {run_dir}",
            items=(
                f"user:{emp_user}",
                f"group:{ctl_group}",
                f"group:{emp_user}",
                f"dir:{emp_root}",
                f"dir:{run_dir}",
            ),
        )
