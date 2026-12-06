"""Failing-first tests for Phase E3c Deliverable 3: OS provisioning, isolation checks, and AccountHook."""
from __future__ import annotations

import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from atlas.employees.contracts import AccountHook, OffboardHookResult
from atlas.employees.provisioning import (
    EmployeeAccountHook,
    IsolationVerificationReport,
    ProvisioningAccountIds,
    ProvisioningError,
    SystemAccountRecord,
    SystemGroupRecord,
    prepare_provision_commands,
    verify_isolation,
)


def _fake_stat(
    *,
    uid: int,
    gid: int,
    mode: int,
    is_dir: bool = True,
    is_symlink: bool = False,
    flags: int = 0,
):
    ftype = stat.S_IFLNK if is_symlink else (stat.S_IFDIR if is_dir else stat.S_IFREG)
    return SimpleNamespace(
        st_uid=uid,
        st_gid=gid,
        st_mode=ftype | mode,
        st_flags=flags,
    )


def _healthy_env(base_dir: Path, owner: str = "alice", employee: str = "juno"):
    owner_uid, owner_gid = 501, 20
    ids = ProvisioningAccountIds(
        employee_uid=351,
        employee_gid=351,
        ctl_gid=352,
        verify_uid=350,
        verify_gid=350,
    )
    emp_user = f"_atlas_{employee}"
    ctl_grp = f"_atlas_ctl_{employee}"
    verify_user = "_atlas_verify"

    users = {
        owner: SystemAccountRecord(
            name=owner,
            uid=owner_uid,
            gid=owner_gid,
            shell="/bin/zsh",
            home=f"/Users/{owner}",
            is_hidden=False,
        ),
        emp_user: SystemAccountRecord(
            name=emp_user,
            uid=ids.employee_uid,
            gid=ids.employee_gid,
            shell="/usr/bin/false",
            home=f"{base_dir}/employees/{employee}/home",
            is_hidden=True,
        ),
        verify_user: SystemAccountRecord(
            name=verify_user,
            uid=ids.verify_uid,
            gid=ids.verify_gid,
            shell="/usr/bin/false",
            home="/var/empty",
            is_hidden=True,
        ),
    }
    groups = {
        "admin": SystemGroupRecord(name="admin", gid=80, members=("root", owner)),
        "staff": SystemGroupRecord(name="staff", gid=20, members=("root", owner)),
        "wheel": SystemGroupRecord(name="wheel", gid=0, members=("root",)),
        emp_user: SystemGroupRecord(name=emp_user, gid=ids.employee_gid, members=(emp_user,)),
        ctl_grp: SystemGroupRecord(name=ctl_grp, gid=ids.ctl_gid, members=(owner, emp_user)),
        verify_user: SystemGroupRecord(name=verify_user, gid=ids.verify_gid, members=(verify_user,)),
    }

    uappnd = getattr(stat, "UF_APPEND", 0x00040000)
    emp_root = base_dir / "employees" / employee
    paths = {
        base_dir: _fake_stat(uid=0, gid=0, mode=0o755),
        base_dir / "runtime": _fake_stat(uid=0, gid=0, mode=0o755),
        base_dir / "trust": _fake_stat(uid=0, gid=0, mode=0o755),
        base_dir / "control": _fake_stat(uid=owner_uid, gid=owner_gid, mode=0o700),
        base_dir / "control" / "eval-archive": _fake_stat(uid=owner_uid, gid=owner_gid, mode=0o700),
        base_dir / "run": _fake_stat(uid=0, gid=0, mode=0o755),
        base_dir / "run" / employee: _fake_stat(uid=owner_uid, gid=ids.ctl_gid, mode=0o750),
        base_dir / "employees": _fake_stat(uid=0, gid=0, mode=0o755),
        emp_root: _fake_stat(uid=0, gid=0, mode=0o755),
        emp_root / "control": _fake_stat(uid=owner_uid, gid=ids.ctl_gid, mode=0o750),
        emp_root / "control" / "usage": _fake_stat(uid=owner_uid, gid=ids.ctl_gid, mode=0o750),
        emp_root / "logs": _fake_stat(uid=owner_uid, gid=ids.ctl_gid, mode=0o750),
        emp_root / "tripwire": _fake_stat(uid=owner_uid, gid=ids.ctl_gid, mode=0o710),
        emp_root / "tripwire" / "armed": _fake_stat(uid=owner_uid, gid=ids.ctl_gid, mode=0o770),
        emp_root / "tripwire" / "events.jsonl": _fake_stat(
            uid=owner_uid, gid=ids.ctl_gid, mode=0o660, is_dir=False, flags=uappnd
        ),
        emp_root / "home": _fake_stat(uid=ids.employee_uid, gid=ids.employee_gid, mode=0o700),
        emp_root / "tmp": _fake_stat(uid=ids.employee_uid, gid=ids.employee_gid, mode=0o700),
        emp_root / "work": _fake_stat(uid=ids.employee_uid, gid=ids.ctl_gid, mode=0o2750),
    }
    return users, groups, paths


def test_prepare_provision_commands_covers_accounts_groups_and_directories() -> None:
    ids = ProvisioningAccountIds(
        employee_uid=351,
        employee_gid=351,
        ctl_gid=352,
        verify_uid=350,
        verify_gid=350,
    )
    cmds = prepare_provision_commands(employee="juno", owner="alice", ids=ids)
    joined = "\n".join(cmds)
    assert "_atlas_juno" in joined
    assert "_atlas_ctl_juno" in joined
    assert "_atlas_verify" in joined
    assert "/usr/bin/false" in joined
    assert "IsHidden 1" in joined
    assert "/Library/Atlas/employees/juno/home" in joined
    assert "install -d -m 0750 -o alice -g _atlas_ctl_juno /Library/Atlas/employees/juno/control/usage" in cmds
    assert "/Library/Atlas/employees/juno/state" not in joined
    assert "/Library/Atlas/trust" in joined
    assert "/Library/Atlas/runtime" in joined
    assert "install -d -m 0755 -o root -g wheel /Library/Atlas/employees" in cmds
    assert "install -d -m 0755 -o root -g wheel /Library/Atlas/run" in cmds
    assert "/Library/Atlas/control/eval-archive" in joined
    assert "uappnd" in joined
    assert "2750" in joined

    # Unsafe employee, owner, relative base_dir, /, or /Users base_dir must fail closed
    with pytest.raises(ProvisioningError):
        prepare_provision_commands(employee="juno;rm", owner="alice", ids=ids)
    with pytest.raises(ProvisioningError):
        prepare_provision_commands(employee="juno", owner="alice", base_dir=Path("/Users/alice/atlas"), ids=ids)
    with pytest.raises(ProvisioningError):
        prepare_provision_commands(employee="juno", owner="alice", base_dir=Path("atlas"), ids=ids)
    with pytest.raises(ProvisioningError):
        prepare_provision_commands(employee="juno", owner="alice", base_dir=Path("/"), ids=ids)


def test_verify_isolation_passes_healthy_layout_and_catches_every_violation() -> None:
    base = Path("/Library/Atlas")
    users, groups, paths = _healthy_env(base)

    report = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=users.get,
        group_resolver=groups.get,
        all_groups_provider=lambda: list(groups.values()),
        lstat_fn=lambda p: paths[p],
    )
    assert isinstance(report, IsolationVerificationReport)
    assert report.ok is True, [c for c in report.checks if not c.ok]

    # 1) _atlas_juno accidentally added to admin group -> FAIL
    bad_groups = dict(groups)
    bad_groups["admin"] = SystemGroupRecord(name="admin", gid=80, members=("root", "alice", "_atlas_juno"))
    rep = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=users.get,
        group_resolver=bad_groups.get,
        all_groups_provider=lambda: list(bad_groups.values()),
        lstat_fn=lambda p: paths[p],
    )
    assert rep.ok is False

    # 2) _atlas_juno shell changed from /usr/bin/false or IsHidden=False -> FAIL
    bad_users = dict(users)
    bad_users["_atlas_juno"] = SystemAccountRecord(
        name="_atlas_juno", uid=351, gid=351, shell="/bin/zsh", home="/Library/Atlas/employees/juno/home", is_hidden=True
    )
    rep = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=bad_users.get,
        group_resolver=groups.get,
        all_groups_provider=lambda: list(groups.values()),
        lstat_fn=lambda p: paths[p],
    )
    assert rep.ok is False

    bad_users2 = dict(users)
    bad_users2["_atlas_juno"] = SystemAccountRecord(
        name="_atlas_juno", uid=351, gid=351, shell="/usr/bin/false", home="/Library/Atlas/employees/juno/home", is_hidden=False
    )
    rep = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=bad_users2.get,
        group_resolver=groups.get,
        all_groups_provider=lambda: list(groups.values()),
        lstat_fn=lambda p: paths[p],
    )
    assert rep.ok is False

    # 3) _atlas_verify placed in _atlas_ctl_juno -> FAIL
    bad_groups2 = dict(groups)
    bad_groups2["_atlas_ctl_juno"] = SystemGroupRecord(
        name="_atlas_ctl_juno", gid=352, members=("alice", "_atlas_juno", "_atlas_verify")
    )
    rep = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=users.get,
        group_resolver=bad_groups2.get,
        all_groups_provider=lambda: list(bad_groups2.values()),
        lstat_fn=lambda p: paths[p],
    )
    assert rep.ok is False

    # 4) /Library/Atlas/runtime writable by group/other (0775) -> FAIL
    bad_paths = dict(paths)
    bad_paths[base / "runtime"] = _fake_stat(uid=0, gid=0, mode=0o775)
    rep = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=users.get,
        group_resolver=groups.get,
        all_groups_provider=lambda: list(groups.values()),
        lstat_fn=lambda p: bad_paths[p],
    )
    assert rep.ok is False

    # 5) eval-archive readable by group/other (0750) -> FAIL
    bad_paths2 = dict(paths)
    bad_paths2[base / "control" / "eval-archive"] = _fake_stat(uid=501, gid=20, mode=0o750)
    rep = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=users.get,
        group_resolver=groups.get,
        all_groups_provider=lambda: list(groups.values()),
        lstat_fn=lambda p: bad_paths2[p],
    )
    assert rep.ok is False

    # 6) symlink on home/ or missing uappnd on tripwire/events.jsonl -> FAIL
    bad_paths3 = dict(paths)
    bad_paths3[base / "employees" / "juno" / "home"] = _fake_stat(uid=351, gid=351, mode=0o700, is_symlink=True)
    rep = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=users.get,
        group_resolver=groups.get,
        all_groups_provider=lambda: list(groups.values()),
        lstat_fn=lambda p: bad_paths3[p],
    )
    assert rep.ok is False

    bad_paths4 = dict(paths)
    bad_paths4[base / "employees" / "juno" / "tripwire" / "events.jsonl"] = _fake_stat(
        uid=501, gid=352, mode=0o660, is_dir=False, flags=0
    )
    rep = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=users.get,
        group_resolver=groups.get,
        all_groups_provider=lambda: list(groups.values()),
        lstat_fn=lambda p: bad_paths4[p],
    )
    assert rep.ok is False

    # 7) Shared parent directories trust/, employees/, and run/ must be 0755 root-owned non-symlinks
    for parent_rel in ("trust", "employees", "run"):
        for bad_stat in (
            _fake_stat(uid=0, gid=0, mode=0o777),
            _fake_stat(uid=351, gid=351, mode=0o755),
            _fake_stat(uid=0, gid=0, mode=0o755, is_symlink=True),
        ):
            bad_parent_paths = dict(paths)
            bad_parent_paths[base / parent_rel] = bad_stat
            rep_parent = verify_isolation(
                employee="juno",
                owner="alice",
                base_dir=base,
                user_resolver=users.get,
                group_resolver=groups.get,
                all_groups_provider=lambda: list(groups.values()),
                lstat_fn=lambda p, m=bad_parent_paths: m[p],
            )
            assert rep_parent.ok is False

    # 8) control/usage owned by employee instead of owner -> FAIL
    bad_usage_paths = dict(paths)
    bad_usage_paths[base / "employees" / "juno" / "control" / "usage"] = _fake_stat(
        uid=351, gid=352, mode=0o750
    )
    rep_usage = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=users.get,
        group_resolver=groups.get,
        all_groups_provider=lambda: list(groups.values()),
        lstat_fn=lambda p: bad_usage_paths[p],
    )
    assert rep_usage.ok is False


def test_real_tmp_path_filesystem_checks_verify_modes_and_symlinks(tmp_path: Path) -> None:
    base = tmp_path / "atlas"
    emp = base / "employees" / "juno"
    uid = os.getuid()
    gid = os.getgid()
    for p, mode in [
        (base, 0o755),
        (base / "runtime", 0o755),
        (base / "trust", 0o755),
        (base / "control", 0o700),
        (base / "control" / "eval-archive", 0o700),
        (base / "run", 0o755),
        (base / "run" / "juno", 0o750),
        (base / "employees", 0o755),
        (emp, 0o755),
        (emp / "control", 0o750),
        (emp / "control" / "usage", 0o750),
        (emp / "logs", 0o750),
        (emp / "tripwire", 0o710),
        (emp / "tripwire" / "armed", 0o770),
        (emp / "home", 0o700),
        (emp / "tmp", 0o700),
        (emp / "work", 0o2750),
    ]:
        p.mkdir(parents=True, exist_ok=True)
        os.chown(p, uid, gid)
        os.chmod(p, mode)
    ev = emp / "tripwire" / "events.jsonl"
    ev.touch()
    os.chown(ev, uid, gid)
    os.chmod(ev, 0o660)

    users = {
        "alice": SystemAccountRecord("alice", uid, gid, "/bin/zsh", "/Users/alice", False),
        "_atlas_juno": SystemAccountRecord("_atlas_juno", uid, gid, "/usr/bin/false", str(emp / "home"), True),
        "_atlas_verify": SystemAccountRecord("_atlas_verify", uid + 1, gid + 1, "/usr/bin/false", "/var/empty", True),
    }
    groups = {
        "admin": SystemGroupRecord("admin", 80, ("root", "alice")),
        "staff": SystemGroupRecord("staff", 99999, ("root", "alice")),
        "wheel": SystemGroupRecord("wheel", 0, ("root",)),
        "_atlas_juno": SystemGroupRecord("_atlas_juno", gid, ("_atlas_juno",)),
        "_atlas_ctl_juno": SystemGroupRecord("_atlas_ctl_juno", gid, ("alice", "_atlas_juno")),
        "_atlas_verify": SystemGroupRecord("_atlas_verify", gid + 1, ("_atlas_verify",)),
    }
    # Require non-root real chown to fail on real check_root_ownership=True, and pass when root check relaxed in userland
    rep_strict = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=users.get,
        group_resolver=groups.get,
        all_groups_provider=lambda: list(groups.values()),
        require_uappnd=False,
    )
    assert rep_strict.ok is False  # UID != 0 on runtime/ because test runs unprivileged!

    work_has_setgid = stat.S_IMODE(os.lstat(emp / "work").st_mode) == 0o2750
    rep_userland = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=users.get,
        group_resolver=groups.get,
        all_groups_provider=lambda: list(groups.values()),
        check_root_ownership=False,
        check_distinct_uids=False,
        require_uappnd=False,
        require_work_setgid=work_has_setgid,
    )
    assert rep_userland.ok is True, [c for c in rep_userland.checks if not c.ok]

    # When require_work_setgid=True (default), missing 02000 bit on work/ fails closed
    os.chmod(emp / "work", 0o750)
    rep_missing_setgid = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=users.get,
        group_resolver=groups.get,
        all_groups_provider=lambda: list(groups.values()),
        check_root_ownership=False,
        check_distinct_uids=False,
        require_uappnd=False,
        require_work_setgid=True,
    )
    assert rep_missing_setgid.ok is False

    # Real symlink replacing work/ must fail closed
    (emp / "work").rmdir()
    (emp / "work").symlink_to(tmp_path)
    rep_symlink = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=users.get,
        group_resolver=groups.get,
        all_groups_provider=lambda: list(groups.values()),
        check_root_ownership=False,
        check_distinct_uids=False,
        require_uappnd=False,
        require_work_setgid=False,
    )
    assert rep_symlink.ok is False


def test_account_hook_prepare_removal_and_verify_removed(tmp_path: Path) -> None:
    hook = EmployeeAccountHook()
    assert isinstance(hook, AccountHook)

    plan = {
        "employee": "juno",
        "employee_id": "emp_juno_001",
        "owner": "alice",
        "base_dir": "/Library/Atlas",
        "staging_dir": "/private/tmp/atlas-offboard-staging-juno",
    }
    cmds = hook.prepare_removal_commands(plan)
    assert len(cmds) >= 5
    joined = "\n".join(cmds)
    assert "/Library/Atlas/employees/juno" in joined
    assert "/Library/Atlas/run/juno" in joined
    assert "chflags" in joined and "nouappnd" in joined
    assert "dscl . -delete /Users/_atlas_juno" in joined
    assert "dscl . -delete /Groups/_atlas_ctl_juno" in joined
    assert "dscl . -delete /Groups/_atlas_juno" in joined
    assert "atlas-offboard-staging-juno" in joined
    assert "chown -hR" in joined
    assert "chmod -RP u+rwX,go-rwx " in joined
    assert "chmod -R go-rwx " not in joined

    # Unsafe plan slug, tampered roots, or shallow staging_dir fails closed
    with pytest.raises(ProvisioningError):
        hook.prepare_removal_commands({"employee": "bad;id"})
    for bad_plan in (
        {"employee": "juno", "base_dir": "/Library/Atlas", "employee_root": "/"},
        {"employee": "juno", "base_dir": "/Library/Atlas", "employee_root": "/Library/Atlas/employees/other"},
        {"employee": "juno", "base_dir": "/Library/Atlas", "run_dir": "/etc"},
        {"employee": "juno", "base_dir": "/Library/Atlas", "staging_dir": "/tmp"},
    ):
        with pytest.raises(ProvisioningError):
            hook.prepare_removal_commands(bad_plan)

    # Test verify_removed when leftovers exist vs clean removal
    base = tmp_path / "atlas"
    (base / "employees" / "juno").mkdir(parents=True)
    (base / "run" / "juno").mkdir(parents=True)
    leftover_plan = {
        "employee": "juno",
        "base_dir": str(base),
    }

    present_users = {"_atlas_juno"}
    present_groups = {"_atlas_ctl_juno", "_atlas_juno"}

    leftover_hook = EmployeeAccountHook(
        user_exists_fn=lambda u: u in present_users,
        group_exists_fn=lambda g: g in present_groups,
    )
    res_bad = leftover_hook.verify_removed(leftover_plan)
    assert isinstance(res_bad, OffboardHookResult)
    assert res_bad.ok is False
    assert len(res_bad.items) == 5

    # Delete dirs and clear users/groups -> ok=True
    (base / "employees" / "juno").rmdir()
    (base / "run" / "juno").rmdir()
    present_users.clear()
    present_groups.clear()
    res_ok = leftover_hook.verify_removed(leftover_plan)
    assert res_ok.ok is True


def test_per_employee_uid_gid_allocation_and_collision_detection() -> None:
    # Calling ProvisioningAccountIds without explicit employee IDs or prepare_provision_commands without ids must fail
    with pytest.raises(TypeError):
        ProvisioningAccountIds()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        prepare_provision_commands(employee="juno", owner="alice")  # type: ignore[call-arg]

    from atlas.employees.provisioning import allocate_account_ids

    existing_users = [
        SystemAccountRecord("alice", 501, 20, "/bin/zsh", "/Users/alice", False),
        SystemAccountRecord("_atlas_verify", 350, 350, "/usr/bin/false", "/var/empty", True),
    ]
    existing_groups = [
        SystemGroupRecord("admin", 80, ("root", "alice")),
        SystemGroupRecord("staff", 20, ("root", "alice")),
        SystemGroupRecord("wheel", 0, ("root",)),
        SystemGroupRecord("_atlas_verify", 350, ("_atlas_verify",)),
    ]

    ids_juno = allocate_account_ids(
        employee="juno",
        existing_users=existing_users,
        existing_groups=existing_groups,
    )
    assert ids_juno.employee_uid != ids_juno.verify_uid
    assert ids_juno.ctl_gid != ids_juno.employee_gid

    # Simulate juno provisioned; next employee wren MUST receive distinct IDs
    existing_users.append(
        SystemAccountRecord(
            "_atlas_juno",
            ids_juno.employee_uid,
            ids_juno.employee_gid,
            "/usr/bin/false",
            "/Library/Atlas/employees/juno/home",
            True,
        )
    )
    existing_groups.extend(
        [
            SystemGroupRecord("_atlas_juno", ids_juno.employee_gid, ("_atlas_juno",)),
            SystemGroupRecord("_atlas_ctl_juno", ids_juno.ctl_gid, ("alice", "_atlas_juno")),
        ]
    )
    ids_wren = allocate_account_ids(
        employee="wren",
        existing_users=existing_users,
        existing_groups=existing_groups,
    )
    assert ids_wren.employee_uid != ids_juno.employee_uid
    assert ids_wren.employee_gid != ids_juno.employee_gid
    assert ids_wren.ctl_gid != ids_juno.ctl_gid

    # Passing colliding ids to prepare_provision_commands must fail closed
    with pytest.raises(ProvisioningError, match="collision|already in use|UID|GID"):
        prepare_provision_commands(
            employee="wren",
            owner="alice",
            ids=ids_juno,
            existing_users=existing_users,
            existing_groups=existing_groups,
        )

    # verify_isolation catches another employee sharing _atlas_juno's UID or _atlas_ctl_juno's GID
    base = Path("/Library/Atlas")
    users, groups, paths = _healthy_env(base)
    colliding_users = dict(users)
    colliding_users["_atlas_wren"] = SystemAccountRecord(
        "_atlas_wren",
        351,  # collides with _atlas_juno!
        361,
        "/usr/bin/false",
        "/Library/Atlas/employees/wren/home",
        True,
    )
    rep_uid_collision = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=colliding_users.get,
        group_resolver=groups.get,
        all_users_provider=lambda: list(colliding_users.values()),
        all_groups_provider=lambda: list(groups.values()),
        lstat_fn=lambda p: paths[p],
    )
    assert rep_uid_collision.ok is False

    colliding_groups = dict(groups)
    colliding_groups["_atlas_ctl_wren"] = SystemGroupRecord(
        "_atlas_ctl_wren",
        352,  # collides with _atlas_ctl_juno!
        ("alice", "_atlas_wren"),
    )
    rep_gid_collision = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=users.get,
        group_resolver=colliding_groups.get,
        all_users_provider=lambda: list(users.values()),
        all_groups_provider=lambda: list(colliding_groups.values()),
        lstat_fn=lambda p: paths[p],
    )
    assert rep_gid_collision.ok is False


def test_prepare_provision_commands_checks_live_host_collisions_by_default() -> None:
    import grp

    with pytest.raises(ProvisioningError) as exc_uid:
        prepare_provision_commands(
            employee="juno",
            owner="alice",
            ids=ProvisioningAccountIds(
                employee_uid=os.getuid(),
                employee_gid=351,
                ctl_gid=352,
                verify_uid=350,
                verify_gid=350,
            ),
        )
    assert exc_uid.value.code == "id_collision"

    live_gid = next(
        g.gr_gid
        for g in grp.getgrall()
        if g.gr_gid > 0 and g.gr_gid not in (0, 20, 80, 350, 351, 352)
    )
    with pytest.raises(ProvisioningError) as exc_gid:
        prepare_provision_commands(
            employee="juno",
            owner="alice",
            ids=ProvisioningAccountIds(
                employee_uid=351,
                employee_gid=351,
                ctl_gid=live_gid,
                verify_uid=350,
                verify_gid=350,
            ),
        )
    assert exc_gid.value.code == "id_collision"


def test_verify_isolation_rejects_outsider_primary_gid_in_control_or_private_groups() -> None:
    base = Path("/Library/Atlas")
    users, groups, paths = _healthy_env(base)

    # Case A: outsider account whose primary GID equals _atlas_ctl_juno GID (352)
    users_a = dict(users)
    users_a["mallory"] = SystemAccountRecord("mallory", 505, 352, "/bin/zsh", "/Users/mallory", False)
    rep_a = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=users_a.get,
        group_resolver=groups.get,
        all_users_provider=lambda: list(users_a.values()),
        all_groups_provider=lambda: list(groups.values()),
        lstat_fn=lambda p: paths[p],
    )
    assert rep_a.ok is False
    assert any(not c.ok and c.name == "_atlas_ctl_juno_exact_members" for c in rep_a.checks)

    # Case B: outsider account whose primary GID equals _atlas_juno GID (351)
    users_b = dict(users)
    users_b["eve"] = SystemAccountRecord("eve", 506, 351, "/bin/zsh", "/Users/eve", False)
    rep_b = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=users_b.get,
        group_resolver=groups.get,
        all_users_provider=lambda: list(users_b.values()),
        all_groups_provider=lambda: list(groups.values()),
        lstat_fn=lambda p: paths[p],
    )
    assert rep_b.ok is False

    # Case C: outsider account whose primary GID equals _atlas_verify GID (350)
    users_c = dict(users)
    users_c["trent"] = SystemAccountRecord("trent", 507, 350, "/bin/zsh", "/Users/trent", False)
    rep_c = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=users_c.get,
        group_resolver=groups.get,
        all_users_provider=lambda: list(users_c.values()),
        all_groups_provider=lambda: list(groups.values()),
        lstat_fn=lambda p: paths[p],
    )
    assert rep_c.ok is False

    # Case D: outsider listed as supplementary member of _atlas_juno private group
    groups_d = dict(groups)
    groups_d["_atlas_juno"] = SystemGroupRecord("_atlas_juno", 351, ("_atlas_juno", "mallory"))
    rep_d = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=base,
        user_resolver=users.get,
        group_resolver=groups_d.get,
        all_users_provider=lambda: list(users.values()),
        all_groups_provider=lambda: list(groups_d.values()),
        lstat_fn=lambda p: paths[p],
    )
    assert rep_d.ok is False


def test_allocate_and_prepare_preserve_existing_employee_ids_and_reject_rewrites() -> None:
    from atlas.employees.provisioning import allocate_account_ids

    existing_users = [
        SystemAccountRecord("alice", 501, 20, "/bin/zsh", "/Users/alice", False),
        SystemAccountRecord("_atlas_verify", 350, 350, "/usr/bin/false", "/var/empty", True),
        SystemAccountRecord(
            "_atlas_juno",
            400,
            400,
            "/usr/bin/false",
            "/Library/Atlas/employees/juno/home",
            True,
        ),
    ]
    existing_groups = [
        SystemGroupRecord("admin", 80, ("root", "alice")),
        SystemGroupRecord("staff", 20, ("root", "alice")),
        SystemGroupRecord("wheel", 0, ("root",)),
        SystemGroupRecord("_atlas_verify", 350, ("_atlas_verify",)),
        SystemGroupRecord("_atlas_juno", 400, ("_atlas_juno",)),
        SystemGroupRecord("_atlas_ctl_juno", 401, ("alice", "_atlas_juno")),
    ]

    # Lower IDs (351/352) are free, yet allocator MUST retain 400/400/401
    ids = allocate_account_ids(
        employee="juno",
        existing_users=existing_users,
        existing_groups=existing_groups,
    )
    assert ids == ProvisioningAccountIds(
        employee_uid=400,
        employee_gid=400,
        ctl_gid=401,
        verify_uid=350,
        verify_gid=350,
    )

    # Re-provisioning with matching IDs succeeds idempotently
    cmds = prepare_provision_commands(
        employee="juno",
        owner="alice",
        ids=ids,
        existing_users=existing_users,
        existing_groups=existing_groups,
    )
    assert cmds

    # Attempting to rewrite any existing account/group ID without migration MUST fail closed
    for bad_ids in (
        ProvisioningAccountIds(351, 400, 401, 350, 350),
        ProvisioningAccountIds(400, 351, 401, 350, 350),
        ProvisioningAccountIds(400, 400, 352, 350, 350),
        ProvisioningAccountIds(400, 400, 401, 355, 350),
    ):
        with pytest.raises(ProvisioningError) as exc_mismatch:
            prepare_provision_commands(
                employee="juno",
                owner="alice",
                ids=bad_ids,
                existing_users=existing_users,
                existing_groups=existing_groups,
            )
        assert exc_mismatch.value.code == "id_mismatch"

    # Mismatched primary GID between existing _atlas_juno user and _atlas_juno group fails closed
    skewed_users = [
        SystemAccountRecord("alice", 501, 20, "/bin/zsh", "/Users/alice", False),
        SystemAccountRecord("_atlas_verify", 350, 350, "/usr/bin/false", "/var/empty", True),
        SystemAccountRecord(
            "_atlas_juno",
            400,
            402,
            "/usr/bin/false",
            "/Library/Atlas/employees/juno/home",
            True,
        ),
    ]
    with pytest.raises(ProvisioningError) as exc_skew:
        allocate_account_ids(
            employee="juno",
            existing_users=skewed_users,
            existing_groups=existing_groups,
        )
    assert exc_skew.value.code == "id_mismatch"


def test_account_hook_rejects_staging_dir_overlapping_removal_targets(tmp_path: Path) -> None:
    hook = EmployeeAccountHook()
    for bad_staging in (
        "/Library/Atlas/employees/juno/export",
        "/Library/Atlas/employees/juno",
        "/Library/Atlas/employees/juno/work/export",
        "/Library/Atlas/run/juno/export",
        "/Library/Atlas/run/juno",
        "/Library/Atlas/employees",
        "/Library/Atlas/run",
        "/Library/Atlas/employees/juno/work/../export",
    ):
        with pytest.raises(ProvisioningError):
            hook.prepare_removal_commands(
                {
                    "employee": "juno",
                    "owner": "alice",
                    "base_dir": "/Library/Atlas",
                    "staging_dir": bad_staging,
                }
            )

    # Symlinked staging directory resolving into emp_root must fail closed
    base = tmp_path / "atlas_stage"
    emp_root = base / "employees" / "juno"
    emp_root.mkdir(parents=True)
    stage_link = tmp_path / "stage_link"
    stage_link.symlink_to(emp_root)
    with pytest.raises(ProvisioningError):
        hook.prepare_removal_commands(
            {
                "employee": "juno",
                "owner": "alice",
                "base_dir": str(base),
                "staging_dir": str(stage_link / "export"),
            }
        )

    # Valid non-overlapping staging directories still succeed
    cmds = hook.prepare_removal_commands(
        {
            "employee": "juno",
            "owner": "alice",
            "base_dir": str(base),
            "staging_dir": str(base / "control" / "offboard-staging-juno"),
        }
    )
    assert cmds


def test_reserved_verify_slug_rejected_across_provisioning_and_removal() -> None:
    from atlas.employees.hire import HireSpec, HireValidationError, ModelPriceSpec
    from atlas.employees.provisioning import allocate_account_ids
    from atlas.employees.templates import JUNO_PILOT_TEMPLATE, TemplateCompilationError, compile_role_template

    with pytest.raises(ProvisioningError):
        allocate_account_ids(employee="verify", existing_users=(), existing_groups=())

    with pytest.raises(ProvisioningError):
        prepare_provision_commands(
            employee="verify",
            owner="alice",
            ids=ProvisioningAccountIds(351, 351, 352, 350, 350),
            existing_users=(),
            existing_groups=(),
        )

    with pytest.raises(ProvisioningError):
        verify_isolation(
            employee="verify",
            owner="alice",
            user_resolver=lambda _: None,
            group_resolver=lambda _: None,
            all_groups_provider=list,
        )

    hook = EmployeeAccountHook()
    with pytest.raises(ProvisioningError):
        hook.prepare_removal_commands({"employee": "verify", "owner": "alice"})
    with pytest.raises(ProvisioningError):
        hook.verify_removed({"employee": "verify"})

    with pytest.raises(TemplateCompilationError):
        compile_role_template(
            JUNO_PILOT_TEMPLATE,
            employee="verify",
            employee_id="emp_v",
            base_dir=Path("/Library/Atlas"),
        )

    with pytest.raises(HireValidationError):
        HireSpec(
            employee="verify",
            employee_id="emp_v",
            role="tester",
            client="acme",
            owner="alice",
            listed_people=(123,),
            targets=("acme/widget",),
            model="gpt-5-mini",
            model_price_usd=ModelPriceSpec("0.25", "0.025", "2.00", "0.3125"),
            monthly_budget_usd="10.00",  # type: ignore[arg-type]
            tool_allowlist=("fs_read",),
            config_sha256="a" * 64,
            role_pack_sha256="b" * 64,
            issued_at=100,
            valid_until=200,
        )
