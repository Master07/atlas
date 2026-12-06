from __future__ import annotations

import errno
import json
import os
import stat
import sys
from pathlib import Path

import pytest

from atlas.employees.registry import (
    EmployeeSuspensionStore,
    OwnerApprovalLedger,
    OwnerRegistry,
    RegistryEntry,
    canonical_args_sha256,
    read_verified_suspension,
    reconcile_external_suspension,
    sign_suspension_dict,
)
from atlas.employees.signing import InMemoryKeyStore, generate_owner_ed25519_key
from atlas.employees.tripwire import (
    EVENTS_FILENAME,
    LATCH_FILENAME,
    TOKEN_FILENAME,
    TripwireDisarmError,
    arm_tripwire_token,
    clear_tripwire_append_flag,
    disarm_tripwire_token,
    ensure_tripwire_events_file,
    owner_invalidate_suspensions_on_enospc,
    read_tripwire_events,
    startup_tripwire_check,
    trigger_local_tripwire,
    verify_tripwire_token,
)


def _setup_keys(tmp_path: Path):
    ks = InMemoryKeyStore()
    keys_path = tmp_path / "trust" / "owner-keys.json"
    rec = generate_owner_ed25519_key(ks, keys_path)
    return ks, keys_path, rec.key_id


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS UF_APPEND test")
def test_real_macos_uappnd_append_and_truncate_denial(tmp_path: Path) -> None:
    events = tmp_path / "tripwire" / EVENTS_FILENAME
    ensure_tripwire_events_file(events, set_uappnd=True)
    try:
        st = os.lstat(events)
        assert bool(st.st_flags & stat.UF_APPEND)

        # Appending succeeds
        fd = os.open(events, os.O_WRONLY | os.O_APPEND)
        try:
            os.write(fd, b'{"ts":1,"kind":"startup_check","pid":1}\n')
        finally:
            os.close(fd)

        # Truncate and unlink fail with EPERM while UF_APPEND is set
        with pytest.raises(PermissionError):
            os.truncate(events, 0)
        with pytest.raises(PermissionError):
            os.unlink(events)
    finally:
        clear_tripwire_append_flag(events)
    assert events.exists()
    events.unlink()


def test_tripwire_token_arm_verify_startup_check_and_negative_controls(tmp_path: Path) -> None:
    ks, keys_path, key_id = _setup_keys(tmp_path)
    tripwire_dir = tmp_path / "emp" / "tripwire"
    armed_dir = tripwire_dir / "armed"
    work_dir = tmp_path / "emp" / "work"
    work_dir.mkdir(parents=True)
    events_path = tripwire_dir / EVENTS_FILENAME
    ensure_tripwire_events_file(events_path, set_uappnd=False)

    tok = arm_tripwire_token(
        armed_dir,
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=key_id,
        employee_id="emp_1",
        armed_for_seq=3,
        armed_for_suspension_count=1,
    )
    uid = os.geteuid()
    res = verify_tripwire_token(
        armed_dir,
        owner_keys_path=keys_path,
        expected_owner_uid=uid,
        employee_id="emp_1",
        expected_seq=3,
        expected_suspension_count=1,
    )
    assert res.ok is True

    # Negative controls: wrong UID, world-readable mode, mismatched seq, zero-byte, forged signature
    assert (
        verify_tripwire_token(
            armed_dir,
            owner_keys_path=keys_path,
            expected_owner_uid=uid + 1,
            employee_id="emp_1",
            expected_seq=3,
            expected_suspension_count=1,
        ).code
        == "invalid_owner"
    )
    assert (
        verify_tripwire_token(
            armed_dir,
            owner_keys_path=keys_path,
            expected_owner_uid=uid,
            employee_id="emp_1",
            expected_seq=4,
            expected_suspension_count=1,
        ).code
        == "seq_mismatch"
    )
    os.chmod(tok, 0o644)
    assert (
        verify_tripwire_token(
            armed_dir,
            owner_keys_path=keys_path,
            expected_owner_uid=uid,
            employee_id="emp_1",
            expected_seq=3,
            expected_suspension_count=1,
        ).code
        == "bad_permissions"
    )
    os.chmod(tok, 0o660)

    # Normal startup check appends startup_check probe and passes
    ok_start = startup_tripwire_check(
        tripwire_dir=tripwire_dir,
        work_dir=work_dir,
        owner_keys_path=keys_path,
        expected_owner_uid=uid,
        employee_id="emp_1",
        expected_seq=3,
        expected_suspension_count=1,
    )
    assert ok_start.ok is True
    assert not read_tripwire_events(events_path).triggered

    # Malformed line in events.jsonl fails closed like a tripwire
    with open(events_path, "a", encoding="utf-8") as fh:
        fh.write("{corrupt\n")
    fail_malformed = startup_tripwire_check(
        tripwire_dir=tripwire_dir,
        work_dir=work_dir,
        owner_keys_path=keys_path,
        expected_owner_uid=uid,
        employee_id="emp_1",
        expected_seq=3,
        expected_suspension_count=1,
    )
    assert fail_malformed.ok is False and fail_malformed.code == "tripwire_triggered"


def test_enospc_full_disk_three_recovery_conditions(tmp_path: Path) -> None:
    ks, keys_path, key_id = _setup_keys(tmp_path)
    emp_dir = tmp_path / "employees" / "juno"
    tripwire_dir = emp_dir / "tripwire"
    armed_dir = tripwire_dir / "armed"
    work_dir = emp_dir / "work"
    control_dir = emp_dir / "control"
    owner_susp = tmp_path / "control" / "suspensions"
    ext_records = tmp_path / "external" / "records"
    ext_susp = ext_records / "suspensions"
    work_dir.mkdir(parents=True)
    control_dir.mkdir(parents=True)
    owner_susp.mkdir(parents=True)
    ext_susp.mkdir(parents=True)
    ensure_tripwire_events_file(tripwire_dir / EVENTS_FILENAME, set_uappnd=False)

    store = EmployeeSuspensionStore(
        owner_suspensions_dir=owner_susp,
        owner_keys_path=keys_path,
        key_store=ks,
        key_id=key_id,
        external_suspensions_dir=ext_susp,
    )
    emp_susp_path = control_dir / "suspension.json"
    # Seed valid initial "not suspended" state + armed token
    store.write_state(
        employee="juno",
        employee_id="emp_1",
        employee_suspension_path=emp_susp_path,
        suspended=False,
        reason="hire",
        by="owner",
        trigger="",
        count=0,
        decision_seq=1,
    )
    arm_tripwire_token(
        armed_dir,
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=key_id,
        employee_id="emp_1",
        armed_for_seq=1,
        armed_for_suspension_count=0,
    )
    uid = os.geteuid()

    def _fail_enospc(*_args, **_kwargs):
        raise OSError(errno.ENOSPC, "No space left on device")

    # (c) External unmounted + owner offline + ENOSPC on BOTH events.jsonl and .tripwire-pending.json
    res_c = trigger_local_tripwire(
        tripwire_dir=tripwire_dir,
        work_dir=work_dir,
        trigger="canary",
        detail="secret file touched",
        append_fn=_fail_enospc,
        latch_write_fn=_fail_enospc,
    )
    assert res_c.disarmed is True
    assert res_c.events_appended is False and res_c.latch_written is False
    assert res_c.clean_exit_zero is False
    assert not (armed_dir / TOKEN_FILENAME).exists()
    # Reboot recovery with stale "not suspended" suspension.json MUST stay fail-closed!
    assert emp_susp_path.exists()
    gate = startup_tripwire_check(
        tripwire_dir=tripwire_dir,
        work_dir=work_dir,
        owner_keys_path=keys_path,
        expected_owner_uid=uid,
        employee_id="emp_1",
        expected_seq=1,
        expected_suspension_count=0,
    )
    assert gate.ok is False and gate.code == "disarmed"

    # Verify disarm ftruncate(0) fallback when unlinkat fails with EIO/EPERM + fails closed if sync fails too
    tok2 = arm_tripwire_token(
        armed_dir,
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=key_id,
        employee_id="emp_1",
        armed_for_seq=2,
        armed_for_suspension_count=1,
    )

    def _fail_unlink(*_a, **_kw):
        raise OSError(errno.EIO, "unlink blocked")

    assert disarm_tripwire_token(armed_dir, unlink_fn=_fail_unlink) is True
    assert tok2.exists() and tok2.stat().st_size == 0
    assert (
        verify_tripwire_token(
            armed_dir,
            owner_keys_path=keys_path,
            expected_owner_uid=uid,
            employee_id="emp_1",
            expected_seq=2,
            expected_suspension_count=1,
        ).code
        == "disarmed"
    )

    arm_tripwire_token(
        armed_dir,
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=key_id,
        employee_id="emp_1",
        armed_for_seq=3,
        armed_for_suspension_count=1,
    )
    with pytest.raises(TripwireDisarmError):
        disarm_tripwire_token(
            armed_dir,
            unlink_fn=_fail_unlink,
            full_fsync_fn=lambda _fd: (_ for _ in ()).throw(OSError(errno.EIO, "fsync failed")),
        )

    # (a) External mounted + owner online -> ENOSPC on internal still writes external mirror & invalidates internal files
    def _fail_internal_enospc(path: Path, payload: bytes, mode: int):
        if "external" in str(path):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
            os.chmod(path, mode)
            return
        raise OSError(errno.ENOSPC, "internal disk full")

    store.write_state(
        employee="juno",
        employee_id="emp_1",
        employee_suspension_path=emp_susp_path,
        suspended=True,
        reason="canary tripwire",
        by="trigger",
        trigger="canary",
        count=1,
        decision_seq=1,
        write_fn=_fail_internal_enospc,
    )
    assert not store.owner_path("emp_1").exists()
    assert not emp_susp_path.exists()
    assert store.read_authoritative(
        employee="juno",
        employee_id="emp_1",
        employee_suspension_path=emp_susp_path,
    ).suspended is True

    # (b) External unmounted + owner online -> invalidates both internal files, so missing means suspended!
    ext_susp_dir_parent = ext_records
    # Re-seed internal as active, then simulate ENOSPC suspend while external dir is absent
    store.write_state(
        employee="juno",
        employee_id="emp_1",
        employee_suspension_path=emp_susp_path,
        suspended=False,
        reason="resumed",
        by="cockpit",
        trigger="",
        count=1,
        decision_seq=2,
    )
    store_unmounted = EmployeeSuspensionStore(
        owner_suspensions_dir=owner_susp,
        owner_keys_path=keys_path,
        key_store=ks,
        key_id=key_id,
        external_suspensions_dir=tmp_path / "missing_mount" / "records" / "suspensions",
    )
    store_unmounted.write_state(
        employee="juno",
        employee_id="emp_1",
        employee_suspension_path=emp_susp_path,
        suspended=True,
        reason="canary",
        by="trigger",
        trigger="canary",
        count=2,
        decision_seq=2,
        write_fn=_fail_internal_enospc,
    )
    assert not store_unmounted.owner_path("emp_1").exists()
    assert not emp_susp_path.exists()
    assert (
        read_verified_suspension(emp_susp_path, owner_keys_path=keys_path, expected_employee_id="emp_1").suspended
        is True
    )


def test_registry_approval_ledger_and_remount_reconciliation(tmp_path: Path) -> None:
    ks, keys_path, key_id = _setup_keys(tmp_path)
    reg = OwnerRegistry(tmp_path / "control")
    reg.upsert(
        RegistryEntry(
            employee="juno",
            employee_id="emp_1",
            uid=550,
            gid=550,
            socket_path="/Library/Atlas/run/juno/control.sock",
            root_dir="/Library/Atlas/employees/juno",
            status="active",
            role="software_engineer",
        )
    )
    assert reg.get("juno").uid == 550
    assert reg.get_by_id("emp_1").employee == "juno"
    assert stat.S_IMODE(reg.path.stat().st_mode) == 0o600

    ledger = OwnerApprovalLedger(tmp_path / "control" / "approvals")
    rec = ledger.append(
        employee="juno",
        employee_id="emp_1",
        approval_id="apr_1",
        task_id="t_1",
        tool="git_push",
        target="owner/practice-repo",
        args={"b": 2, "a": 1},
        decision="allow",
        decided_by="cockpit",
        tainted=False,
    )
    assert rec["args_sha256"] == canonical_args_sha256({"a": 1, "b": 2})
    assert stat.S_IMODE(ledger.ledger_path("juno").stat().st_mode) == 0o600

    # Remount reconciliation: higher external count overrides active internal state; older external does not overwrite newer internal
    active_doc = sign_suspension_dict(
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=key_id,
        employee="juno",
        employee_id="emp_1",
        suspended=False,
        since=None,
        reason="resumed",
        by="cockpit",
        trigger="",
        count=2,
        decision_seq=4,
    )
    susp_higher_doc = sign_suspension_dict(
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=key_id,
        employee="juno",
        employee_id="emp_1",
        suspended=True,
        since=1_800_000_000,
        reason="external suspend",
        by="trigger",
        trigger="canary",
        count=3,
        decision_seq=4,
    )
    p_int = tmp_path / "int.json"
    p_ext = tmp_path / "ext.json"
    p_int.write_text(json.dumps(active_doc), encoding="utf-8")
    p_ext.write_text(json.dumps(susp_higher_doc), encoding="utf-8")
    os.chmod(p_int, 0o600)
    os.chmod(p_ext, 0o600)
    r_int = read_verified_suspension(p_int, owner_keys_path=keys_path)
    r_ext = read_verified_suspension(p_ext, owner_keys_path=keys_path)
    assert reconcile_external_suspension(r_int, r_ext).suspended is True
    assert reconcile_external_suspension(r_int, r_ext).count == 3
    # Reverse (internal newer count=3, external older count=2): internal wins!
    assert reconcile_external_suspension(r_ext, r_int).count == 3
    assert reconcile_external_suspension(r_int, None, external_has_offboard_cert=True).suspended is True


def test_tripwire_hardlink_nonce_hashes_enospc_isolation_and_fail_closed_reconcile(tmp_path: Path) -> None:
    import hashlib

    ks, keys_path, key_id = _setup_keys(tmp_path)
    uid = os.geteuid()
    armed_dir = tmp_path / "emp" / "tripwire" / "armed"
    work_dir = tmp_path / "emp" / "work"
    tripwire_dir = tmp_path / "emp" / "tripwire"
    work_dir.mkdir(parents=True)
    ensure_tripwire_events_file(tripwire_dir / EVENTS_FILENAME, set_uappnd=False)
    owner_arm_state = tmp_path / "control" / "arm_juno.json"

    # 1. Replaying older armed token fails once owner re-arms with fresh arm_nonce
    tok1 = arm_tripwire_token(
        armed_dir,
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=key_id,
        employee_id="emp_1",
        armed_for_seq=1,
        armed_for_suspension_count=0,
        owner_arm_state_path=owner_arm_state,
    )
    saved_old = tok1.read_bytes()
    arm_tripwire_token(
        armed_dir,
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=key_id,
        employee_id="emp_1",
        armed_for_seq=1,
        armed_for_suspension_count=0,
        owner_arm_state_path=owner_arm_state,
    )
    tok1.write_bytes(saved_old)
    os.chmod(tok1, 0o640)
    res_replay = verify_tripwire_token(
        armed_dir,
        owner_keys_path=keys_path,
        expected_owner_uid=uid,
        employee_id="emp_1",
        expected_seq=1,
        expected_suspension_count=0,
        owner_arm_state_path=owner_arm_state,
    )
    assert res_replay.ok is False and res_replay.code == "nonce_mismatch"

    # Re-arm cleanly, then verify hardlink st_nlink > 1 is rejected
    arm_tripwire_token(
        armed_dir,
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=key_id,
        employee_id="emp_1",
        armed_for_seq=1,
        armed_for_suspension_count=0,
        owner_arm_state_path=owner_arm_state,
    )
    hardlink_path = tmp_path / "evil_hardlink.json"
    os.link(tok1, hardlink_path)
    res_hl = verify_tripwire_token(
        armed_dir,
        owner_keys_path=keys_path,
        expected_owner_uid=uid,
        employee_id="emp_1",
        expected_seq=1,
        expected_suspension_count=0,
        owner_arm_state_path=owner_arm_state,
    )
    assert res_hl.ok is False and res_hl.code == "hardlink_detected"
    hardlink_path.unlink()

    # 2. Exact SHA-256 acknowledged_hashes blocks line-append confusion
    line1 = json.dumps({"kind": "tripwire", "trigger": "canary", "ts": 100})
    line2 = json.dumps({"kind": "tripwire", "trigger": "tamper", "ts": 101})
    (tripwire_dir / EVENTS_FILENAME).write_text(line1 + "\n", encoding="utf-8")
    h1 = hashlib.sha256(line1.encode("utf-8")).hexdigest()
    ok_ack = startup_tripwire_check(
        tripwire_dir=tripwire_dir,
        work_dir=work_dir,
        owner_keys_path=keys_path,
        expected_owner_uid=uid,
        employee_id="emp_1",
        expected_seq=1,
        expected_suspension_count=0,
        acknowledged_hashes=frozenset({h1}),
        owner_arm_state_path=owner_arm_state,
    )
    assert ok_ack.ok is True
    with open(tripwire_dir / EVENTS_FILENAME, "a", encoding="utf-8") as fh:
        fh.write(line2 + "\n")
    blocked_new = startup_tripwire_check(
        tripwire_dir=tripwire_dir,
        work_dir=work_dir,
        owner_keys_path=keys_path,
        expected_owner_uid=uid,
        employee_id="emp_1",
        expected_seq=1,
        expected_suspension_count=0,
        acknowledged_hashes=frozenset({h1}),
        owner_arm_state_path=owner_arm_state,
    )
    assert blocked_new.ok is False and blocked_new.code == "tripwire_triggered"

    # 3. owner_invalidate_suspensions_on_enospc isolates errors per path and raises OSError
    p_bad = tmp_path / "bad_dir_as_file"
    p_bad.mkdir()
    p_good = tmp_path / "good_susp.json"
    p_good.write_text("{\"suspended\":false}", encoding="utf-8")
    with pytest.raises(OSError):
        owner_invalidate_suspensions_on_enospc([p_bad, p_good])
    assert not p_good.exists()

    # 4. reconcile_external_suspension never clears fail_closed or suspended internal state
    from atlas.employees.registry import verify_suspension_doc

    corrupt_path = tmp_path / "corrupt_int.json"
    corrupt_path.write_text("{corrupt", encoding="utf-8")
    r_corrupt = read_verified_suspension(corrupt_path, owner_keys_path=keys_path)
    assert r_corrupt.fail_closed is True
    r_ext_active = verify_suspension_doc(
        sign_suspension_dict(
            key_store=ks,
            owner_keys_path=keys_path,
            key_id=key_id,
            employee="juno",
            employee_id="emp_1",
            suspended=False,
            since=None,
            reason="resumed",
            by="cockpit",
            trigger="",
            count=5,
            decision_seq=5,
        ),
        owner_keys_path=keys_path,
    )
    r_int_susp = verify_suspension_doc(
        sign_suspension_dict(
            key_store=ks,
            owner_keys_path=keys_path,
            key_id=key_id,
            employee="juno",
            employee_id="emp_1",
            suspended=True,
            since=100,
            reason="local trip",
            by="trigger",
            trigger="canary",
            count=2,
            decision_seq=2,
        ),
        owner_keys_path=keys_path,
    )
    assert reconcile_external_suspension(r_corrupt, r_ext_active).suspended is True
    assert reconcile_external_suspension(r_corrupt, r_ext_active).fail_closed is True
    assert reconcile_external_suspension(r_int_susp, r_ext_active).suspended is True

    # 5. Round-2 regressions: hardlink+rename-back defeated by inode truncate in disarm_tripwire_token; revoked suspension key rejected
    hl_dir = tmp_path / "hl_disarm" / "armed"
    arm_state_2 = tmp_path / "control" / "arm_hl.json"
    tok_main = arm_tripwire_token(
        hl_dir,
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=key_id,
        employee_id="emp_1",
        armed_for_seq=1,
        armed_for_suspension_count=0,
        owner_arm_state_path=arm_state_2,
    )
    backup_hl = hl_dir / "backup_token.json"
    os.link(tok_main, backup_hl)
    assert disarm_tripwire_token(hl_dir, owner_arm_state_path=arm_state_2) is True
    assert backup_hl.stat().st_size == 0
    backup_hl.rename(tok_main)
    assert (
        verify_tripwire_token(
            hl_dir,
            owner_keys_path=keys_path,
            expected_owner_uid=uid,
            employee_id="emp_1",
            expected_seq=1,
            expected_suspension_count=0,
            require_arm_state=True,
        ).ok
        is False
    )

    from atlas.employees.signing import OwnerKeyRecord, load_owner_keys, save_owner_keys

    loaded_k = load_owner_keys(keys_path)
    orig_k = loaded_k[key_id]
    loaded_k[key_id] = OwnerKeyRecord(
        key_id=orig_k.key_id,
        algorithm=orig_k.algorithm,
        public_key=orig_k.public_key,
        signer_kind=orig_k.signer_kind,
        allowed_kinds=orig_k.allowed_kinds,
        revoked_at=100,
    )
    save_owner_keys(keys_path, loaded_k)
    assert verify_suspension_doc(r_ext_active.to_dict(), owner_keys_path=keys_path).fail_closed is True
    with pytest.raises(Exception, match="revoked"):
        sign_suspension_dict(
            key_store=ks,
            owner_keys_path=keys_path,
            key_id=key_id,
            employee="juno",
            employee_id="emp_1",
            suspended=False,
            since=None,
            reason="evil",
            by="cockpit",
            trigger="",
            count=1,
            decision_seq=2,
        )


def test_tripwire_round3_regressions(tmp_path: Path) -> None:
    from atlas.employees.tripwire import TripwireDisarmError, disarm_tripwire_token, read_owner_arm_nonce

    # Missing or unreadable owner arm-state returns None instead of crashing
    assert (
        read_owner_arm_nonce(
            tmp_path / "does-not-exist.json",
            expected_employee_id="emp_1",
            expected_seq=1,
            expected_suspension_count=0,
        )
        is None
    )
    unreadable = tmp_path / "arm.json"
    unreadable.write_text('{"arm_nonce":"abc"}', encoding="utf-8")
    os.chmod(unreadable, 0o000)
    try:
        if os.geteuid() != 0:
            assert (
                read_owner_arm_nonce(
                    unreadable,
                    expected_employee_id="emp_1",
                    expected_seq=1,
                    expected_suspension_count=0,
                )
                is None
            )
    finally:
        os.chmod(unreadable, 0o600)

    # disarm_tripwire_token fails closed when truncate/full_fsync fails even if unlink succeeds
    armed_dir = tmp_path / "armed"
    armed_dir.mkdir()
    (armed_dir / TOKEN_FILENAME).write_text('{"arm_nonce":"x"}', encoding="utf-8")
    fsync_calls = [0]

    def _fail_inode_fsync(_fd: int) -> None:
        fsync_calls[0] += 1
        if fsync_calls[0] == 1:
            raise OSError("disk io error")

    with pytest.raises(TripwireDisarmError, match="truncate/sync failed"):
        disarm_tripwire_token(
            armed_dir,
            full_fsync_fn=_fail_inode_fsync,
            unlink_fn=lambda _p, **_kw: None,
        )

    # Round-4 regressions:
    # 1. write_state(..., acknowledged_tripwire_hashes=None) preserves prior acknowledged hashes
    ks_r4 = InMemoryKeyStore()
    keys_r4 = tmp_path / "r4" / "owner-keys.json"
    rec_r4 = generate_owner_ed25519_key(ks_r4, keys_r4)
    store_r4 = EmployeeSuspensionStore(
        owner_suspensions_dir=tmp_path / "r4" / "susp",
        owner_keys_path=keys_r4,
        key_store=ks_r4,
        key_id=rec_r4.key_id,
    )
    emp_susp_r4 = tmp_path / "r4" / "emp" / "suspension.json"
    h_a = "a" * 64
    store_r4.write_state(
        employee="juno",
        employee_id="emp_1",
        employee_suspension_path=emp_susp_r4,
        suspended=False,
        reason="acked",
        by="cockpit",
        trigger="",
        count=1,
        decision_seq=2,
        acknowledged_tripwire_hashes=[h_a],
    )
    store_r4.write_state(
        employee="juno",
        employee_id="emp_1",
        employee_suspension_path=emp_susp_r4,
        suspended=True,
        reason="later-budget",
        by="trigger",
        trigger="budget",
        count=2,
        decision_seq=2,
    )
    rec_after = store_r4.read_authoritative(
        employee="juno",
        employee_id="emp_1",
        employee_suspension_path=emp_susp_r4,
    )
    assert rec_after.acknowledged_tripwire_hashes == (h_a,)

    # 2. verify_tripwire_token rejects keys revoked solely via revoked_at_seq
    arm_r4 = tmp_path / "r4" / "armed"
    arm_tripwire_token(
        arm_r4,
        key_store=ks_r4,
        owner_keys_path=keys_r4,
        key_id=rec_r4.key_id,
        employee_id="emp_1",
        armed_for_seq=3,
        armed_for_suspension_count=2,
    )
    from atlas.employees.signing import OwnerKeyRecord, load_owner_keys, save_owner_keys

    loaded_r4 = load_owner_keys(keys_r4)
    orig_r4 = loaded_r4[rec_r4.key_id]
    loaded_r4[rec_r4.key_id] = OwnerKeyRecord(
        key_id=orig_r4.key_id,
        algorithm=orig_r4.algorithm,
        public_key=orig_r4.public_key,
        signer_kind=orig_r4.signer_kind,
        allowed_kinds=orig_r4.allowed_kinds,
        revoked_at=None,
        revoked_at_seq=2,
    )
    save_owner_keys(keys_r4, loaded_r4)
    res_rev = verify_tripwire_token(
        arm_r4,
        owner_keys_path=keys_r4,
        expected_owner_uid=os.geteuid(),
        employee_id="emp_1",
        expected_seq=3,
        expected_suspension_count=2,
    )
    assert res_rev.ok is False and res_rev.code == "revoked_key"

    # Round-7 regressions:
    # 1. Mounted corrupt/bad-mode external suspension mirror fails closed instead of falling back to internal
    ext_dir = tmp_path / "r7" / "ext"
    ext_dir.mkdir(parents=True)
    store_r7 = EmployeeSuspensionStore(
        owner_suspensions_dir=tmp_path / "r7" / "owner",
        owner_keys_path=keys_r4,
        key_store=ks_r4,
        key_id=rec_r4.key_id,
        external_suspensions_dir=ext_dir,
        expected_owner_uid=os.geteuid(),
    )
    loaded_r4[rec_r4.key_id] = orig_r4
    save_owner_keys(keys_r4, loaded_r4)
    emp_susp_r7 = tmp_path / "r7" / "emp" / "suspension.json"
    store_r7.write_state(
        employee="juno",
        employee_id="emp_1",
        employee_suspension_path=emp_susp_r7,
        suspended=False,
        reason="ok",
        by="owner",
        trigger="",
        count=0,
        decision_seq=1,
    )
    os.chmod(ext_dir / "emp_1.json", 0o644)
    try:
        bad_mode_rec = store_r7.read_authoritative(
            employee="juno",
            employee_id="emp_1",
            employee_suspension_path=emp_susp_r7,
        )
        assert bad_mode_rec.fail_closed is True and bad_mode_rec.suspended is True
    finally:
        os.chmod(ext_dir / "emp_1.json", 0o600)

    # 2. startup_tripwire_check returns latch_unreadable on non-ENOENT lstat OSError
    from atlas.employees.tripwire import startup_tripwire_check

    not_a_dir = tmp_path / "r7" / "work_file"
    not_a_dir.write_text("x", encoding="utf-8")
    res_lstat = startup_tripwire_check(
        tripwire_dir=tmp_path / "r7" / "tw",
        work_dir=not_a_dir,
        owner_keys_path=keys_r4,
        expected_owner_uid=os.geteuid(),
        employee_id="emp_1",
        expected_seq=1,
        expected_suspension_count=0,
    )
    assert res_lstat.ok is False and res_lstat.code == "latch_unreadable"
