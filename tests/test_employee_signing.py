from __future__ import annotations

import hashlib
import json
import time
from decimal import Decimal
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
import pytest

from atlas.employees.contracts import SigningHook, SigningVerifier
from atlas.employees.signing import (
    DOMAIN_PREFIX,
    GENESIS_PREV_HASH,
    HIRE_MAX_SECONDS,
    DecisionSigner,
    DecisionVerifier,
    EmployeeSigningHook,
    InMemoryKeyStore,
    OwnerKeyRecord,
    b64u_decode,
    b64u_encode,
    envelope_line_sha256,
    generate_owner_ed25519_key,
    load_owner_keys,
    save_owner_keys,
)


def _hire_payload() -> dict:
    return {
        "role": "software_engineer",
        "client": "internal",
        "owner": "navneet",
        "listed_people": [123456],
        "targets": ["owner/practice-repo"],
        "model": "gpt-5-mini",
        "model_price_usd": {
            "input": "0.25",
            "cached_input": "0.025",
            "output": "2.00",
            "cache_write": "0.3125",
        },
        "monthly_budget_usd": "20.00",
        "tool_allowlist": ["fs_read", "fs_write", "shell_run"],
        "config_sha256": "a" * 64,
        "role_pack_sha256": "b" * 64,
        "probation_stage": "probation",
    }


def _setup_signer(tmp_path: Path, *, allowed_kinds=None):
    ks = InMemoryKeyStore()
    keys_path = tmp_path / "trust" / "owner-keys.json"
    rec = generate_owner_ed25519_key(ks, keys_path)
    if allowed_kinds is not None:
        loaded = load_owner_keys(keys_path)
        loaded[rec.key_id] = OwnerKeyRecord(
            key_id=rec.key_id,
            algorithm=rec.algorithm,
            public_key=rec.public_key,
            signer_kind=rec.signer_kind,
            allowed_kinds=tuple(allowed_kinds),
        )
        save_owner_keys(keys_path, loaded)
    verifier = DecisionVerifier(keys_path)
    signer = DecisionSigner(ks, verifier)
    assert isinstance(verifier, SigningVerifier)
    return ks, keys_path, rec.key_id, verifier, signer


def test_independent_ed25519_verification_and_tamper_rejection(tmp_path: Path) -> None:
    ks, keys_path, key_id, verifier, signer = _setup_signer(tmp_path)
    decisions = tmp_path / "decisions.jsonl"
    now = 1_800_000_000
    env = signer.append_decision(
        decisions,
        kind="hire",
        employee="juno",
        employee_id="emp_01",
        valid_until=now + 86400 * 90,
        payload=_hire_payload(),
        key_id=key_id,
        now=now,
    )

    # Independent verification directly via cryptography Ed25519PublicKey and manual canonical JSON
    keys = load_owner_keys(keys_path)
    raw_pub = b64u_decode(keys[key_id].public_key)
    body = {k: v for k, v in env.items() if k != "signature"}
    manual_signed = b"atlas-decision-v1\n" + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    ed25519.Ed25519PublicKey.from_public_bytes(raw_pub).verify(b64u_decode(env["signature"]), manual_signed)

    # Tampered payload fails
    tampered = dict(env, payload={**env["payload"], "monthly_budget_usd": "9999.00"})
    assert verifier.verify_envelope(tampered, now=now).code == "invalid_signature"

    # Forged key_id fails
    assert verifier.verify_envelope({**env, "key_id": "owner-ed25519-unknown"}, now=now).code == "unknown_key"

    # Clock skew (> +60s) reports distinct code and fails closed
    assert verifier.verify_envelope(env, now=now - 61).code == "clock_skew"
    assert verifier.verify_envelope(env, now=now - 61).ok is False

    # Unknown top-level field & float rejection
    assert verifier.verify_envelope({**env, "extra": 1}, now=now).code == "unknown_field"
    bad_float = dict(env, payload={**env["payload"], "monthly_budget_usd": 20.0})
    assert verifier.verify_envelope(bad_float, now=now).code == "invalid_schema"


def test_per_kind_valid_until_and_key_restrictions(tmp_path: Path) -> None:
    ks, keys_path, key_id, verifier, signer = _setup_signer(tmp_path)
    now = 1_800_000_000

    # hire requires non-null valid_until > issued_at
    with pytest.raises(Exception):
        signer.sign_envelope(
            kind="hire",
            employee="juno",
            employee_id="emp_1",
            seq=1,
            prev_hash=GENESIS_PREV_HASH,
            issued_at=now,
            valid_until=None,
            payload=_hire_payload(),
            key_id=key_id,
        )

    # widening > 30 days or null rejected
    w_payload = {"autonomy_level": "probation", "tasks_completed": 0, "suspensions_since_hire": 0, "budget_usd": "25.00", "reason": "bump"}
    with pytest.raises(Exception):
        signer.sign_envelope(
            kind="widening",
            employee="juno",
            employee_id="emp_1",
            seq=2,
            prev_hash="a" * 64,
            issued_at=now,
            valid_until=now + 31 * 86400,
            payload=w_payload,
            key_id=key_id,
        )

    # resume > 3600s rejected
    r_payload = {"reason": "ok", "resumes_suspension_count": 1, "resumes_since": now - 10, "after_trigger": "blocked"}
    with pytest.raises(Exception):
        signer.sign_envelope(
            kind="resume",
            employee="juno",
            employee_id="emp_1",
            seq=2,
            prev_hash="a" * 64,
            issued_at=now,
            valid_until=now + 3601,
            payload=r_payload,
            key_id=key_id,
        )

    # offboard and template_change require valid_until = None
    off_payload = {
        "install_or_employee_id": "emp_1",
        "reason": "done",
        "plan_sha256": "a" * 64,
        "archive_sha256": "b" * 64,
        "audit_sha256s": ["c" * 64],
        "checks_passed": True,
    }
    with pytest.raises(Exception):
        signer.sign_envelope(
            kind="offboard",
            employee="juno",
            employee_id="emp_1",
            seq=2,
            prev_hash="a" * 64,
            issued_at=now,
            valid_until=now + 100,
            payload=off_payload,
            key_id=key_id,
        )

    # Restricted key allowed_kinds enforcement + revoked key at issued_at
    _ks2, _kp2, k_restricted, v2, s2 = _setup_signer(tmp_path / "r", allowed_kinds=["resume"])
    with pytest.raises(Exception, match="not allowed"):
        s2.sign_envelope(
            kind="widening",
            employee="juno",
            employee_id="emp_1",
            seq=1,
            prev_hash=GENESIS_PREV_HASH,
            issued_at=now,
            valid_until=now + 86400,
            payload=w_payload,
            key_id=k_restricted,
        )
    env_r = s2.sign_envelope(
        kind="resume",
        employee="juno",
        employee_id="emp_1",
        seq=1,
        prev_hash=GENESIS_PREV_HASH,
        issued_at=now,
        valid_until=now + 600,
        payload=r_payload,
        key_id=k_restricted,
    )
    assert v2.verify_envelope(env_r, now=now).ok is True
    loaded = load_owner_keys(tmp_path / "r" / "trust" / "owner-keys.json")
    loaded[k_restricted] = OwnerKeyRecord(
        key_id=k_restricted,
        algorithm="ed25519",
        public_key=loaded[k_restricted].public_key,
        signer_kind="owner_keychain",
        allowed_kinds=("resume",),
        revoked_at=now,
    )
    save_owner_keys(tmp_path / "r" / "trust" / "owner-keys.json", loaded)
    assert v2.verify_envelope(env_r, now=now).code == "revoked_key"


def test_probation_20_task_gate_expiry_replay_and_retirement(tmp_path: Path) -> None:
    ks, _kp, key_id, verifier, signer = _setup_signer(tmp_path)
    decisions = tmp_path / "employees" / "juno" / "control" / "decisions.jsonl"
    tombstones = tmp_path / "control" / "offboarded-ids.jsonl"
    now = int(time.time()) - 86400 * 30

    e1 = signer.append_decision(
        decisions,
        kind="hire",
        employee="juno",
        employee_id="emp_juno_1",
        valid_until=now + 86400 * 60,
        payload=_hire_payload(),
        key_id=key_id,
        now=now,
        offboarded_ids_path=tombstones,
    )

    # First earned widening refused at 19 tasks (both owner-verified and payload)
    with pytest.raises(Exception, match="20"):
        signer.append_decision(
            decisions,
            kind="widening",
            employee="juno",
            employee_id="emp_juno_1",
            valid_until=now + 86400 * 30,
            payload={"autonomy_level": "earned", "tasks_completed": 19, "suspensions_since_hire": 0, "reason": "early"},
            key_id=key_id,
            now=now + 10,
            owner_verified_tasks_completed=19,
            owner_verified_suspensions_since_hire=0,
        )

    # Budget-only widening keeping autonomy_level="probation" IS allowed before 20 tasks
    e2 = signer.append_decision(
        decisions,
        kind="widening",
        employee="juno",
        employee_id="emp_juno_1",
        valid_until=now + 86400 * 10,
        payload={
            "autonomy_level": "probation",
            "tasks_completed": 5,
            "suspensions_since_hire": 0,
            "budget_usd": "30.00",
            "reason": "budget bump",
        },
        key_id=key_id,
        now=now + 10,
    )
    eff_b = verifier.evaluate_effective_state([e1, e2], now=now + 20)
    assert eff_b.autonomy_level == "probation" and eff_b.monthly_budget_usd == Decimal("30.00")

    # Even if an adversarial chain manually contains a 19-task earned widening, Phase B rejects widening -> stays probation
    forged_w = signer.sign_envelope(
        kind="widening",
        employee="juno",
        employee_id="emp_juno_1",
        seq=3,
        prev_hash=envelope_line_sha256(e2),
        issued_at=now + 30,
        valid_until=now + 86400 * 10,
        payload={"autonomy_level": "earned", "tasks_completed": 25, "suspensions_since_hire": 0, "reason": "fake"},
        key_id=key_id,
    )
    eff_rej = verifier.evaluate_effective_state(
        [e1, e2, forged_w],
        now=now + 40,
        owner_verified_tasks_completed=19,
        owner_verified_suspensions_since_hire=0,
    )
    assert eff_rej.autonomy_level == "probation"
    assert "probation_gate_failed" in eff_rej.widening_rejected_reason

    # 20 tasks + 0 suspensions succeeds and expires cleanly back to probation without suspending!
    e3 = signer.append_decision(
        decisions,
        kind="widening",
        employee="juno",
        employee_id="emp_juno_1",
        valid_until=now + 86400 * 15,
        payload={"autonomy_level": "earned", "tasks_completed": 20, "suspensions_since_hire": 0, "reason": "earned it"},
        key_id=key_id,
        now=now + 100,
        owner_verified_tasks_completed=20,
        owner_verified_suspensions_since_hire=0,
    )
    eff_earned = verifier.evaluate_effective_state(
        [e1, e2, e3], now=now + 200, owner_verified_tasks_completed=20, owner_verified_suspensions_since_hire=0
    )
    assert eff_earned.status == "active" and eff_earned.autonomy_level == "earned"

    # Past widening valid_until (still inside hire valid_until) -> drops back to probation without suspending
    eff_expired_w = verifier.evaluate_effective_state(
        [e1, e2, e3],
        now=now + 86400 * 16,
        owner_verified_tasks_completed=20,
        owner_verified_suspensions_since_hire=0,
    )
    assert eff_expired_w.status == "active"
    assert eff_expired_w.autonomy_level == "probation"
    assert eff_expired_w.monthly_budget_usd == Decimal("20.00")

    # Replay protection & stale resume count rejection
    e4_resume = signer.append_decision(
        decisions,
        kind="resume",
        employee="juno",
        employee_id="emp_juno_1",
        valid_until=now + 86400 * 20 + 600,
        payload={"reason": "ok", "resumes_suspension_count": 2, "resumes_since": now + 86400 * 20 - 5, "after_trigger": "blocked"},
        key_id=key_id,
        now=now + 86400 * 20,
    )
    # Replay older seq refused
    assert (
        verifier.validate_incoming_decision(
            e4_resume,
            highest_seq=e4_resume["seq"],
            last_line_sha256=envelope_line_sha256(e4_resume),
            employee="juno",
            employee_id="emp_juno_1",
            now=now + 86400 * 20 + 10,
            suspension_count=2,
        ).code
        == "seq_replay"
    )
    # Resume from suspension #2 rejected on suspension #3
    assert (
        verifier.validate_incoming_decision(
            signer.sign_envelope(
                kind="resume",
                employee="juno",
                employee_id="emp_juno_1",
                seq=e4_resume["seq"] + 1,
                prev_hash=envelope_line_sha256(e4_resume),
                issued_at=now + 86400 * 21,
                valid_until=now + 86400 * 21 + 600,
                payload={"reason": "stale", "resumes_suspension_count": 2, "resumes_since": 1, "after_trigger": "blocked"},
                key_id=key_id,
            ),
            highest_seq=e4_resume["seq"],
            last_line_sha256=envelope_line_sha256(e4_resume),
            employee="juno",
            employee_id="emp_juno_1",
            now=now + 86400 * 21 + 10,
            suspension_count=3,
        ).code
        == "stale_resume"
    )

    # EmployeeSigningHook writes offboard decision and tombstone blocking future hire/resume of emp_juno_1
    hook = EmployeeSigningHook(
        signer=signer,
        key_id=key_id,
        decisions_path_for_employee=lambda name: tmp_path / "employees" / name / "control" / "decisions.jsonl",
        offboarded_ids_path=tombstones,
        records_dir=tmp_path / "records",
    )
    assert isinstance(hook, SigningHook)
    hook_res = hook.sign_offboard_certificate(
        "emp_juno_1",
        {
            "employee": "juno",
            "reason": "finished pilot",
            "plan_sha256": "a" * 64,
            "archive_sha256": "b" * 64,
            "audit_sha256s": ["c" * 64],
            "checks_passed": True,
        },
    )
    assert hook_res.ok is True
    with pytest.raises(Exception, match="retired|offboard"):
        signer.append_decision(
            tmp_path / "employees" / "juno2" / "control" / "decisions.jsonl",
            kind="hire",
            employee="juno",
            employee_id="emp_juno_1",
            valid_until=now + 86400 * 99,
            payload=_hire_payload(),
            key_id=key_id,
            now=now + 86400 * 25,
            offboarded_ids_path=tombstones,
        )


def test_es256_webauthn_passkey_verification(tmp_path: Path) -> None:
    rp_id = "atlas.example.ts.net"
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    raw_ec_pub = ec_priv.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    keys_path = tmp_path / "keys.json"
    kid = "phone-passkey-1"
    save_owner_keys(
        keys_path,
        {
            kid: OwnerKeyRecord(
                key_id=kid,
                algorithm="es256-webauthn",
                public_key=b64u_encode(raw_ec_pub),
                signer_kind="phone_passkey",
                allowed_kinds=("resume", "widening"),
                rp_id=rp_id,
            )
        },
    )
    now = 1_800_000_000
    env = {
        "version": 1,
        "kind": "resume",
        "employee": "juno",
        "employee_id": "emp_1",
        "seq": 1,
        "prev_hash": GENESIS_PREV_HASH,
        "issued_at": now,
        "valid_until": now + 600,
        "payload": {"reason": "ok", "resumes_suspension_count": 1, "resumes_since": now - 5, "after_trigger": "blocked"},
        "key_id": kid,
        "signer_kind": "phone_passkey",
        "signature": "pending",
    }
    signed_bytes = DOMAIN_PREFIX + json.dumps(
        {k: v for k, v in env.items() if k != "signature"}, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")

    def make_webauthn_sig(*, flags: int = 0x05, origin: str = f"https://{rp_id}", cross_origin: bool = False) -> str:
        challenge = b64u_encode(hashlib.sha256(signed_bytes).digest())
        client_obj = {"type": "webauthn.get", "challenge": challenge, "origin": origin}
        if cross_origin:
            client_obj["crossOrigin"] = True
        client_raw = json.dumps(client_obj).encode("utf-8")
        auth_data = hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([flags]) + b"\x00\x00\x00\x01"
        der_sig = ec_priv.sign(auth_data + hashlib.sha256(client_raw).digest(), ec.ECDSA(hashes.SHA256()))
        return b64u_encode(
            json.dumps(
                {
                    "authenticatorData": b64u_encode(auth_data),
                    "clientDataJSON": b64u_encode(client_raw),
                    "signature": b64u_encode(der_sig),
                }
            ).encode("utf-8")
        )

    v = DecisionVerifier(keys_path)
    assert v.verify_envelope({**env, "signature": make_webauthn_sig()}, now=now).ok is True
    # Missing UV bit (0x01 only) fails
    assert v.verify_envelope({**env, "signature": make_webauthn_sig(flags=0x01)}, now=now).ok is False
    # Wrong origin fails
    assert v.verify_envelope({**env, "signature": make_webauthn_sig(origin="https://evil.test")}, now=now).ok is False
    # crossOrigin=True fails
    assert v.verify_envelope({**env, "signature": make_webauthn_sig(cross_origin=True)}, now=now).ok is False
    # Computer-only kind ("hire") disallowed for this key
    assert v.verify_envelope({**env, "kind": "hire", "payload": _hire_payload(), "valid_until": now + 1000, "signature": make_webauthn_sig()}, now=now).code == "kind_not_allowed"


def test_signing_round1_revocation_monotonic_hire_cap_and_offboard_idempotency(tmp_path: Path) -> None:
    ks, keys_path, key_id, verifier, signer = _setup_signer(tmp_path)
    now = int(time.time()) - 100
    decisions = tmp_path / "employees" / "juno" / "control" / "decisions.jsonl"

    # Hire valid_until > HIRE_MAX_SECONDS rejected
    with pytest.raises(Exception, match="maximum duration|366|valid_until"):
        signer.append_decision(
            decisions,
            kind="hire",
            employee="juno",
            employee_id="emp_1",
            valid_until=now + HIRE_MAX_SECONDS + 10,
            payload=_hire_payload(),
            key_id=key_id,
            now=now,
        )

    e1 = signer.append_decision(
        decisions,
        kind="hire",
        employee="juno",
        employee_id="emp_1",
        valid_until=now + 86400 * 30,
        payload=_hire_payload(),
        key_id=key_id,
        now=now,
    )
    # Shared-chain role_pack and template_change decisions pass schema and chain verification
    shared_decisions = tmp_path / "shared" / "decisions.jsonl"
    s1 = signer.append_decision(
        shared_decisions,
        kind="role_pack",
        employee=None,
        employee_id=None,
        valid_until=None,
        payload={
            "pack_id": "qa-pack",
            "pack_version": "1.0.0",
            "manifest_sha256": "c" * 64,
            "files": {"ROLE.md": "d" * 64},
        },
        key_id=key_id,
        now=now + 10,
    )
    s2 = signer.append_decision(
        shared_decisions,
        kind="template_change",
        employee=None,
        employee_id=None,
        valid_until=None,
        payload={
            "template_id": "t-v2",
            "template_version": "2.0.0",
            "template_sha256": "e" * 64,
            "previous_sha256": "f" * 64,
            "summary": "harden sandbox",
        },
        key_id=key_id,
        now=now + 20,
    )
    assert s1["seq"] == 1 and s2["seq"] == 2
    assert verifier.verify_chain([s1, s2], now=now + 30).ok is True

    # Non-monotonic issued_at (< prev issued_at) fails verify_chain
    e2 = signer.append_decision(
        decisions,
        kind="widening",
        employee="juno",
        employee_id="emp_1",
        valid_until=now + 86400 * 10,
        payload={"autonomy_level": "probation", "tasks_completed": 1, "suspensions_since_hire": 0, "budget_usd": "25.00", "reason": "bump"},
        key_id=key_id,
        now=now + 10,
    )
    bad_ts = signer.sign_envelope(
        kind="widening",
        employee="juno",
        employee_id="emp_1",
        seq=3,
        prev_hash=envelope_line_sha256(e2),
        issued_at=now + 5,
        valid_until=now + 86400 * 10,
        payload={"autonomy_level": "probation", "tasks_completed": 2, "suspensions_since_hire": 0, "budget_usd": "26.00", "reason": "backdated"},
        key_id=key_id,
    )
    chain_res = verifier.verify_chain([e1, e2, bad_ts], now=now + 20)
    assert chain_res.ok is False and chain_res.code == "non_monotonic_issued_at"

    # task_counter enforced inside DecisionVerifier
    verifier_19 = DecisionVerifier(keys_path, task_counter=lambda _eid, _since: 19)
    e3_w = signer.sign_envelope(
        kind="widening",
        employee="juno",
        employee_id="emp_1",
        seq=3,
        prev_hash=envelope_line_sha256(e2),
        issued_at=now + 20,
        valid_until=now + 86400 * 10,
        payload={"autonomy_level": "earned", "tasks_completed": 25, "suspensions_since_hire": 0, "reason": "ready"},
        key_id=key_id,
    )
    assert verifier_19.evaluate_effective_state([e1, e2, e3_w], now=now + 30).autonomy_level == "probation"
    verifier_20 = DecisionVerifier(keys_path, task_counter=lambda _eid, _since: 20)
    assert verifier_20.evaluate_effective_state([e1, e2, e3_w], now=now + 30).autonomy_level == "earned"

    # Backdated key revocation via revoked_at_seq rejects seq > revoked_at_seq
    keys = load_owner_keys(keys_path)
    orig = keys[key_id]
    keys[key_id] = OwnerKeyRecord(
        key_id=orig.key_id,
        algorithm=orig.algorithm,
        public_key=orig.public_key,
        signer_kind=orig.signer_kind,
        allowed_kinds=orig.allowed_kinds,
        revoked_at=now + 1000,
        revoked_at_seq=2,
    )
    save_owner_keys(keys_path, keys)
    assert verifier.verify_envelope(e3_w, now=now + 30).code == "revoked_key"

    # Restore unrevoked key & verify sign_offboard_certificate checks_passed=False rejected and repeat is idempotent
    save_owner_keys(keys_path, {key_id: orig})
    hook = EmployeeSigningHook(
        signer=signer,
        key_id=key_id,
        decisions_path_for_employee=lambda _eid: decisions,
        offboarded_ids_path=tmp_path / "control" / "offboarded-ids.jsonl",
        records_dir=tmp_path / "records",
    )
    bad_cert = hook.sign_offboard_certificate("emp_1", {"employee": "juno"})
    assert bad_cert.ok is False
    plan = {
        "employee": "juno",
        "reason": "done",
        "plan_sha256": "a" * 64,
        "archive_sha256": "b" * 64,
        "audit_sha256s": ["c" * 64],
        "checks_passed": True,
    }
    first_cert = hook.sign_offboard_certificate("emp_1", plan)
    second_cert = hook.sign_offboard_certificate("emp_1", plan)
    assert first_cert.ok is True and second_cert.ok is True

    # Round-2 regressions: conflicting retry plan_sha256 rejected; fake unsigned cert ignored; widened budget resets on resume
    conflict = dict(plan, plan_sha256="f" * 64)
    assert hook.sign_offboard_certificate("emp_1", conflict).ok is False
    assert hook.sign_offboard_certificate("emp_1", {**plan, "checks_passed": ["lint: FAILED"]}).ok is False

    # Widened budget resets back to hire baseline after resume
    wb_dir = tmp_path / "wb"
    dec_wb = wb_dir / "employees" / "juno" / "control" / "decisions.jsonl"
    e_wh = signer.append_decision(dec_wb, kind="hire", employee="juno", employee_id="emp_w", valid_until=now + 86400 * 30, payload=_hire_payload(), key_id=key_id, now=now)
    e_ww = signer.append_decision(
        dec_wb,
        kind="widening",
        employee="juno",
        employee_id="emp_w",
        valid_until=now + 86400 * 10,
        payload={"autonomy_level": "earned", "tasks_completed": 20, "suspensions_since_hire": 0, "budget_usd": "500.00", "reason": "scale"},
        key_id=key_id,
        now=now + 10,
        owner_verified_tasks_completed=20,
        owner_verified_suspensions_since_hire=0,
    )
    e_wr = signer.append_decision(
        dec_wb,
        kind="resume",
        employee="juno",
        employee_id="emp_w",
        valid_until=now + 600,
        payload={"reason": "reset", "resumes_suspension_count": 1, "resumes_since": now + 15, "after_trigger": "canary"},
        key_id=key_id,
        now=now + 20,
    )
    eff_wb = verifier.evaluate_effective_state([e_wh, e_ww, e_wr], now=now + 30, owner_verified_tasks_completed=20)
    assert eff_wb.autonomy_level == "probation"
    assert eff_wb.monthly_budget_usd == Decimal("20.00")

    # check_first_widening_gate fails closed when no owner_verified_tasks_completed or task_counter is passed
    eff_no_counter = verifier.evaluate_effective_state([e_wh, e_ww], now=now + 15)
    assert eff_no_counter.autonomy_level == "probation"

    # Concurrent append_decision serialized cleanly via exclusive_lock
    import threading as _th

    dec_conc = wb_dir / "conc" / "decisions.jsonl"
    signer.append_decision(dec_conc, kind="hire", employee="juno", employee_id="emp_c", valid_until=now + 86400 * 30, payload=_hire_payload(), key_id=key_id, now=now)

    def _w(idx: int) -> None:
        signer.append_decision(
            dec_conc,
            kind="widening",
            employee="juno",
            employee_id="emp_c",
            valid_until=now + 86400 * 10,
            payload={"autonomy_level": "probation", "tasks_completed": idx, "suspensions_since_hire": 0, "reason": "conc"},
            key_id=key_id,
            now=now + 50,
        )

    ths = [_th.Thread(target=_w, args=(i,)) for i in range(4)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    ok_conc, conc_chain = verifier.load_and_verify_decisions_file(dec_conc, now=now + 100)
    assert ok_conc.ok is True and len(conc_chain) == 5

    # Traversal employee_id rejected
    with pytest.raises(Exception, match="identifier"):
        signer.sign_envelope(kind="hire", employee="juno", employee_id="../evil", seq=1, prev_hash=GENESIS_PREV_HASH, issued_at=now, valid_until=now + 86400, payload=_hire_payload(), key_id=key_id)

    # Unsigned fake offboard.cert.json ignored by _record_has_offboard_cert
    fake_rec = wb_dir / "records" / "juno" / "emp_w"
    fake_rec.mkdir(parents=True)
    (fake_rec / "offboard.cert.json").write_text('{"decision":{"kind":"offboard","employee":"juno","employee_id":"emp_w","signature":"bad"}}', encoding="utf-8")
    assert verifier.evaluate_effective_state([e_wh], now=now + 15, records_dir=wb_dir / "records").status == "active"


def test_signing_round3_regressions(tmp_path: Path) -> None:
    from atlas.employees.signing import EmployeeSigningHook, OwnerKeyRecord, SigningError, load_owner_keys, save_owner_keys

    ks = InMemoryKeyStore()
    keys_path = tmp_path / "owner-keys.json"
    rec = generate_owner_ed25519_key(ks, keys_path)
    verifier = DecisionVerifier(keys_path)
    signer = DecisionSigner(ks, verifier)
    now = 1_796_000_000

    # seq > revoked_at_seq refused even when revoked_at is None
    loaded = load_owner_keys(keys_path)
    orig = loaded[rec.key_id]
    loaded[rec.key_id] = OwnerKeyRecord(
        key_id=orig.key_id,
        algorithm=orig.algorithm,
        public_key=orig.public_key,
        signer_kind=orig.signer_kind,
        allowed_kinds=orig.allowed_kinds,
        revoked_at=None,
        revoked_at_seq=2,
    )
    save_owner_keys(keys_path, loaded)
    with pytest.raises(SigningError, match="revoked"):
        signer.sign_envelope(
            kind="hire",
            employee="juno",
            employee_id="emp_r",
            seq=3,
            prev_hash=GENESIS_PREV_HASH,
            issued_at=now,
            valid_until=now + 86400,
            payload=_hire_payload(),
            key_id=rec.key_id,
        )

    # Restore non-revoked key to test offboard certificate checks_passed and retry binding
    loaded[rec.key_id] = orig
    save_owner_keys(keys_path, loaded)
    rec_dir = tmp_path / "records"
    dec_path = tmp_path / "decisions.jsonl"
    e_h = signer.append_decision(
        dec_path,
        kind="hire",
        employee="juno",
        employee_id="emp_r",
        valid_until=now + 86400 * 30,
        payload=_hire_payload(),
        key_id=rec.key_id,
        now=now,
    )
    hook = EmployeeSigningHook(
        signer=signer,
        key_id=rec.key_id,
        decisions_path_for_employee=lambda _e: dec_path,
        offboarded_ids_path=tmp_path / "offboarded.json",
        records_dir=rec_dir,
    )
    bad_chk = hook.sign_offboard_certificate(
        "emp_r",
        {
            "employee": "juno",
            "checks_passed": ["skipped"],
            "plan_sha256": "p" * 64,
            "archive_sha256": "r" * 64,
            "audit_sha256s": ["a" * 64],
            "reason": "offboard",
        },
    )
    assert bad_chk.ok is False and "checks_passed" in bad_chk.detail

    cert1 = hook.sign_offboard_certificate(
        "emp_r",
        {
            "employee": "juno",
            "checks_passed": ["ok"],
            "plan_sha256": "p" * 64,
            "archive_sha256": "r" * 64,
            "audit_sha256s": ["a" * 64],
            "reason": "offboard",
        },
    )
    assert cert1.ok is True
    cert_conflict = hook.sign_offboard_certificate(
        "emp_r",
        {
            "employee": "juno",
            "checks_passed": ["ok"],
            "plan_sha256": "p" * 64,
            "archive_sha256": "r" * 64,
            "audit_sha256s": ["b" * 64],
            "reason": "offboard",
        },
    )
    assert cert_conflict.ok is False and "Conflicting" in cert_conflict.detail

    # Round-4 regressions:
    # 1. _checks_passed_valid rejects substring false-positives ("unverified", "password", "token", "broken")
    from atlas.employees.signing import _checks_passed_valid

    for bad_val in (["unverified"], ["password"], ["token"], ["broken"], ["not:ok"], ["disk:not:ok"], ["audit:not:ok"], ["a/fail:ok"]):
        assert _checks_passed_valid(bad_val) is False, bad_val
    for good_val in (True, ["ok"], ["passed"], ["tests:passed"], ["ci=ok"]):
        assert _checks_passed_valid(good_val) is True, good_val

    # 2. A later non-budget resume in the same month does NOT clear budget_widening_required from earlier budget resume
    dec_b = tmp_path / "budget_lock.jsonl"
    signer.append_decision(
        dec_b,
        kind="hire",
        employee="juno",
        employee_id="emp_b",
        valid_until=now + 86400 * 30,
        payload=_hire_payload(),
        key_id=rec.key_id,
        now=now,
    )
    signer.append_decision(
        dec_b,
        kind="resume",
        employee="juno",
        employee_id="emp_b",
        valid_until=now + 600,
        payload={"reason": "budget-pause", "resumes_suspension_count": 1, "resumes_since": now, "after_trigger": "budget"},
        key_id=rec.key_id,
        now=now + 10,
    )
    signer.append_decision(
        dec_b,
        kind="resume",
        employee="juno",
        employee_id="emp_b",
        valid_until=now + 620,
        payload={"reason": "owner-pause", "resumes_suspension_count": 2, "resumes_since": now + 15, "after_trigger": "owner"},
        key_id=rec.key_id,
        now=now + 20,
    )
    _ok_b, chain_b = verifier.load_and_verify_decisions_file(dec_b, now=now + 25)
    eff_b = verifier.evaluate_effective_state(chain_b, now=now + 25)
    assert eff_b.budget_widening_required is True
