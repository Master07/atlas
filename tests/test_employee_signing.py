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

    def make_webauthn_sig(*, flags: int = 0x05, origin: str = f"https://{rp_id}") -> str:
        challenge = b64u_encode(hashlib.sha256(signed_bytes).digest())
        client_raw = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": origin}).encode("utf-8")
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
    # Computer-only kind ("hire") disallowed for this key
    assert v.verify_envelope({**env, "kind": "hire", "payload": _hire_payload(), "valid_until": now + 1000, "signature": make_webauthn_sig()}, now=now).code == "kind_not_allowed"
