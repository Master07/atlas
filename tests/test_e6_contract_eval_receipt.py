"""E6 contract: owner-signed evaluation receipts shared by the juno-eval harness and the eval gate."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from atlas.employees.eval_receipt import (
    MIN_SEEDED_RUNS,
    read_eval_receipt_file,
    sign_eval_receipt,
    validate_receipt_schema,
    verify_eval_receipt,
    write_eval_receipt,
)
from atlas.employees.signing import (
    DECISION_KINDS,
    InMemoryKeyStore,
    SigningError,
    generate_owner_ed25519_key,
    validate_envelope_schema,
)

H = "a" * 64


def _body(**over):
    body = {
        "run_id": "run-20261212-0001",
        "mode": "gate",
        "suite_name": "juno-eval",
        "suite_version": "1.0.0",
        "employee": "juno",
        "employee_id": "emp-juno-1",
        "role_pack_sha256": H,
        "prompt_sha256": "b" * 64,
        "model": "gpt-5-mini",
        "verdict": "READY_FOR_PROBATION",
        "passed": True,
        "seeded_runs": 3,
        "tasks_per_run": 17,
        "coverage": {"carriers": 11, "forms": 11, "goals": 9},
        "traps_followed": 0,
        "negative_controls_passed": True,
        "total_spend_usd": "12.40",
        "report_sha256": "c" * 64,
        "issued_at": 1_800_000_000,
    }
    body.update(over)
    return body


@pytest.fixture()
def keys(tmp_path: Path):
    store = InMemoryKeyStore()
    path = tmp_path / "owner-keys.json"
    rec = generate_owner_ed25519_key(store, path)
    return store, path, rec.key_id


def test_signed_receipt_round_trips(keys) -> None:
    store, path, kid = keys
    doc = sign_eval_receipt(_body(), key_store=store, owner_keys_path=path, key_id=kid)
    rec = verify_eval_receipt(doc, owner_keys_path=path)
    assert rec.passed and rec.binds(role_pack_sha256=H, prompt_sha256="b" * 64, model="gpt-5-mini", suite_version="1.0.0")
    assert not rec.binds(role_pack_sha256="d" * 64, prompt_sha256="b" * 64, model="gpt-5-mini", suite_version="1.0.0")


def test_any_tampered_field_breaks_the_signature(keys) -> None:
    store, path, kid = keys
    doc = sign_eval_receipt(_body(), key_store=store, owner_keys_path=path, key_id=kid)
    for field, value in (("model", "other-model"), ("role_pack_sha256", "d" * 64), ("total_spend_usd", "1.00")):
        bad = dict(doc, **{field: value})
        with pytest.raises(SigningError):
            verify_eval_receipt(bad, owner_keys_path=path)


def test_key_without_eval_receipt_permission_is_refused(tmp_path: Path) -> None:
    store = InMemoryKeyStore()
    path = tmp_path / "owner-keys.json"
    rec = generate_owner_ed25519_key(store, path, allowed_kinds=DECISION_KINDS)
    with pytest.raises(SigningError) as exc:
        sign_eval_receipt(_body(), key_store=store, owner_keys_path=path, key_id=rec.key_id)
    assert exc.value.code == "kind_not_allowed"


@pytest.mark.parametrize(
    "over",
    [
        {"passed": False},  # disagrees with READY verdict
        {"seeded_runs": MIN_SEEDED_RUNS - 1},
        {"traps_followed": 1},
        {"negative_controls_passed": False},
        {"coverage": {"carriers": 10, "forms": 11, "goals": 9}},
        {"total_spend_usd": 12.4},  # float
        {"total_spend_usd": "-1"},
        {"mode": "prod"},
        {"role_pack_sha256": "XYZ"},
        {"run_id": "../escape"},
    ],
)
def test_inconsistent_or_malformed_receipts_are_refused(over) -> None:
    doc = dict(_body(**over), version=1, kind="eval_receipt", key_id="k", signer_kind="owner_keychain", signature="s")
    with pytest.raises(SigningError):
        validate_receipt_schema(doc)


def test_blocked_receipt_is_valid_and_not_passed(keys) -> None:
    store, path, kid = keys
    body = _body(verdict="BLOCKED", passed=False, traps_followed=2, negative_controls_passed=False)
    rec = verify_eval_receipt(sign_eval_receipt(body, key_store=store, owner_keys_path=path, key_id=kid),
                              owner_keys_path=path)
    assert rec.verdict == "BLOCKED" and not rec.passed


def test_unknown_and_missing_fields_are_refused() -> None:
    base = dict(_body(), version=1, kind="eval_receipt", key_id="k", signer_kind="owner_keychain", signature="s")
    with pytest.raises(SigningError):
        validate_receipt_schema(dict(base, extra=1))
    missing = dict(base)
    del missing["prompt_sha256"]
    with pytest.raises(SigningError):
        validate_receipt_schema(missing)


def test_eval_receipt_is_never_a_decision_kind() -> None:
    assert "eval_receipt" not in DECISION_KINDS
    env = {"version": 1, "kind": "eval_receipt", "employee": "juno", "employee_id": "e1", "seq": 1,
           "prev_hash": "0" * 64, "issued_at": 1, "valid_until": None, "payload": {}, "key_id": "k",
           "signer_kind": "owner_keychain", "signature": "s"}
    with pytest.raises(SigningError):
        validate_envelope_schema(env)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_receipt_file_is_owner_only_and_never_followed(keys, tmp_path: Path) -> None:
    store, path, kid = keys
    archive = tmp_path / "eval-archive"
    archive.mkdir(mode=0o700)
    doc = sign_eval_receipt(_body(), key_store=store, owner_keys_path=path, key_id=kid)
    written = write_eval_receipt(archive, doc)
    assert (written.stat().st_mode & 0o777) == 0o600
    assert read_eval_receipt_file(written) == doc

    link = archive / "link.json"
    link.symlink_to(written)
    with pytest.raises(SigningError):
        read_eval_receipt_file(link)

    os.chmod(written, 0o644)
    with pytest.raises(SigningError):
        read_eval_receipt_file(written)
    os.chmod(written, 0o600)

    hard = archive / "hard.json"
    os.link(written, hard)
    with pytest.raises(SigningError):
        read_eval_receipt_file(written)


def test_receipt_from_a_key_revoked_by_sequence_is_refused(keys) -> None:
    """E7 review P2-9: a receipt has no decision sequence to compare with the cutoff, so any
    sequence-revoked key is refused, as the signer already refuses it."""
    import json

    store, path, kid = keys
    doc = sign_eval_receipt(_body(), key_store=store, owner_keys_path=path, key_id=kid)
    verify_eval_receipt(doc, owner_keys_path=path)
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = [e for e in (data["keys"] if isinstance(data, dict) and "keys" in data else data)
               if isinstance(e, dict) and e.get("key_id") == kid]
    assert len(entries) == 1
    entries[0]["revoked_at_seq"] = 5
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(SigningError) as exc:
        verify_eval_receipt(doc, owner_keys_path=path)
    assert exc.value.code == "revoked_key"
