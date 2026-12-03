"""Section 3: atlas.phone.pairing (rules 6, 7). Controlled clock."""
from __future__ import annotations

import pytest

from atlas.config import Settings


def env(tmp_path):
    import json

    s = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    # Pairing only happens while phone access is on (finding 1).
    (tmp_path / "state").mkdir(parents=True, exist_ok=True)
    (tmp_path / "state" / "phone-manifest.json").write_text(json.dumps(
        {"version": 1, "enabled": True, "private_name": "my-mac.tailscale123.ts.net",
         "cockpit_port": 8765}), encoding="utf-8")
    return s


def test_code_shape_and_one_time(tmp_path):
    from atlas.phone.devices import PhoneStore, phone_db_path
    from atlas.phone.pairing import ALPHABET, create_code, redeem_code

    s = env(tmp_path)
    code = create_code(s, now=1000.0)
    assert len(code) == 10
    assert all(c in ALPHABET for c in code)
    sid = redeem_code(s, code, "My phone", now=1001.0)
    assert PhoneStore(phone_db_path(s)).validate_session(sid, now=1002.0)
    with pytest.raises(ValueError):
        redeem_code(s, code, "My phone", now=1003.0)


def test_code_expires_after_five_minutes(tmp_path):
    from atlas.phone.pairing import create_code, redeem_code

    s = env(tmp_path)
    code = create_code(s, now=1000.0)
    with pytest.raises(ValueError):
        redeem_code(s, code, "My phone", now=1000.0 + 301)


def test_new_code_replaces_old(tmp_path):
    from atlas.phone.pairing import create_code, redeem_code

    s = env(tmp_path)
    old = create_code(s, now=1000.0)
    create_code(s, now=1001.0)
    with pytest.raises(ValueError):
        redeem_code(s, old, "My phone", now=1002.0)


def test_code_never_in_audit_or_status(tmp_path):
    from atlas.phone.access import phone_status
    from atlas.phone.pairing import create_code, redeem_code

    s = env(tmp_path)
    (tmp_path / "state").mkdir(parents=True, exist_ok=True)
    code = create_code(s, now=1000.0)
    redeem_code(s, code, "Audit phone", now=1001.0)
    audit = (tmp_path / "state" / "audit.jsonl").read_text(encoding="utf-8") \
        if (tmp_path / "state" / "audit.jsonl").exists() else ""
    assert code not in audit
    assert code not in phone_status(s)


# rule 7: guessing is locked out and audited  (security guard)
def test_sixth_try_locked_even_with_right_code(tmp_path):
    from atlas.phone.pairing import create_code, redeem_code

    s = env(tmp_path)
    code = create_code(s, now=1000.0)
    for i in range(5):
        with pytest.raises(ValueError):
            redeem_code(s, "ZZZZZZZZZZ", "My phone", now=1000.0 + i)
    with pytest.raises(ValueError):
        redeem_code(s, code, "My phone", now=1010.0)
    # still locked 14 minutes later, free after 15
    with pytest.raises(ValueError):
        redeem_code(s, code, "My phone", now=1000.0 + 14 * 60)
    audit = (tmp_path / "state" / "audit.jsonl").read_text(encoding="utf-8")
    assert "lockout" in audit
    assert code not in audit


def test_five_failures_withdraw_code(tmp_path):
    from atlas.phone.pairing import create_code, redeem_code

    s = env(tmp_path)
    code = create_code(s, now=2000.0)
    # spread over more than a minute so only the per-code rule can withdraw it
    for i in range(5):
        with pytest.raises(ValueError):
            redeem_code(s, "ZZZZZZZZZZ", "My phone", now=2000.0 + i * 61)
    # lock from per-code failures also applies; after it passes code is gone
    with pytest.raises(ValueError):
        redeem_code(s, code, "My phone", now=2000.0 + 5 * 61 + 901)


def test_failure_count_survives_two_processes(tmp_path):
    # §4.8 (security guard): two processes have separate in-process
    # locks, so the count itself must be one conditional write in the
    # store. Two copies of the module stand in for two processes.
    import importlib.util
    import sqlite3
    import sys
    import threading

    def load(name):
        spec = importlib.util.spec_from_file_location(
            f"atlas.phone.{name}", "src/atlas/phone/pairing.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[f"atlas.phone.{name}"] = module
        spec.loader.exec_module(module)
        return module

    s = env(tmp_path)
    first = load("pairing_first")
    second = load("pairing_second")
    first.create_code(s, now=1000.0)
    barrier = threading.Barrier(40)

    def fail(module):
        barrier.wait()
        module._record_failure(s, 1001.0)

    threads = [threading.Thread(target=fail, args=(m,))
               for m in ([first, second] * 20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    conn = sqlite3.connect(tmp_path / "state" / "phone.db")
    failures = conn.execute(
        "SELECT failures FROM pairing_guard WHERE id = 1").fetchone()[0]
    assert failures == 40


# finding 1: redemption refuses while phone access is off, so a code
# can never trade for a session behind a closed door
def test_redeem_refuses_while_phone_access_is_off(tmp_path):
    import json

    from atlas.phone.pairing import create_code, redeem_code

    s = env(tmp_path)
    (tmp_path / "state").mkdir(parents=True, exist_ok=True)
    manifest = tmp_path / "state" / "phone-manifest.json"
    manifest.write_text(json.dumps(
        {"version": 1, "enabled": True, "private_name": "my-mac.tailscale123.ts.net",
         "cockpit_port": 8765}), encoding="utf-8")
    code = create_code(s, now=1000.0)
    manifest.unlink()  # the door closes; the code itself is still in the store
    with pytest.raises(ValueError):
        redeem_code(s, code, "My phone", now=1001.0)


# fix round 2, finding 2: making a code checks the shared door
# record inside its transaction, not the manifest before it
def test_create_code_refuses_while_phone_access_is_off(tmp_path):
    from atlas.phone.pairing import create_code

    s = env(tmp_path)
    (tmp_path / "state" / "phone-manifest.json").unlink()
    with pytest.raises(ValueError):
        create_code(s, now=1000.0)


def test_two_objects_same_code_only_one_wins(tmp_path):
    from atlas.phone.pairing import create_code, redeem_code

    s = env(tmp_path)
    code = create_code(s, now=1000.0)
    redeem_code(s, code, "First phone", now=1001.0)
    with pytest.raises(ValueError):
        redeem_code(s, code, "Second phone", now=1002.0)
