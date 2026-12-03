"""Section 3: atlas.phone.pairing (rules 6, 7). Controlled clock."""
from __future__ import annotations

import pytest

from atlas.config import Settings


def env(tmp_path):
    s = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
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


def test_two_objects_same_code_only_one_wins(tmp_path):
    from atlas.phone.pairing import create_code, redeem_code

    s = env(tmp_path)
    code = create_code(s, now=1000.0)
    redeem_code(s, code, "First phone", now=1001.0)
    with pytest.raises(ValueError):
        redeem_code(s, code, "Second phone", now=1002.0)
