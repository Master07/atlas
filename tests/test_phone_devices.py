"""Section 3: atlas.phone.devices (rule 8)."""
from __future__ import annotations

import pytest


def store(tmp_path):
    from atlas.phone.devices import PhoneStore

    return PhoneStore(tmp_path / "phone.db")


def test_session_stored_hashed_only(tmp_path):
    s = store(tmp_path)
    sid = s.create_session("Navneet's iPhone", now=1000.0)
    raw = (tmp_path / "phone.db").read_bytes()
    assert sid.encode() not in raw
    assert s.validate_session(sid, now=1001.0) is not None


def test_name_cut_to_40_and_long_name_refused(tmp_path):
    s = store(tmp_path)
    sid = s.create_session("x" * 100, now=1000.0)
    assert len(s.validate_session(sid, now=1000.0)["name"]) == 40
    with pytest.raises(ValueError):
        s.create_session("x" * 10_000, now=1000.0)


def test_sign_out_one_leaves_others(tmp_path):
    s = store(tmp_path)
    a = s.create_session("Phone A", now=1000.0)
    b = s.create_session("Phone B", now=1000.0)
    assert s.revoke_by_name("Phone A") == 1
    assert s.validate_session(a, now=1001.0) is None
    assert s.validate_session(b, now=1001.0) is not None


def test_expired_session_refused(tmp_path):
    s = store(tmp_path)
    sid = s.create_session("Old phone", now=1000.0)
    assert s.validate_session(sid, now=1000.0 + 31 * 24 * 3600) is None


def test_sixth_phone_refused(tmp_path):
    s = store(tmp_path)
    for i in range(5):
        s.create_session(f"Phone {i}", now=1000.0)
    with pytest.raises(ValueError):
        s.create_session("Phone 6", now=1000.0)
    s.revoke_by_name("Phone 0")
    s.create_session("Phone 6", now=1000.0)


def test_second_store_object_sees_sign_out(tmp_path):
    # §4.8: two store objects on one file, interleaved.
    from atlas.phone.devices import PhoneStore

    a = PhoneStore(tmp_path / "phone.db")
    b = PhoneStore(tmp_path / "phone.db")
    sid = a.create_session("Shared phone", now=1000.0)
    assert b.validate_session(sid, now=1001.0) is not None
    b.revoke_by_name("Shared phone")
    assert a.validate_session(sid, now=1002.0) is None


def test_duplicate_name_refused_so_sign_out_names_one_phone(tmp_path):
    s = store(tmp_path)
    s.create_session("Same name", now=1000.0)
    with pytest.raises(ValueError):
        s.create_session("Same name", now=1001.0)


def test_subscription_needs_a_live_phone(tmp_path):
    s = store(tmp_path)
    with pytest.raises(ValueError):
        s.add_subscription("no-such-session", "https://web.push.apple.com/x",
                           "p", "a", now=1000.0)
    assert s.subscriptions() == []


def test_expired_phone_leaves_no_push_state(tmp_path):
    import sqlite3

    s = store(tmp_path)
    sid = s.create_session("Old phone", now=1000.0)
    s.add_subscription(sid, "https://web.push.apple.com/x", "p", "a", now=1000.0)
    digest = s.subscriptions()[0]["session_hash"]
    s.mark_pushed(digest, 1000.0)
    assert s.validate_session(sid, now=1000.0 + 31 * 24 * 3600) is None
    conn = sqlite3.connect(tmp_path / "phone.db")
    assert conn.execute("SELECT * FROM push_state").fetchall() == []
    assert conn.execute("SELECT * FROM push_subscriptions").fetchall() == []


def test_phone_store_file_is_owner_only_on_posix(tmp_path):
    import os
    import stat

    if os.name == "nt":
        pytest.skip("owner-only bits are a POSIX idea")
    s = store(tmp_path)
    s.create_session("Mode phone", now=1000.0)
    assert stat.S_IMODE((tmp_path / "phone.db").stat().st_mode) == 0o600


# finding 3: expired phones are pruned with the injected clock, so
# they never block the cap, their name, or the phones list
def test_expired_phones_do_not_block_the_cap_or_their_name(tmp_path):
    s = store(tmp_path)
    for i in range(5):
        s.create_session(f"Phone {i}", now=1000.0)
    later = 1000.0 + 31 * 24 * 3600
    # the name is free again and a slot is free, in the same write
    sid = s.create_session("Phone 0", now=later)
    assert s.validate_session(sid, now=later) is not None
    assert [p["name"] for p in s.list_phones(now=later)] == ["Phone 0"]


def test_list_phones_prunes_expired_sessions_subscriptions_and_push_state(tmp_path):
    import sqlite3

    s = store(tmp_path)
    sid = s.create_session("Old phone", now=1000.0)
    s.add_subscription(sid, "https://web.push.apple.com/x", "p", "a", now=1000.0)
    digest = s.subscriptions()[0]["session_hash"]
    s.mark_pushed(digest, 1000.0)
    later = 1000.0 + 31 * 24 * 3600
    assert s.list_phones(now=later) == []
    assert s.subscriptions() == []
    conn = sqlite3.connect(tmp_path / "phone.db")
    assert conn.execute("SELECT * FROM phone_sessions").fetchall() == []
    assert conn.execute("SELECT * FROM push_state").fetchall() == []


# fix round 3, finding 1: opening a closed door wipes whatever an
# older generation left stored; opening an open door keeps live
# phones but drops a code stamped under an older generation
def test_opening_a_closed_door_wipes_what_was_left_behind(tmp_path):
    import sqlite3

    s = store(tmp_path)
    s.open_door()
    sid = s.create_session("Left phone", now=1000.0)
    conn = sqlite3.connect(tmp_path / "phone.db")
    generation = conn.execute(
        "SELECT generation FROM phone_door WHERE id = 1").fetchone()[0]
    conn.execute(
        "INSERT OR REPLACE INTO pairing_code "
        "(id, code_hash, created_at, expires_at, failures, generation) "
        "VALUES (1, 'stale', 900.0, 999999.0, 0, ?)", (generation,))
    conn.execute(
        "UPDATE phone_door SET is_open = 0, generation = ? WHERE id = 1",
        (generation + 1,))
    conn.commit()
    conn.close()
    s.open_door()
    assert s.validate_session(sid, now=1001.0) is None
    assert s.list_phones() == []
    conn = sqlite3.connect(tmp_path / "phone.db")
    assert conn.execute("SELECT * FROM pairing_code").fetchall() == []
    conn.close()


def test_opening_an_open_door_keeps_live_phones_and_drops_old_code(tmp_path):
    import sqlite3

    s = store(tmp_path)
    s.open_door()
    sid = s.create_session("Live phone", now=1000.0)
    conn = sqlite3.connect(tmp_path / "phone.db")
    generation = conn.execute(
        "SELECT generation FROM phone_door WHERE id = 1").fetchone()[0]
    conn.execute(
        "INSERT OR REPLACE INTO pairing_code "
        "(id, code_hash, created_at, expires_at, failures, generation) "
        "VALUES (1, 'stale', 900.0, 999999.0, 0, ?)", (generation - 1,))
    conn.commit()
    conn.close()
    s.open_door()
    assert s.validate_session(sid, now=1001.0) is not None
    conn = sqlite3.connect(tmp_path / "phone.db")
    assert conn.execute("SELECT * FROM pairing_code").fetchall() == []
    conn.close()


def test_list_has_no_secret(tmp_path):
    s = store(tmp_path)
    sid = s.create_session("Listed phone", now=1000.0)
    rows = s.list_phones()
    assert rows[0]["name"] == "Listed phone"
    assert sid not in str(rows)
    assert "id_hash" not in str(rows)
