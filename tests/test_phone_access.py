"""Section 2: atlas.phone.access + `atlas phone` (rules 1, 2, 13, 14)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from atlas.config import Settings

GOOD = {"BackendState": "Running", "Self": {"DNSName": "my-mac.tailscale123.ts.net.", "Online": True}}


def settings(tmp_path, host="127.0.0.1"):
    s = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    s.web.host = host
    s.web.port = 8765
    return s


def runner_for(status=GOOD, serve=None, calls=None, missing=False):
    calls = calls if calls is not None else []

    def runner(argv):
        calls.append(list(argv))
        if missing:
            return (127, "")
        if argv[0] == "status":
            return (0, json.dumps(status))
        if argv[:2] == ["serve", "status"]:
            return (0, json.dumps(serve if serve is not None else {
                "TCP": {"443": {"HTTPS": True}},
                "Web": {"my-mac.tailscale123.ts.net:443": {"Handlers": {
                    "/": {"Proxy": "http://127.0.0.1:8765"}}}}}))
        return (0, "")

    return runner, calls


# rule 1: loopback bind, always  (security guard)
def test_phone_on_refuses_non_loopback_host(tmp_path):
    from atlas.phone.access import PhoneError, turn_on

    runner, calls = runner_for()
    with pytest.raises(PhoneError) as exc:
        turn_on(settings(tmp_path, host="0.0.0.0"), runner=runner)
    assert "web.host" in str(exc.value)
    assert not (tmp_path / "state" / "phone-manifest.json").exists()
    assert calls == []  # nothing asked of the private network either


def test_no_listener_binds_beyond_loopback_in_new_code():
    root = Path(__file__).parent.parent / "src" / "atlas" / "phone"
    text = "\n".join(p.read_text(encoding="utf-8") for p in root.glob("*.py"))
    assert "0.0.0.0" not in text
    assert ".bind(" not in text
    assert "uvicorn" not in text


# rule 2: no internet exposure
@pytest.mark.parametrize("status,serve,missing", [
    (GOOD, {}, True),
    ({"BackendState": "NeedsLogin", "Self": {"DNSName": "x.ts.net."}}, {}, False),
    (GOOD, {"AllowFunnel": {"my-mac.tailscale123.ts.net:443": True}}, False),
    (GOOD, {"Web": {"h:8765": {"AllowFunnel": True}}}, False),
])
def test_phone_on_refuses_unsafe_network(tmp_path, status, serve, missing):
    from atlas.phone.access import PhoneError, turn_on

    runner, calls = runner_for(status=status, serve=serve, missing=missing)
    with pytest.raises(PhoneError):
        turn_on(settings(tmp_path), runner=runner)
    assert not (tmp_path / "state" / "phone-manifest.json").exists()
    # no serve entry was added; recorded commands never share to the internet
    assert all(c[:2] != ["serve", "--bg"] for c in calls)
    assert all("funnel" not in " ".join(c) or c[1:2] == ["status"] for c in calls)


def test_phone_on_success_records_manifest(tmp_path):
    from atlas.phone.access import is_phone_on, private_name, turn_on

    runner, calls = runner_for()
    lines = turn_on(settings(tmp_path), runner=runner)
    assert is_phone_on(settings(tmp_path)) is True
    assert private_name(settings(tmp_path)) == "my-mac.tailscale123.ts.net"
    assert any("my-mac.tailscale123.ts.net" in line for line in lines)
    assert any(c[:2] == ["serve", "--bg"] for c in calls)


def test_service_start_check_turns_off_when_funnel_appears(tmp_path):
    from atlas.phone.access import disable_if_unsafe, is_phone_on, turn_on

    runner, _ = runner_for()
    s = settings(tmp_path)
    turn_on(s, runner=runner)
    bad, _ = runner_for(serve={"AllowFunnel": {"my-mac.tailscale123.ts.net:443": True}})
    assert disable_if_unsafe(s, runner=bad) is True
    assert is_phone_on(s) is False


# rule 13: off undoes everything, and only what Atlas did
def test_phone_off_undoes_and_lists(tmp_path):
    from atlas.phone.access import is_phone_on, turn_off, turn_on

    runner, calls = runner_for()
    s = settings(tmp_path)
    turn_on(s, runner=runner)
    calls.clear()
    lines = turn_off(s, runner=runner)
    assert is_phone_on(s) is False
    assert not (tmp_path / "state" / "phone-manifest.json").exists()
    assert lines  # each step listed
    removals = [c for c in calls if c[:2] == ["serve", "--https=443"]]
    assert removals, calls


def test_phone_off_twice_and_without_network(tmp_path):
    from atlas.phone.access import turn_off

    runner, _ = runner_for(missing=True)
    lines = turn_off(settings(tmp_path), runner=runner)
    assert lines
    lines2 = turn_off(settings(tmp_path), runner=runner_for(missing=True)[0])
    assert lines2


def test_phone_off_ignores_manifest_path_outside_state(tmp_path):
    from atlas.phone.access import turn_off, turn_on

    runner, _ = runner_for()
    s = settings(tmp_path)
    turn_on(s, runner=runner)
    outside = tmp_path / "outside.txt"
    outside.write_text("keep me", encoding="utf-8")
    manifest = tmp_path / "state" / "phone-manifest.json"
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["files"] = [str(outside)]
    data["cockpit_port"] = 9999  # a port Atlas did not record at turn-on time is still only its own entry
    manifest.write_text(json.dumps(data), encoding="utf-8")
    turn_off(s, runner=runner)
    assert outside.read_text(encoding="utf-8") == "keep me"


# finding 2: off removes a serve entry only for a complete, valid
# ownership record whose port matches; anything less removes nothing
@pytest.mark.parametrize("record", [
    {"enabled": False},
    {"enabled": True, "private_name": "my-mac.tailscale123.ts.net"},
    {"version": 1, "enabled": True, "private_name": "my-mac.tailscale123.ts.net",
     "cockpit_port": 8765, "serve": {"https_port": 443,
                                     "target": "http://127.0.0.1:9999"}},
    {"version": 1, "enabled": True, "private_name": "evil name/with/slashes",
     "cockpit_port": 8765, "serve": {"https_port": 443,
                                     "target": "http://127.0.0.1:8765"}},
])
def test_off_with_an_incomplete_record_removes_no_serve_entry(tmp_path, record):
    from atlas.phone.access import turn_off

    (tmp_path / "state").mkdir(parents=True, exist_ok=True)
    (tmp_path / "state" / "phone-manifest.json").write_text(
        json.dumps(record), encoding="utf-8")
    runner, calls = runner_for()
    lines = turn_off(settings(tmp_path), runner=runner)
    assert not any(c[:2] == ["serve", "--https=443"] for c in calls), calls
    assert any("left the private network's serving entry as it was" in line
               for line in lines), lines


# fix round 2, finding 1 (via `off`): a 443 entry proxying another
# port is not Atlas's, even when the cockpit port appears elsewhere
def test_off_leaves_443_entry_that_proxies_another_port(tmp_path):
    from atlas.phone.access import turn_off

    (tmp_path / "state").mkdir(parents=True, exist_ok=True)
    (tmp_path / "state" / "phone-manifest.json").write_text(json.dumps(
        {"version": 1, "enabled": True,
         "private_name": "my-mac.tailscale123.ts.net", "cockpit_port": 8765,
         "serve": {"https_port": 443, "target": "http://127.0.0.1:8765"}}),
        encoding="utf-8")
    calls: list = []
    serve = {"Web": {
        "my-mac.tailscale123.ts.net:443": {"Handlers": {
            "/": {"Proxy": "http://127.0.0.1:9999"}}},
        "my-mac.tailscale123.ts.net:8443": {"Handlers": {
            "/": {"Proxy": "http://127.0.0.1:8765"}}}}}

    def runner(argv):
        calls.append(list(argv))
        if argv[0] == "status":
            return (0, json.dumps(GOOD))
        if argv[:2] == ["serve", "status"]:
            return (0, json.dumps(serve))
        return (0, "")

    lines = turn_off(settings(tmp_path), runner=runner)
    assert not any(c[:2] == ["serve", "--https=443"] for c in calls), calls
    assert any("left the private network's serving entry as it was" in line
               for line in lines), lines


# rule 14: no secret in what a user sees  (security guard)
def test_phone_status_hides_secrets_and_raw_output(tmp_path):
    from atlas.phone.access import phone_status, turn_on
    from atlas.providers.errors import register_secret

    secret = "tskey-client-SECRETVALUE123456"
    register_secret(secret)
    status = {"BackendState": "Running", "Self": {"DNSName": f"{secret}.ts.net.", "Online": True}}
    runner, _ = runner_for(status=status)
    s = settings(tmp_path)
    turn_on(s, runner=runner)
    text = phone_status(s)
    assert secret not in text
    assert "BackendState" not in text  # never raw program output


def test_tampered_private_name_is_treated_as_off(tmp_path):
    from atlas.phone.access import is_phone_on, private_name

    s = settings(tmp_path)
    (tmp_path / "state").mkdir(parents=True, exist_ok=True)
    (tmp_path / "state" / "phone-manifest.json").write_text(json.dumps(
        {"enabled": True, "private_name": "evil name/with/slashes"}), encoding="utf-8")
    assert is_phone_on(s) is False
    assert private_name(s) is None


def test_service_start_check_ends_phones_when_name_changed(tmp_path):
    from atlas.phone.access import disable_if_unsafe, is_phone_on, turn_on
    from atlas.phone.devices import PhoneStore, phone_db_path

    runner, _ = runner_for()
    s = settings(tmp_path)
    turn_on(s, runner=runner)
    store = PhoneStore(phone_db_path(s))
    store.create_session("Start-check phone", now=1000.0)
    changed = {"BackendState": "Running",
               "Self": {"DNSName": "other-name.tailscale123.ts.net.", "Online": True}}
    bad, _ = runner_for(status=changed)
    assert disable_if_unsafe(s, runner=bad) is True
    assert is_phone_on(s) is False
    assert store.list_phones() == []
    assert store.subscriptions() == []


def test_manifest_file_is_owner_only_on_posix(tmp_path):
    import os
    import stat

    if os.name == "nt":
        pytest.skip("owner-only bits are a POSIX idea")
    from atlas.phone.access import turn_on

    runner, _ = runner_for()
    turn_on(settings(tmp_path), runner=runner)
    mode = stat.S_IMODE((tmp_path / "state" / "phone-manifest.json").stat().st_mode)
    assert mode == 0o600


def test_phone_status_off(tmp_path):
    from atlas.phone.access import phone_status

    assert "off" in phone_status(settings(tmp_path)).lower()


# finding 1: off closes the door first and ends everything, codes included
def test_off_deletes_pending_code_even_when_on_again_within_five_minutes(tmp_path):
    from atlas.phone.access import turn_off, turn_on
    from atlas.phone.pairing import create_code, redeem_code

    runner, _ = runner_for()
    s = settings(tmp_path)
    turn_on(s, runner=runner)
    code = create_code(s, now=1000.0)
    turn_off(s, runner=runner)
    with pytest.raises(ValueError):
        redeem_code(s, code, "Late phone", now=1001.0)
    # back on within the code's five minutes: the old code is still dead
    turn_on(s, runner=runner)
    with pytest.raises(ValueError):
        redeem_code(s, code, "Late phone", now=1002.0)


def test_off_closes_door_first_so_a_code_redeemed_during_off_gets_no_session(
        tmp_path, monkeypatch):
    from atlas.phone.access import is_phone_on, turn_off, turn_on
    from atlas.phone.devices import PhoneStore, phone_db_path
    from atlas.phone.pairing import create_code, redeem_code
    import atlas.phone.push as push_module

    runner, _ = runner_for()
    s = settings(tmp_path)
    turn_on(s, runner=runner)
    code = create_code(s, now=1000.0)
    seen = {}

    def delete_key_while_redeeming(settings=None):
        # The key goes in the middle of `off`: by then the door must
        # already be closed and the code already gone.
        seen["on_during_off"] = is_phone_on(s)
        try:
            seen["sid"] = redeem_code(s, code, "Sneak phone", now=1001.0)
        except ValueError:
            seen["sid"] = None

    monkeypatch.setattr(push_module, "delete_vapid_key", delete_key_while_redeeming)
    turn_off(s, runner=runner)
    assert seen["on_during_off"] is False
    assert seen["sid"] is None
    store = PhoneStore(phone_db_path(s))
    assert store.list_phones() == []
    assert store.subscriptions() == []


# fix round 2, finding 2a: an `add` paused while making its code,
# with `off` run to completion in the pause, inserts nothing
def test_paused_add_inserts_no_code_after_off_finishes(tmp_path):
    from atlas.phone.access import is_phone_on, turn_off, turn_on
    from atlas.phone.devices import PhoneStore, phone_db_path
    from atlas.phone.pairing import create_code, redeem_code

    runner, _ = runner_for()
    s = settings(tmp_path)
    turn_on(s, runner=runner)
    assert is_phone_on(s) is True  # the `add` access check, before the pause
    ran = {"off": False}

    def pausing_choice(alphabet):
        if not ran["off"]:
            ran["off"] = True
            turn_off(s, runner=runner)  # off finishes while add is paused
        return alphabet[0]

    with pytest.raises(ValueError):
        create_code(s, now=1000.0, choice_fn=pausing_choice)
    # no code was left behind: back on, the would-be code cannot pair
    turn_on(s, runner=runner)
    with pytest.raises(ValueError):
        redeem_code(s, "AAAAAAAAAA", "Paused phone", now=1001.0)
    store_a = PhoneStore(phone_db_path(s))
    store_b = PhoneStore(phone_db_path(s))  # two objects, one file (§4.8)
    assert store_a.list_phones() == []
    assert store_b.list_phones() == []


# fix round 2, finding 2b: `on` between `off`'s steps cannot revive
# an old code, and `off` cannot remove the entry the later `on` added
def test_on_between_off_steps_cannot_revive_code_or_lose_new_entry(
        tmp_path, monkeypatch):
    import threading

    from atlas.phone.access import is_phone_on, turn_off, turn_on
    from atlas.phone.devices import PhoneStore, phone_db_path
    from atlas.phone.pairing import create_code, redeem_code
    import atlas.phone.push as push_module

    runner, calls = runner_for()
    s = settings(tmp_path)
    turn_on(s, runner=runner)
    code = create_code(s, now=1000.0)
    calls.clear()
    off_paused = threading.Event()
    release_off = threading.Event()

    def pause_off_while_deleting_key(settings=None):
        # The key step sits between off's database wipe and its
        # serve-entry removal: pause off there, deterministically.
        off_paused.set()
        release_off.wait(timeout=10)

    monkeypatch.setattr(push_module, "delete_vapid_key",
                        pause_off_while_deleting_key)
    off_result: dict = {}

    def run_off():
        try:
            off_result["lines"] = turn_off(s, runner=runner)
        except Exception as exc:  # noqa: BLE001 - reported by assertions below
            off_result["error"] = exc

    off_thread = threading.Thread(target=run_off)
    off_thread.start()
    assert off_paused.wait(timeout=10), "off never reached its key step"
    # While off is paused, a second process turns access back on and
    # tries the old code (two store objects stand in for two processes).
    on_result: dict = {}

    def run_on_and_redeem():
        try:
            on_result["lines"] = turn_on(s, runner=runner)
        except Exception as exc:  # noqa: BLE001
            on_result["error"] = exc
        try:
            on_result["sid"] = redeem_code(s, code, "Race phone", now=1001.0)
        except ValueError:
            on_result["sid"] = None

    on_thread = threading.Thread(target=run_on_and_redeem)
    on_thread.start()
    on_thread.join(timeout=2)
    on_was_blocked = on_thread.is_alive()
    release_off.set()
    off_thread.join(timeout=10)
    on_thread.join(timeout=10)
    assert not off_thread.is_alive() and not on_thread.is_alive()
    assert "error" not in off_result, off_result
    assert "error" not in on_result, on_result
    # The later `on` must have been serialised after `off`, not
    # interleaved: the serve removal precedes the new serve entry.
    assert on_was_blocked, calls
    # Final state is the later on: door working, manifest present,
    # and its serve entry was not removed by the earlier off.
    assert is_phone_on(s) is True
    add_at = max(i for i, c in enumerate(calls) if c[:2] == ["serve", "--bg"])
    removals = [i for i, c in enumerate(calls)
                if c[:2] == ["serve", "--https=443"]]
    assert all(i < add_at for i in removals), calls
    # The old code minted no session, before or after the new on.
    assert on_result["sid"] is None
    with pytest.raises(ValueError):
        redeem_code(s, code, "Race phone", now=1002.0)
    store_a = PhoneStore(phone_db_path(s))
    store_b = PhoneStore(phone_db_path(s))
    assert store_a.list_phones() == []
    assert store_b.list_phones() == []
    assert store_a.subscriptions() == [] and store_b.subscriptions() == []
    # The working door pairs a fresh phone.
    fresh = create_code(s, now=2000.0)
    sid = redeem_code(s, fresh, "Fresh phone", now=2001.0)
    assert store_b.validate_session(sid, now=2002.0)


def test_on_off_on_leaves_a_working_door(tmp_path):
    from atlas.phone.access import is_phone_on, turn_off, turn_on
    from atlas.phone.devices import PhoneStore, phone_db_path
    from atlas.phone.pairing import create_code, redeem_code

    runner, _ = runner_for()
    s = settings(tmp_path)
    turn_on(s, runner=runner)
    first = create_code(s, now=1000.0)
    redeem_code(s, first, "First phone", now=1001.0)
    turn_off(s, runner=runner)
    assert is_phone_on(s) is False
    turn_on(s, runner=runner)
    assert is_phone_on(s) is True
    with pytest.raises(ValueError):
        redeem_code(s, first, "First phone", now=1002.0)
    second = create_code(s, now=2000.0)
    sid = redeem_code(s, second, "Second phone", now=2001.0)
    store_a = PhoneStore(phone_db_path(s))
    store_b = PhoneStore(phone_db_path(s))
    assert store_a.validate_session(sid, now=2002.0)
    assert store_b.validate_session(sid, now=2002.0)


# fix round 3, finding 1: if the door wipe cannot commit, `off`
# stops before the record, the key or the serving entry; a later
# `on` cannot revive what an older generation left stored
def test_off_stops_when_the_door_wipe_cannot_commit(tmp_path, monkeypatch):
    import sqlite3

    from atlas.phone.access import PhoneError, is_phone_on, turn_off, turn_on
    from atlas.phone.devices import PhoneStore, phone_db_path
    from atlas.phone.pairing import create_code, redeem_code

    runner, calls = runner_for()
    s = settings(tmp_path)
    turn_on(s, runner=runner)
    first = create_code(s, now=1000.0)
    sid = redeem_code(s, first, "First phone", now=1001.0)
    create_code(s, now=1002.0)  # a second, still-pending code
    db = phone_db_path(s)
    holder = sqlite3.connect(db)
    holder.execute("BEGIN EXCLUSIVE")
    real_connect = sqlite3.connect
    monkeypatch.setattr(
        sqlite3, "connect",
        lambda *a, **k: real_connect(*a, **{**k, "timeout": 0.05}))
    calls.clear()
    try:
        with pytest.raises(PhoneError) as exc:
            turn_off(s, runner=runner)
    finally:
        holder.rollback()
        holder.close()
    assert str(exc.value) == (
        "Atlas couldn't sign the phones out, so phone access is still on. "
        "Try again.")
    # the record, and with it the serving entry, were left untouched
    assert (tmp_path / "state" / "phone-manifest.json").exists()
    assert not any(c[:2] == ["serve", "--https=443"] for c in calls), calls
    assert is_phone_on(s) is True
    # nothing was signed out behind the failed wipe
    store = PhoneStore(db)
    assert store.validate_session(sid, now=1003.0) is not None


def test_safety_shut_off_stops_when_the_door_wipe_cannot_commit(
        tmp_path, monkeypatch):
    import sqlite3

    from atlas.phone.access import disable_if_unsafe, turn_on
    from atlas.phone.devices import phone_db_path
    from atlas.phone.pairing import create_code, redeem_code

    runner, _ = runner_for()
    s = settings(tmp_path)
    turn_on(s, runner=runner)
    code = create_code(s, now=1000.0)
    sid = redeem_code(s, code, "First phone", now=1001.0)
    db = phone_db_path(s)
    holder = sqlite3.connect(db)
    holder.execute("BEGIN EXCLUSIVE")
    real_connect = sqlite3.connect
    monkeypatch.setattr(
        sqlite3, "connect",
        lambda *a, **k: real_connect(*a, **{**k, "timeout": 0.05}))
    bad, _ = runner_for(
        serve={"AllowFunnel": {"my-mac.tailscale123.ts.net:443": True}})
    try:
        turned_off = disable_if_unsafe(s, runner=bad)
    finally:
        holder.rollback()
        holder.close()
    assert turned_off is False
    assert (tmp_path / "state" / "phone-manifest.json").exists()
    from atlas.phone.devices import PhoneStore

    assert PhoneStore(db).validate_session(sid, now=1002.0) is not None


def test_phone_off_command_exits_non_zero_when_sign_out_fails(
        tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from atlas import cli
    from atlas.phone.access import PhoneError

    monkeypatch.setattr(cli, "load_settings", lambda: settings(tmp_path))

    def failing_off(settings):
        raise PhoneError(
            "Atlas couldn't sign the phones out, so phone access is still "
            "on. Try again.")

    monkeypatch.setattr("atlas.phone.access.turn_off", failing_off)
    result = CliRunner().invoke(cli.app, ["phone", "off"])
    assert result.exit_code == 1
    assert "couldn't sign the phones out" in result.output


# fix round 3, finding 2: a failed `on` keeps or restores the
# ownership record (or rolls the serving entry back), so `off`
# can still remove the entry; a repeat `on` never deletes the
# prior good record
def test_failed_repeat_on_keeps_the_good_record(tmp_path, monkeypatch):
    import sqlite3

    from atlas.phone.access import PhoneError, turn_off, turn_on
    from atlas.phone.devices import PhoneStore

    runner, calls = runner_for()
    s = settings(tmp_path)
    turn_on(s, runner=runner)
    before = json.loads(
        (tmp_path / "state" / "phone-manifest.json").read_text(encoding="utf-8"))
    real_open = PhoneStore.open_door

    def locked_open(self):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(PhoneStore, "open_door", locked_open)
    with pytest.raises(PhoneError):
        turn_on(s, runner=runner)
    after = json.loads(
        (tmp_path / "state" / "phone-manifest.json").read_text(encoding="utf-8"))
    assert after == before
    # `off` can still remove the serving entry the record names
    monkeypatch.setattr(PhoneStore, "open_door", real_open)
    calls.clear()
    turn_off(s, runner=runner)
    assert any(c[:2] == ["serve", "--https=443"] for c in calls), calls
    assert not (tmp_path / "state" / "phone-manifest.json").exists()


def test_failed_first_on_rolls_back_the_serving_entry(tmp_path, monkeypatch):
    import sqlite3

    from atlas.phone.access import PhoneError, turn_on
    from atlas.phone.devices import PhoneStore

    runner, calls = runner_for()

    def locked_open(self):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(PhoneStore, "open_door", locked_open)
    with pytest.raises(PhoneError):
        turn_on(settings(tmp_path), runner=runner)
    assert not (tmp_path / "state" / "phone-manifest.json").exists()
    assert any(c[:2] == ["serve", "--https=443"] for c in calls), calls


def test_failed_first_on_keeps_the_record_when_the_entry_stays(
        tmp_path, monkeypatch):
    import sqlite3

    from atlas.phone.access import PhoneError, turn_on
    from atlas.phone.devices import PhoneStore

    serve = {"Web": {"my-mac.tailscale123.ts.net:443": {"Handlers": {
        "/": {"Proxy": "http://127.0.0.1:9999"}}}}}
    runner, calls = runner_for(serve=serve)

    def locked_open(self):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(PhoneStore, "open_door", locked_open)
    with pytest.raises(PhoneError):
        turn_on(settings(tmp_path), runner=runner)
    record = json.loads(
        (tmp_path / "state" / "phone-manifest.json").read_text(encoding="utf-8"))
    assert record["cockpit_port"] == 8765
    assert record["private_name"] == "my-mac.tailscale123.ts.net"


# fix round 3, finding 3: a malformed serve status does not crash
# `off`; the entry is left as it was, the record is kept, and a
# retry still tries the removal
@pytest.mark.parametrize("serve", [
    {"Web": {"my-mac.tailscale123.ts.net:443": {"Handlers": {
        "/": {"Proxy": {}}}}}},
    {"Web": {"my-mac.tailscale123.ts.net:443": {"Handlers": []}}},
    {"Web": []},
])
def test_off_with_malformed_serve_status_keeps_the_record(tmp_path, serve):
    from atlas.phone.access import turn_off, turn_on

    runner, calls = runner_for()
    s = settings(tmp_path)
    turn_on(s, runner=runner)
    bad_runner, bad_calls = runner_for(serve=serve)
    lines = turn_off(s, runner=bad_runner)
    assert any("left the private network's serving entry as it was" in line
               for line in lines), lines
    assert not any("Removed the phone-access record" in line
                   for line in lines), lines
    assert (tmp_path / "state" / "phone-manifest.json").exists()
    assert not any(c[:2] == ["serve", "--https=443"] for c in bad_calls), bad_calls
    # a retry with a readable status still tries, and finishes
    calls.clear()
    lines = turn_off(s, runner=runner)
    assert any(c[:2] == ["serve", "--https=443"] for c in calls), calls
    assert not (tmp_path / "state" / "phone-manifest.json").exists()


# fix round 3, finding 4: an `off` interrupted after the door
# wipe but before the record is removed — status and `is_phone_on`
# agree with the closed door, and the next `off` finishes the job
def test_interrupted_off_reports_off_and_the_next_off_finishes(
        tmp_path, monkeypatch):
    from pathlib import Path

    from atlas.phone.access import is_phone_on, phone_status, turn_off, turn_on
    from atlas.phone.pairing import create_code, redeem_code

    runner, calls = runner_for()
    s = settings(tmp_path)
    turn_on(s, runner=runner)
    code = create_code(s, now=1000.0)
    real_unlink = Path.unlink
    state = {"failed": False}

    def flaky_unlink(self, missing_ok=False):
        if self.name == "phone-manifest.json" and not state["failed"]:
            state["failed"] = True
            raise OSError("interrupted before the record was removed")
        return real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", flaky_unlink)
    turn_off(s, runner=runner)
    assert state["failed"] is True
    # the door is closed and the record is still there
    assert (tmp_path / "state" / "phone-manifest.json").exists()
    assert is_phone_on(s) is False
    status = phone_status(s)
    assert "off" in status.lower()
    assert "atlas phone off" in status
    with pytest.raises(ValueError):
        redeem_code(s, code, "Late phone", now=1001.0)
    monkeypatch.undo()
    turn_off(s, runner=runner)
    assert not (tmp_path / "state" / "phone-manifest.json").exists()
    assert is_phone_on(s) is False
    assert "off" in phone_status(s).lower()


def test_off_off_is_harmless(tmp_path):
    from atlas.phone.access import is_phone_on, turn_off, turn_on
    from atlas.phone.pairing import create_code, redeem_code

    runner, _ = runner_for()
    s = settings(tmp_path)
    turn_on(s, runner=runner)
    lines1 = turn_off(s, runner=runner)
    lines2 = turn_off(s, runner=runner)
    assert lines1 and lines2
    assert is_phone_on(s) is False
    turn_on(s, runner=runner)
    code = create_code(s, now=3000.0)
    assert redeem_code(s, code, "Back phone", now=3001.0)


def test_repeat_on_for_a_different_port_changes_nothing(tmp_path, monkeypatch):
    # Both reviewers' last finding: a repeat `on` after the cockpit's port
    # changed re-pointed the serving entry, then (when opening the door
    # failed) restored the old record, so `off` left the new entry behind.
    # A repeat `on` for a different port now refuses before touching
    # anything: off first, then on.
    import sqlite3

    from atlas.phone.access import PhoneError, turn_on
    from atlas.phone.devices import PhoneStore

    runner, calls = runner_for()
    s = settings(tmp_path)
    turn_on(s, runner=runner)
    manifest = tmp_path / "state" / "phone-manifest.json"
    before = manifest.read_text(encoding="utf-8")

    def locked_open(self):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(PhoneStore, "open_door", locked_open)
    s.web.port = s.web.port + 1
    calls.clear()
    with pytest.raises(PhoneError) as raised:
        turn_on(s, runner=runner)
    assert "atlas phone off" in str(raised.value)
    assert not any(c and c[0] == "serve" and "status" not in c for c in calls), calls
    assert manifest.read_text(encoding="utf-8") == before
