"""Section 6: atlas.phone.push (rules 11, 12). Fake poster only."""
from __future__ import annotations

import pytest

from atlas.config import Settings


def env(tmp_path):
    s = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    return s


def phone_with_sub(tmp_path, endpoint="https://web.push.apple.com/abc123"):
    from atlas.phone.devices import PhoneStore, phone_db_path

    s = env(tmp_path)
    store = PhoneStore(phone_db_path(s))
    sid = store.create_session("Push phone", now=1000.0)
    store.add_subscription(sid, endpoint, "p256dh-key", "auth-secret", now=1000.0)
    return s, store, sid


class Poster:
    def __init__(self, status=201):
        self.calls = []
        self.status = status

    def __call__(self, url, headers, body):
        self.calls.append((url, dict(headers), body))
        return self.status


# rule 11: pushes carry nothing and go only to push services (security guard)
def test_push_is_empty_and_holds_no_atlas_text(tmp_path):
    from atlas.phone.push import send_pushes

    s, store, _sid = phone_with_sub(tmp_path)
    poster = Poster()
    sent = send_pushes(s, store=store, poster=poster, now=2000.0)
    assert sent == 1
    url, headers, body = poster.calls[0]
    assert body == b""
    assert "secret" not in str(headers).lower()
    assert headers.get("TTL")


@pytest.mark.parametrize("endpoint", [
    "http://127.0.0.1/push",
    "https://example.com/push",
    "http://web.push.apple.com/push",
])
def test_subscription_to_unlisted_host_refused(tmp_path, endpoint):
    from atlas.phone.push import PushError, validate_endpoint

    with pytest.raises(PushError):
        validate_endpoint(endpoint)


@pytest.mark.parametrize("endpoint", [
    "https://web.push.apple.com/abc",
    "https://fcm.googleapis.com/fcm/send/abc",
    "https://updates.push.services.mozilla.com/wpush/v2/abc",
])
def test_listed_hosts_accepted(endpoint):
    from atlas.phone.push import validate_endpoint

    validate_endpoint(endpoint)


def test_secret_shaped_title_never_reaches_poster(tmp_path):
    from atlas.phone.push import make_notify_fn

    s, store, _sid = phone_with_sub(tmp_path)
    poster = Poster()
    notify = make_notify_fn(s, store=store, poster=poster, now_fn=lambda: 2000.0)
    notify("Atlas: task waiting", "Task waiting for you: SECRET-TITLE-12345")
    assert poster.calls
    for _url, headers, body in poster.calls:
        assert b"SECRET-TITLE" not in body
        assert "SECRET-TITLE" not in str(headers)


def test_vapid_key_in_keyring_never_in_file(tmp_path):
    from atlas.phone.push import ensure_vapid_keypair, public_key_b64

    s = env(tmp_path)
    pub = ensure_vapid_keypair(s)
    assert pub
    assert public_key_b64(s) == pub
    for path in (tmp_path / "state").rglob("*"):
        if path.is_file():
            assert pub.encode() not in path.read_bytes() or path.suffix == ".db"
    # the private key lives only in the (fake) keyring fixture
    import atlas.secrets as secrets

    assert secrets.get_secret("ATLAS_PHONE_VAPID_PRIVATE")


# rule 12: one push per event, a quiet minute per phone, none after sign-out
def test_quiet_minute_and_signout_and_gone(tmp_path):
    from atlas.phone.push import send_pushes

    s, store, sid = phone_with_sub(tmp_path)
    poster = Poster()
    assert send_pushes(s, store=store, poster=poster, now=2000.0) == 1
    assert send_pushes(s, store=store, poster=poster, now=2030.0) == 0  # quiet minute
    assert send_pushes(s, store=store, poster=poster, now=2061.0) == 1
    store.revoke_session(sid)
    assert send_pushes(s, store=store, poster=poster, now=3000.0) == 0
    assert store.subscriptions() == []


def test_gone_subscription_removed_on_410(tmp_path):
    from atlas.phone.push import send_pushes

    s, store, _sid = phone_with_sub(tmp_path)
    poster = Poster(status=410)
    send_pushes(s, store=store, poster=poster, now=2000.0)
    assert store.subscriptions() == []


def test_phone_notifications_switch_turns_off(tmp_path):
    from atlas.phone.push import make_notify_fn

    s, store, _sid = phone_with_sub(tmp_path)
    s.notifications.phone = False
    poster = Poster()
    notify = make_notify_fn(s, store=store, poster=poster, now_fn=lambda: 2000.0)
    notify("Atlas", "anything")
    assert poster.calls == []
