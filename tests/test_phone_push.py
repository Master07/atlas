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


# review: an address a page chose must name the push service itself,
# with no one else's credentials, port or look-alike host in it
@pytest.mark.parametrize("endpoint", [
    "https://user:pass@web.push.apple.com/abc",
    "https://evil.example@web.push.apple.com/abc",
    "https://web.push.apple.com:8443/abc",
    "https://web.push.apple.com:notaport/abc",
    "https://sub.web.push.apple.com/abc",
    "https://web.push.apple.com/abc#fragment",
])
def test_subscription_with_credentials_odd_port_or_subhost_refused(endpoint):
    from atlas.phone.push import PushError, validate_endpoint

    with pytest.raises(PushError):
        validate_endpoint(endpoint)


def test_valid_subscription_on_standard_port_accepted():
    from atlas.phone.push import validate_endpoint

    assert validate_endpoint("https://web.push.apple.com:443/abc") == \
        "https://web.push.apple.com:443/abc"
    assert validate_endpoint("https://WEB.PUSH.APPLE.COM/abc")


def test_poster_does_not_follow_redirects(monkeypatch):
    import httpx

    from atlas.phone import push

    seen = {}

    class Reply:
        status_code = 201

    def fake_post(url, **kwargs):
        seen.update(kwargs)
        seen["url"] = url
        return Reply()

    monkeypatch.setattr(httpx, "post", fake_post)
    assert push.default_poster("https://web.push.apple.com/abc", {}, b"") == 201
    assert seen.get("follow_redirects") is False
    assert seen.get("timeout") is not None


def test_one_valid_subscription_still_gets_its_push(tmp_path):
    from atlas.phone.devices import PhoneStore, phone_db_path
    from atlas.phone.push import send_pushes

    s = env(tmp_path)
    store = PhoneStore(phone_db_path(s))
    sid = store.create_session("Two-address phone", now=1000.0)
    store.add_subscription(sid, "https://example.com/not-a-service", "p", "a", now=1000.0)
    store.add_subscription(sid, "https://web.push.apple.com/good", "p", "a", now=1000.0)
    poster = Poster()
    assert send_pushes(s, store=store, poster=poster, now=2000.0) == 1
    assert poster.calls[0][0] == "https://web.push.apple.com/good"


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


# finding 3: pushes go only to live phones; expired ones are pruned
# (with the injected clock) before anything is sent
def test_expired_phone_gets_no_push_and_is_pruned(tmp_path):
    from atlas.phone.push import send_pushes

    s, store, _sid = phone_with_sub(tmp_path)
    poster = Poster()
    later = 1000.0 + 30 * 24 * 3600 + 1
    assert send_pushes(s, store=store, poster=poster, now=later) == 0
    assert poster.calls == []
    assert store.subscriptions() == []
    assert store.list_phones(now=later) == []


def test_phone_notifications_switch_turns_off(tmp_path):
    from atlas.phone.push import make_notify_fn

    s, store, _sid = phone_with_sub(tmp_path)
    s.notifications.phone = False
    poster = Poster()
    notify = make_notify_fn(s, store=store, poster=poster, now_fn=lambda: 2000.0)
    notify("Atlas", "anything")
    assert poster.calls == []


# found on a real iPad: Apple refuses ("BadJwtToken") a subject whose email has no real-looking domain
def test_signature_subject_is_an_address_push_services_accept_and_names_no_person(tmp_path):
    import base64
    import json

    from atlas.phone.push import send_pushes

    s, store, _sid = phone_with_sub(tmp_path)
    poster = Poster()
    assert send_pushes(s, store=store, poster=poster, now=2000.0) == 1
    auth = poster.calls[0][1]["Authorization"]
    token = auth.split("t=", 1)[1].split(",", 1)[0]
    body = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    subject = claims["sub"]
    assert subject.startswith("mailto:")
    domain = subject.rsplit("@", 1)[1]
    assert "." in domain and domain != "localhost"
    # a domain reserved for examples: it names no person and says nothing about this computer
    assert domain == "example.com"


# found on a real iPad: a refused push left no trace anywhere
def test_a_refused_push_is_logged_in_plain_words_without_the_address(tmp_path, caplog):
    import logging

    from atlas.phone.push import send_pushes

    s, store, _sid = phone_with_sub(tmp_path)
    with caplog.at_level(logging.WARNING, logger="atlas.phone"):
        assert send_pushes(s, store=store, poster=Poster(status=403), now=2000.0) == 0
    text = caplog.text
    assert "Apple's push service refused a notification (answer 403)" in text
    assert "abc123" not in text and "web.push.apple.com/" not in text


def test_an_unreachable_push_service_is_logged(tmp_path, caplog):
    import logging

    from atlas.phone.push import send_pushes

    s, store, _sid = phone_with_sub(tmp_path)
    with caplog.at_level(logging.WARNING, logger="atlas.phone"):
        send_pushes(s, store=store, poster=Poster(status=0), now=2000.0)
    assert "couldn't reach Apple's push service" in caplog.text


# found on the real check: a "last sent" time in the future (the clock moved back) silenced the phone
def test_a_last_push_time_in_the_future_does_not_silence_the_phone(tmp_path):
    from atlas.phone.push import send_pushes

    s, store, _sid = phone_with_sub(tmp_path)
    assert send_pushes(s, store=store, poster=Poster(), now=9000.0) == 1
    poster = Poster()
    assert send_pushes(s, store=store, poster=poster, now=2000.0) == 1
