"""Empty Web Push: VAPID signing, the endpoint allowlist, one quiet minute.

This module's one job is telling a phone "Atlas has something for
you" — and nothing else. Every push is a POST with no body, signed
with a VAPID token whose subject names no person, sent only to a push
service on a fixed list over HTTPS. The private key is made on first
use and kept in the keyring and nowhere else. Each subscription
belongs to a phone session and goes with it; at most one push per
phone per minute; a 404 or 410 from the push service removes the
subscription. The poster is one injected seam, so tests never reach a
real push service.
"""
from __future__ import annotations

import base64
import json
import logging
import time
from typing import Callable
from urllib.parse import urlsplit

VAPID_PRIVATE_NAME = "ATLAS_PHONE_VAPID_PRIVATE"
# Push services refuse a subject without a real-looking domain (Apple answers
# "BadJwtToken" to atlas@localhost). example.com is reserved for examples, so
# it names no person and says nothing about this computer.
VAPID_SUBJECT = "mailto:atlas@example.com"
QUIET_SECONDS = 60

# Security guard (rule 11): the fixed push-service hosts. A
# subscription endpoint anywhere else is refused when the phone sends
# it, so Atlas never posts to an address a page chose. Switching this
# check off (accepting any HTTPS host) makes the rule-11 tests fail.
PUSH_HOSTS = frozenset({
    "web.push.apple.com",
    "fcm.googleapis.com",
    "updates.push.services.mozilla.com",
})

Poster = Callable[[str, dict, bytes], int]

_log = logging.getLogger("atlas.phone")
_SERVICE_NAMES = {
    "web.push.apple.com": "Apple's push service",
    "fcm.googleapis.com": "Google's push service",
    "updates.push.services.mozilla.com": "Mozilla's push service",
}


class PushError(ValueError):
    """A plain-English reason a push subscription or send was refused."""


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def validate_endpoint(endpoint) -> str:
    """The endpoint, when it is HTTPS to a listed push service.

    It refuses: anything that isn't HTTPS, and any host outside the
    fixed list (rule 11 guard). It must never: trust an address a page
    chose beyond those checks.
    """
    if not isinstance(endpoint, str) or len(endpoint) > 2048:
        raise PushError("That notification address isn't one Atlas can use.")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in endpoint):
        raise PushError("That notification address isn't one Atlas can use.")
    parts = urlsplit(endpoint)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or not host:
        raise PushError("Notifications only go over HTTPS to a push service.")
    if parts.username or parts.password or parts.fragment:
        raise PushError("That notification address isn't one Atlas can use.")
    try:
        port = parts.port
    except ValueError:
        raise PushError("That notification address isn't one Atlas can use.") from None
    if port not in (None, 443):
        raise PushError("That notification address isn't one Atlas can use.")
    if host not in PUSH_HOSTS:
        raise PushError("Notifications only go to Apple, Google or Mozilla push services.")
    return endpoint


# -- VAPID keys (keyring only) --------------------------------------------


def _load_private():
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    from ..secrets import get_secret

    pem = get_secret(VAPID_PRIVATE_NAME)
    if not pem:
        return None
    try:
        return load_pem_private_key(pem.encode("utf-8"), password=None)
    except (ValueError, TypeError):
        return None


def ensure_vapid_keypair(settings=None) -> str:
    """The VAPID public key (base64url), making the pair on first use.

    It does: keep the ES256 private key in the keyring only. It must
    never: write the private key to a file, a log, or a response.
    """
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
    )

    private = _load_private()
    if private is None:
        private = ec.generate_private_key(ec.SECP256R1())
        pem = private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        from ..secrets import set_secret

        set_secret(VAPID_PRIVATE_NAME, pem.decode("utf-8"))
    return _public_b64(private)


def _public_b64(private) -> str:
    from cryptography.hazmat.primitives.asymmetric import ec

    numbers = private.public_key().public_numbers()
    raw = b"\x04" + numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")
    assert isinstance(private.curve, ec.SECP256R1)
    return _b64url(raw)


def public_key_b64(settings=None) -> str:
    """The public key signed-in phones subscribe with. Never the private key."""
    private = _load_private()
    return _public_b64(private) if private is not None else ensure_vapid_keypair(settings)


def delete_vapid_key(settings=None) -> None:
    """Remove the VAPID private key from the keyring (phone off)."""
    try:
        from ..secrets import delete_secret

        delete_secret(VAPID_PRIVATE_NAME)
    except Exception:  # noqa: BLE001 - off finishes without a keyring too
        pass


def _vapid_headers(endpoint: str, private, now: float) -> dict:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    parts = urlsplit(endpoint)
    header = {"typ": "JWT", "alg": "ES256"}
    payload = {"aud": f"{parts.scheme}://{parts.hostname}",
               "exp": int(now) + 12 * 3600, "sub": VAPID_SUBJECT}
    signing = ".".join((
        _b64url(json.dumps(header, separators=(",", ":")).encode()),
        _b64url(json.dumps(payload, separators=(",", ":")).encode()),
    ))
    der = private.sign(signing.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    signature = _b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    return {"Authorization": f"vapid t={signing}.{signature}, k={_public_b64(private)}",
            "TTL": "86400"}


def default_poster(url: str, headers: dict, body: bytes) -> int:
    """The real poster: one HTTPS POST through httpx. Tests inject a fake."""
    import httpx

    try:
        return httpx.post(url, content=body, headers=headers, timeout=10,
                          follow_redirects=False).status_code
    except Exception:  # noqa: BLE001 - a failed push is dropped, never retried loudly
        return 0


# -- sending -----------------------------------------------------------------


def send_pushes(settings, *, store=None, poster: Poster | None = None,
                now: float) -> int:
    """Send one empty push to each subscribed phone that is due one.

    It does: at most one push per phone per minute, only while phone
    notifications are on, and drops a subscription the push service
    says is gone (404/410). Expired phones are pruned, with their
    subscriptions and push records, before anything is sent. It
    refuses: to send anything at all when `notifications.phone` is
    off. It must never: put Atlas text in the body or headers — the
    body is empty, always.
    """
    if not settings.notifications.phone:
        return 0
    if store is None:
        from .devices import PhoneStore, phone_db_path

        store = PhoneStore(phone_db_path(settings))
    # Only live phones are ever pushed to: expired sessions and
    # everything that belongs to them go first, on the caller's clock.
    store.prune_expired(now)
    subscriptions = store.subscriptions()
    if not subscriptions:
        return 0
    private = _load_private()
    if private is None:
        ensure_vapid_keypair(settings)
        private = _load_private()
        if private is None:
            return 0
    post = poster or default_poster
    sent = 0
    seen_phones: set[str] = set()
    for sub in subscriptions:
        phone = sub["session_hash"]
        try:
            endpoint = validate_endpoint(sub["endpoint"])
        except PushError:
            store.delete_subscription(sub["endpoint"])
            continue
        if phone in seen_phones:
            continue
        seen_phones.add(phone)
        last = store.last_push_at(phone)
        if last is not None and 0 <= now - last < QUIET_SECONDS:
            continue
        status = post(endpoint, _vapid_headers(endpoint, private, now), b"")
        if status in (404, 410):
            store.delete_subscription(endpoint)
            continue
        if 200 <= status < 300:
            store.mark_pushed(phone, now)
            sent += 1
            continue
        # One plain line so a refused push isn't invisible. Never the
        # address: it is what lets anyone notify that phone.
        service = _SERVICE_NAMES.get(urlsplit(endpoint).hostname or "", "The push service")
        if status == 0:
            _log.warning("Atlas couldn't reach %s to notify a phone.", service)
        else:
            _log.warning("%s refused a notification (answer %s).", service, status)
    return sent


def make_notify_fn(settings, *, store=None, poster: Poster | None = None,
                   now_fn=None):
    """The notifier seam: a `notify_fn(title, body)` that pushes empty.

    It does: ignore the title and body entirely and send the empty
    push, so no task title or other Atlas text can reach a push
    server. It must never: forward its arguments anywhere.
    """
    clock = now_fn or time.time

    def notify(title: str, body: str) -> bool:
        del title, body  # on purpose: the push carries nothing
        return send_pushes(settings, store=store, poster=poster, now=clock()) > 0

    return notify
