"""Whole path (§1.13) + adversarial inputs: fake network, temp state,
fake poster; phone on → pair → subscribe → one empty push → approve →
remove → 401 → off → 421 and nothing left behind."""
from __future__ import annotations

import json
import time

import pytest
from fastapi.testclient import TestClient

from atlas.config import Settings

NAME = "my-mac.tailscale123.ts.net"
GOOD = {"BackendState": "Running", "Self": {"DNSName": NAME + ".", "Online": True}}


class Runner:
    def run(self, text, **kwargs):
        return "ok"

    def reset(self):
        pass


def fake_runner(calls):
    def runner(argv):
        calls.append(list(argv))
        if argv[0] == "status":
            return (0, json.dumps(GOOD))
        if argv[:2] == ["serve", "status"]:
            return (0, json.dumps({"TCP": {"443": {"HTTPS": True}}}))
        return (0, "")

    return runner


def test_whole_path(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    from atlas.phone.access import is_phone_on, turn_off, turn_on
    from atlas.phone.devices import PhoneStore, phone_db_path
    from atlas.phone.push import ensure_vapid_keypair, make_notify_fn

    s = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    s.web.port = 8765
    calls: list = []
    turn_on(s, runner=fake_runner(calls))
    ensure_vapid_keypair(s)  # as the push-key route would on subscribe
    from atlas.interfaces.web import build_app

    client = TestClient(build_app(s, runner=Runner()), base_url="http://127.0.0.1:8765")
    private = {"Host": NAME, "Origin": f"https://{NAME}"}
    # add a phone (computer) → pair (phone)
    client.post("/api/login", json={"token": "test-secret"})
    made = client.post("/api/phone/pairing", json={},
                       headers={"Origin": "http://127.0.0.1:8765"})
    assert made.status_code == 200
    paired = client.post("/api/phone/pair",
                         json={"code": made.json()["code"], "name": "Whole-path phone"},
                         headers=private)
    assert paired.status_code == 200, paired.text
    cookie = paired.headers["set-cookie"].split(";")[0]
    phone_headers = {"Host": NAME, "Origin": f"https://{NAME}", "Cookie": cookie}
    # subscribe
    sub = client.post("/api/phone/push/subscribe",
                      json={"endpoint": "https://web.push.apple.com/whole",
                            "keys": {"p256dh": "k", "auth": "a"}},
                      headers=phone_headers)
    assert sub.status_code == 200, sub.text
    # a task waits → one empty push through the notifier seam
    poster_calls = []

    def poster(url, headers, body):
        poster_calls.append((url, headers, body))
        return 201

    notify = make_notify_fn(s, poster=poster, now_fn=lambda: time.time())
    notify("Atlas: task waiting", "Task waiting for you: a secret title")
    assert len(poster_calls) == 1 and poster_calls[0][2] == b""
    # the phone approves an ordinary approval through the API
    broker = client.app.state.broker
    from atlas.approvals import Approval, Confirmation

    pending = Approval(id="ok123456", surface="web",
                       confirmation=Confirmation(tool="fs_write", kind="", question="Write?"))
    broker._pending[pending.id] = pending
    decided = client.post("/api/approvals/ok123456", json={"decision": "allow"},
                          headers=phone_headers)
    assert decided.status_code == 200
    assert pending.decision == "allow"
    # phone remove (from the computer side) → its next request is 401
    store = PhoneStore(phone_db_path(s))
    assert store.revoke_by_name("Whole-path phone") == 1
    assert client.get("/api/health", headers={"Host": NAME, "Cookie": cookie}).status_code == 401
    # phone off → 421 at the private name and nothing left behind
    turn_off(s, runner=fake_runner(calls))
    assert not is_phone_on(s)
    assert client.get("/api/health", headers={"Host": NAME, "Cookie": cookie}).status_code == 421
    assert store.list_phones() == [] and store.subscriptions() == []
    assert not (tmp_path / "state" / "phone-manifest.json").exists()
    import atlas.secrets as secrets

    assert not secrets.get_secret("ATLAS_PHONE_VAPID_PRIVATE")


def test_pairing_body_of_1mb_refused_quickly(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    s = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    (tmp_path / "state").mkdir(parents=True, exist_ok=True)
    (tmp_path / "state" / "phone-manifest.json").write_text(json.dumps(
        {"version": 1, "enabled": True, "private_name": NAME, "cockpit_port": 8765}),
        encoding="utf-8")
    from atlas.interfaces.web import build_app

    client = TestClient(build_app(s, runner=Runner()), base_url="http://127.0.0.1:8765")
    big = b'{"code":"' + b"A" * 1_000_000 + b'","name":"x"}'
    r = client.post("/api/phone/pair", content=big,
                    headers={"Host": NAME, "Origin": f"https://{NAME}",
                             "Content-Type": "application/json"})
    assert r.status_code == 413


def test_pairing_body_size_is_measured_not_promised(tmp_path, monkeypatch):
    # review: the size cap must measure the body it was sent, not trust
    # the length header that came with it (security guard)
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    s = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    (tmp_path / "state").mkdir(parents=True, exist_ok=True)
    (tmp_path / "state" / "phone-manifest.json").write_text(json.dumps(
        {"version": 1, "enabled": True, "private_name": NAME, "cockpit_port": 8765}),
        encoding="utf-8")
    from atlas.interfaces.web import build_app

    client = TestClient(build_app(s, runner=Runner()), base_url="http://127.0.0.1:8765")
    big = b'{"code":"' + b"A" * 100_000 + b'","name":"x"}'
    r = client.post("/api/phone/pair", content=big,
                    headers={"Host": NAME, "Origin": f"https://{NAME}",
                             "Content-Type": "application/json",
                             "Content-Length": "10"})
    assert r.status_code == 413


def test_non_json_network_output_refused(tmp_path):
    from atlas.phone.access import PhoneError, turn_on

    s = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")

    def runner(argv):
        return (0, "definitely not json {{{")

    with pytest.raises(PhoneError):
        turn_on(s, runner=runner)
