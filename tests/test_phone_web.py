"""Section 4: the front door (rules 3, 4, 5, 9). Real ASGI app, fakes only."""
from __future__ import annotations

import json
import time

import pytest
from fastapi.testclient import TestClient

from atlas.config import Settings

NAME = "my-mac.tailscale123.ts.net"


class Runner:
    def run(self, text, **kwargs):
        return "ok"

    def reset(self):
        pass


def make_client(tmp_path, monkeypatch, on=True):
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    s = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    s.web.port = 8765
    if on:
        (tmp_path / "state").mkdir(parents=True, exist_ok=True)
        (tmp_path / "state" / "phone-manifest.json").write_text(json.dumps(
            {"version": 1, "enabled": True, "private_name": NAME,
             "cockpit_port": 8765}), encoding="utf-8")
    from atlas.interfaces.web import build_app

    return TestClient(build_app(s, runner=Runner()), base_url="http://127.0.0.1:8765"), s


def phone_cookie(s, name="Test phone"):
    from atlas.phone.devices import PhoneStore, phone_db_path

    return PhoneStore(phone_db_path(s)).create_session(name, now=time.time())


# rule 3: exactly one extra name, only while on
def test_private_name_421_when_off(tmp_path, monkeypatch):
    client, _ = make_client(tmp_path, monkeypatch, on=False)
    assert client.get("/api/health", headers={"Host": NAME}).status_code == 421


def test_private_name_accepted_when_on(tmp_path, monkeypatch):
    client, s = make_client(tmp_path, monkeypatch)
    sid = phone_cookie(s)
    for host in (NAME, f"{NAME}:443"):
        r = client.get("/api/health", headers={"Host": host, "Cookie": f"atlas_phone={sid}"})
        assert r.status_code == 200, (host, r.status_code)
    assert client.get("/api/health", headers={"Host": "other.ts.net",
                                                "Cookie": f"atlas_phone={sid}"}).status_code == 421


def test_turning_off_takes_effect_next_request(tmp_path, monkeypatch):
    client, s = make_client(tmp_path, monkeypatch)
    sid = phone_cookie(s)
    assert client.get("/api/health", headers={"Host": NAME, "Cookie": f"atlas_phone={sid}"}).status_code == 200
    (tmp_path / "state" / "phone-manifest.json").unlink()
    assert client.get("/api/health", headers={"Host": NAME, "Cookie": f"atlas_phone={sid}"}).status_code == 421


# rule 4: only phone sessions behind the private door, only there (security guard)
def test_private_door_refuses_computer_credentials(tmp_path, monkeypatch):
    client, s = make_client(tmp_path, monkeypatch)
    sid = phone_cookie(s)
    # token login at the private name: 403
    r = client.post("/api/login", json={"token": "test-secret"},
                    headers={"Host": NAME, "Origin": f"https://{NAME}"})
    assert r.status_code == 403
    # Bearer token: 401
    assert client.get("/api/health", headers={"Host": NAME, "Authorization": "Bearer test-secret"}).status_code == 401
    # computer session cookie: 401 (log in at loopback first)
    client.post("/api/login", json={"token": "test-secret"})
    computer_cookie = client.cookies.get("atlas_session")
    assert computer_cookie
    assert client.get("/api/health", headers={"Host": NAME, "Cookie": f"atlas_session={computer_cookie}"}).status_code == 401
    # phone cookie gets in; at loopback it does not
    assert client.get("/api/health", headers={"Host": NAME, "Cookie": f"atlas_phone={sid}"}).status_code == 200
    assert client.get("/api/health", headers={"Cookie": f"atlas_phone={sid}"}).status_code == 401


# rule 5: HTTPS only for phones (security guard)
def test_private_write_origin_must_be_https_name(tmp_path, monkeypatch):
    client, s = make_client(tmp_path, monkeypatch)
    sid = phone_cookie(s)
    cookie = {"Host": NAME, "Cookie": f"atlas_phone={sid}"}
    assert client.post("/api/lifecycle/suspend", json={"reason": "test"},
                       headers={**cookie, "Origin": f"http://{NAME}"}).status_code == 403
    assert client.post("/api/lifecycle/suspend", json={"reason": "test"},
                       headers={**cookie, "Origin": "https://evil.example"}).status_code == 403
    assert client.post("/api/lifecycle/suspend", json={"reason": "test"},
                       headers=cookie).status_code == 403
    assert client.post("/api/lifecycle/suspend", json={"reason": "test"},
                       headers={**cookie, "Origin": f"https://{NAME}"}).status_code == 200


def test_pair_sets_secure_phone_cookie(tmp_path, monkeypatch):
    client, s = make_client(tmp_path, monkeypatch)
    from atlas.phone.pairing import create_code

    code = create_code(s, now=time.time())
    r = client.post("/api/phone/pair", json={"code": code, "name": "Cookie phone"},
                    headers={"Host": NAME, "Origin": f"https://{NAME}"})
    assert r.status_code == 200, r.text
    set_cookie = r.headers["set-cookie"]
    assert "atlas_phone=" in set_cookie and "Secure" in set_cookie
    assert "HttpOnly" in set_cookie and "SameSite=strict" in set_cookie


def test_pair_only_at_private_name(tmp_path, monkeypatch):
    client, s = make_client(tmp_path, monkeypatch)
    from atlas.phone.pairing import create_code

    code = create_code(s, now=time.time())
    client.post("/api/login", json={"token": "test-secret"})
    r = client.post("/api/phone/pair", json={"code": code, "name": "Loop phone"},
                    headers={"Origin": "http://127.0.0.1:8765"})
    assert r.status_code in (400, 403)


# rule 9: a phone can't do the computer-only things (security guard)
def test_phone_cannot_resume_or_write_settings(tmp_path, monkeypatch):
    client, s = make_client(tmp_path, monkeypatch)
    sid = phone_cookie(s)
    h = {"Host": NAME, "Cookie": f"atlas_phone={sid}", "Origin": f"https://{NAME}"}
    assert client.post("/api/lifecycle/resume", json={"reason": "x"}, headers=h).status_code == 403
    assert client.post("/api/lifecycle/suspend", json={"reason": "x"}, headers=h).status_code == 200
    assert client.post("/api/phone/pairing", json={}, headers=h).status_code == 403
    assert client.delete("/api/phone/phones/Test phone", headers=h).status_code == 403
    assert client.post("/api/skills/demo/enable", json={"confirm": True, "version": 1}, headers=h).status_code == 403


def test_phone_cannot_approve_tool_propose_but_can_deny(tmp_path, monkeypatch):
    client, s = make_client(tmp_path, monkeypatch)
    sid = phone_cookie(s)
    broker = client.app.state.broker
    from atlas.approvals import Approval, Confirmation

    pending = Approval(id="prop1234", surface="web",
                       confirmation=Confirmation(tool="tool_propose", kind="tool_propose",
                                                 question="Save this tool?"))
    broker._pending[pending.id] = pending
    h = {"Host": NAME, "Cookie": f"atlas_phone={sid}", "Origin": f"https://{NAME}"}
    assert client.post("/api/approvals/prop1234", json={"decision": "allow"}, headers=h).status_code == 403
    assert pending.decision is None  # the action didn't happen
    assert client.post("/api/approvals/prop1234", json={"decision": "deny"}, headers=h).status_code == 200


def test_computer_can_still_resume(tmp_path, monkeypatch):
    client, s = make_client(tmp_path, monkeypatch)
    client.post("/api/login", json={"token": "test-secret"})
    assert client.post("/api/lifecycle/suspend", json={"reason": "x"},
                       headers={"Origin": "http://127.0.0.1:8765"}).status_code == 200
    r = client.post("/api/lifecycle/resume", json={"reason": "back"},
                    headers={"Origin": "http://127.0.0.1:8765"})
    assert r.status_code == 200


def test_pairing_code_response_only_on_loopback(tmp_path, monkeypatch):
    client, s = make_client(tmp_path, monkeypatch)
    client.post("/api/login", json={"token": "test-secret"})
    r = client.post("/api/phone/pairing", json={}, headers={"Origin": "http://127.0.0.1:8765"})
    assert r.status_code == 200
    code = r.json()["code"]
    assert len(code) == 10
    # the code is not in the phone list/status
    status = client.get("/api/phone/status", headers={"Origin": "http://127.0.0.1:8765"})
    assert code not in status.text
