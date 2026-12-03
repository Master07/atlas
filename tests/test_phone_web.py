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


def make_client(tmp_path, monkeypatch, on=True, runner=None):
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    s = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    s.web.port = 8765
    if on:
        (tmp_path / "state").mkdir(parents=True, exist_ok=True)
        (tmp_path / "state" / "phone-manifest.json").write_text(json.dumps(
            {"version": 1, "enabled": True, "private_name": NAME,
             "cockpit_port": 8765}), encoding="utf-8")
    from atlas.interfaces.web import build_app

    return TestClient(build_app(s, runner=runner or Runner()),
                      base_url="http://127.0.0.1:8765"), s


class CountingRunner(Runner):
    def __init__(self):
        self.ran = []
        self.resets = 0

    def run(self, text, **kwargs):
        self.ran.append(text)
        return "ok"

    def reset(self):
        self.resets += 1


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


# rule 9 (review): writes a phone was never meant to reach (security guard)
def test_phone_cannot_control_browser_or_delete_conversations(tmp_path, monkeypatch):
    client, s = make_client(tmp_path, monkeypatch)
    sid = phone_cookie(s)
    h = {"Host": NAME, "Cookie": f"atlas_phone={sid}", "Origin": f"https://{NAME}"}
    # controlling the browser window or deleting a conversation
    assert client.post("/api/browser/takeover", headers=h).status_code == 403
    assert client.post("/api/browser/handback", headers=h).status_code == 403
    assert client.post("/api/browser/close", headers=h).status_code == 403
    assert client.delete("/api/sessions/some-session", headers=h).status_code == 403


def test_phone_can_start_and_manage_background_tasks(tmp_path, monkeypatch):
    # The owner, 2026-12-03: phones should be able to start tasks. Every task
    # route reaches its handler (a made-up task id gets the handler's own
    # answer, never the door's 403), and proposing a task works.
    client, s = make_client(tmp_path, monkeypatch)
    sid = phone_cookie(s)
    h = {"Host": NAME, "Cookie": f"atlas_phone={sid}", "Origin": f"https://{NAME}"}
    r = client.post("/api/tasks", json={"title": "t", "goal": "g"}, headers=h)
    assert r.status_code != 403, r.text
    for action in ("start", "stop", "resume", "discard", "clear"):
        r = client.post(f"/api/tasks/aaaaaaaaaaaa/{action}", json={}, headers=h)
        assert r.status_code != 403, (action, r.status_code, r.text)
    # the door still wants the exact https Origin for these writes
    bad = dict(h, Origin=f"http://{NAME}")
    assert client.post("/api/tasks", json={"title": "t", "goal": "g"}, headers=bad).status_code == 403


def test_phone_cannot_approve_persistent_changes_or_grant_for_session(tmp_path, monkeypatch):
    client, s = make_client(tmp_path, monkeypatch)
    sid = phone_cookie(s)
    broker = client.app.state.broker
    from atlas.approvals import Approval, Confirmation

    h = {"Host": NAME, "Cookie": f"atlas_phone={sid}", "Origin": f"https://{NAME}"}
    cases = [
        ("skill_propose", "", "allow"),
        ("skill_forget", "", "allow"),
        ("memory_apply", "", "allow"),
        ("browser_allow_site", "browser_site", "allow"),
        ("fs_write", "", "session"),
    ]
    for index, (tool, kind, decision) in enumerate(cases):
        pending = Approval(id=f"rev{index}xxxx", surface="web",
                           confirmation=Confirmation(tool=tool, kind=kind, question="Do it?"))
        broker._pending[pending.id] = pending
        r = client.post(f"/api/approvals/{pending.id}", json={"decision": decision}, headers=h)
        assert r.status_code == 403, (tool, kind, decision, r.status_code)
        assert pending.decision is None, (tool, kind, decision)
        # denying the same card from a phone still works
        assert client.post(f"/api/approvals/{pending.id}",
                           json={"decision": "deny"}, headers=h).status_code == 200


def test_phone_cannot_allow_a_memory_change(tmp_path, monkeypatch):
    client, s = make_client(tmp_path, monkeypatch)
    sid = phone_cookie(s)
    from atlas import job_approvals
    from atlas.memory_maintenance import MEMORY_PROPOSAL_KIND

    aid = job_approvals.request(
        s, "memory_apply", {}, "test", timeout=300,
        extra={"kind": MEMORY_PROPOSAL_KIND, "proposal_sha256": "x", "memory_sha256": "y"})
    h = {"Host": NAME, "Cookie": f"atlas_phone={sid}", "Origin": f"https://{NAME}"}
    r = client.post(f"/api/approvals/{aid}", json={"decision": "allow"}, headers=h)
    assert r.status_code == 403
    assert job_approvals.get(s, aid)["status"] == "pending"  # the action didn't happen


def test_phone_sign_out_ends_its_own_session(tmp_path, monkeypatch):
    client, s = make_client(tmp_path, monkeypatch)
    sid = phone_cookie(s)
    h = {"Host": NAME, "Cookie": f"atlas_phone={sid}", "Origin": f"https://{NAME}"}
    assert client.get("/api/health", headers=h).status_code == 200
    assert client.post("/api/logout", headers=h).status_code == 200
    assert client.get("/api/health", headers=h).status_code == 401


def test_private_name_host_case_and_trailing_dot(tmp_path, monkeypatch):
    client, s = make_client(tmp_path, monkeypatch)
    sid = phone_cookie(s)
    for host in (NAME.upper(), f"{NAME}.", f"{NAME.upper()}:443"):
        r = client.get("/api/health", headers={"Host": host, "Cookie": f"atlas_phone={sid}"})
        assert r.status_code == 200, (host, r.status_code)
    # a different port stays refused, as does another name
    assert client.get("/api/health", headers={"Host": f"{NAME}:8443",
                                              "Cookie": f"atlas_phone={sid}"}).status_code == 421


def test_push_signup_needs_a_live_phone_session(tmp_path, monkeypatch):
    client, s = make_client(tmp_path, monkeypatch)
    client.post("/api/login", json={"token": "test-secret"})
    r = client.post("/api/phone/push/subscribe",
                    json={"endpoint": "https://web.push.apple.com/x",
                          "keys": {"p256dh": "k", "auth": "a"}},
                    headers={"Origin": "http://127.0.0.1:8765",
                             "Cookie": "atlas_phone=not-a-real-session"})
    assert r.status_code == 401
    from atlas.phone.devices import PhoneStore, phone_db_path

    assert PhoneStore(phone_db_path(s)).subscriptions() == []


# finding 5: the default-conversation run refuses while Atlas is
# suspended, for the computer and the phone alike (423, same message)
def test_run_refuses_while_suspended_for_phone_and_computer(tmp_path, monkeypatch):
    from atlas.lifecycle import suspension

    runner = CountingRunner()
    client, s = make_client(tmp_path, monkeypatch, runner=runner)
    sid = phone_cookie(s)
    phone = {"Host": NAME, "Cookie": f"atlas_phone={sid}", "Origin": f"https://{NAME}"}
    suspension.suspend(s, "away", by="test")
    r = client.post("/api/run", json={"instruction": "do a secret thing"}, headers=phone)
    assert r.status_code == 423, r.text
    assert "suspended" in r.json()["detail"]
    client.post("/api/login", json={"token": "test-secret"})
    r2 = client.post("/api/run", json={"instruction": "do a secret thing"},
                     headers={"Origin": "http://127.0.0.1:8765"})
    assert r2.status_code == 423, r2.text
    assert r2.json()["detail"] == r.json()["detail"]
    assert runner.ran == []  # the instruction never ran
    suspension.resume(s, "back", by="cockpit")
    assert client.post("/api/run", json={"instruction": "hello"},
                       headers={"Origin": "http://127.0.0.1:8765"}).status_code == 200
    assert runner.ran == ["hello"]


# finding 6: a phone may not wipe the default conversation
def test_phone_cannot_reset_the_default_conversation(tmp_path, monkeypatch):
    runner = CountingRunner()
    client, s = make_client(tmp_path, monkeypatch, runner=runner)
    sid = phone_cookie(s)
    phone = {"Host": NAME, "Cookie": f"atlas_phone={sid}", "Origin": f"https://{NAME}"}
    r = client.post("/api/reset", headers=phone)
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == "Do this on your computer"
    assert runner.resets == 0  # the conversation was not wiped
    client.post("/api/login", json={"token": "test-secret"})
    assert client.post("/api/reset", headers={
        "Origin": "http://127.0.0.1:8765"}).status_code == 200
    assert runner.resets == 1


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


def test_page_says_which_door_it_was_served_through(tmp_path, monkeypatch):
    # The lead's finding after the fix round: the app chose the pairing page by
    # guessing from the browser's address, which also hid the token box from
    # `atlas web` on a home-network address. The server now marks the page it
    # serves through the phone door; the computer's page carries no mark.
    client, s = make_client(tmp_path, monkeypatch)
    port = s.web.port
    phone = client.get("/", headers={"Host": NAME})
    assert phone.status_code == 200
    assert '<meta name="atlas-door" content="phone" />' in phone.text
    assert phone.headers["cache-control"] == "no-store"
    computer = client.get("/", headers={"Host": f"127.0.0.1:{port}"})
    assert computer.status_code == 200
    assert "atlas-door" not in computer.text
