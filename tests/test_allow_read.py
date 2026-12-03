"""Section 7 (rule 13): Allow reading only can lower a site grant, never raise it."""
from __future__ import annotations

import json
import threading
import time

from fastapi.testclient import TestClient

from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.approvals import ApprovalBroker
from atlas.browser.sites import SiteGrants
from atlas.config import Settings
from atlas.tools import all_tools


NAME = "my-mac.tailscale123.ts.net"


def _world(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    workspace = tmp_path / "ws"
    workspace.mkdir()
    settings = Settings(workspace=workspace, state_dir=tmp_path / "state")
    broker = ApprovalBroker(timeout=30)
    from atlas.interfaces.web import build_app

    app = build_app(settings, broker=broker)
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    auth = {"Authorization": "Bearer " + app.state.auth.token}
    agent = Agent(
        object(), settings, SessionStore(tmp_path / "s.db"), all_tools(),
        echo=lambda _s: None, confirm_detail_fn=lambda conf: broker.decide("web", conf),
        surface="web",
    )
    return settings, client, auth, agent


def _ask(agent, args):
    box: dict = {}

    def run():
        box["result"] = agent._execute("browser_allow_site", args)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    return box, worker


def _wait_pending(client, auth):
    for _ in range(50):
        pending = client.get("/api/approvals", headers=auth).json()["live"]
        if pending:
            return pending[0]
        time.sleep(0.05)
    raise AssertionError("the site card never appeared")


# Rule 13: allow_read lowers act to read and never raises. Security guard.
def test_allow_reading_only_lowers_an_act_request(tmp_path, monkeypatch):
    from atlas.audit import read
    from atlas.safety.policy import decide
    from atlas.tools.base import get_tool

    settings, client, auth, agent = _world(tmp_path, monkeypatch)
    box, worker = _ask(agent, {"site": "example.test", "level": "act"})
    card = _wait_pending(client, auth)
    assert card["kind"] == "browser_site"
    answer = client.post(f"/api/approvals/{card['id']}", headers=auth, json={"decision": "allow_read"})
    assert answer.status_code == 200
    worker.join(5)
    assert "reading only" in box["result"]
    assert "act" not in box["result"]
    grants = SiteGrants(settings.state_dir)
    assert grants.all() == {"example.test": "read"}
    assert grants.allows("https://example.test/page", "read")
    assert not grants.allows("https://example.test/page", "act")
    again, reason = decide(get_tool("browser_allow_site"), {"site": "example.test", "level": "act"}, settings)
    assert again == "ask"
    assert "act" in reason or "OK" in reason
    recorded = read(settings, limit=20)
    assert any(row.get("approval") == "allow_read" and row.get("tool") == "browser_allow_site" for row in recorded)


def test_allow_reading_only_is_refused_when_it_would_not_lower(tmp_path, monkeypatch):
    settings, client, auth, agent = _world(tmp_path, monkeypatch)
    _box, worker = _ask(agent, {"site": "example.test", "level": "read"})
    card = _wait_pending(client, auth)
    refused = client.post(f"/api/approvals/{card['id']}", headers=auth, json={"decision": "allow_read"})
    assert refused.status_code == 400
    assert "_" not in refused.json()["detail"]
    client.post(f"/api/approvals/{card['id']}", headers=auth, json={"decision": "deny"})
    worker.join(5)
    assert SiteGrants(settings.state_dir).all() == {}

    from atlas.approvals import Confirmation
    broker = client.app.state.broker
    held: dict = {}

    def shell():
        held["ok"] = broker.decide(
            "web", Confirmation(tool="shell_run", question="Run this program?", args={"command": "echo hi"},
                                reason="requires confirmation"))

    shell_worker = threading.Thread(target=shell, daemon=True)
    shell_worker.start()
    shell_card = None
    for _ in range(50):
        live = client.get("/api/approvals", headers=auth).json()["live"]
        shell_card = next((item for item in live if item.get("tool") == "shell_run"), None)
        if shell_card:
            break
        time.sleep(0.05)
    assert shell_card is not None
    wrong = client.post(f"/api/approvals/{shell_card['id']}", headers=auth, json={"decision": "allow_read"})
    assert wrong.status_code == 400
    client.post(f"/api/approvals/{shell_card['id']}", headers=auth, json={"decision": "deny"})
    shell_worker.join(5)
    assert SiteGrants(settings.state_dir).all() == {}


def test_reading_only_is_checked_with_the_decision():
    """allow_read on any other card is refused, and that card stays pending."""
    from atlas.approvals import Confirmation

    broker = ApprovalBroker(timeout=30)
    held: dict = {}

    def run():
        held["ok"] = broker.decide(
            "web",
            Confirmation(tool="shell_run", question="Run this program?", args={"command": "echo hi"},
                         reason="requires confirmation"),
        )

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    pending = None
    for _ in range(50):
        live = broker.list_pending()
        if live:
            pending = live[0]
            break
        time.sleep(0.05)
    assert pending is not None
    try:
        broker.resolve(pending["id"], "allow_read")
    except ValueError as exc:
        assert "apply" in str(exc).lower()
        assert "_" not in str(exc)
    else:
        raise AssertionError("reading only was stored on a program approval")
    assert broker.list_pending()[0]["id"] == pending["id"]
    assert broker.resolve(pending["id"], "deny") is True
    worker.join(5)
    assert held["ok"] is False


def test_a_phone_cannot_allow_reading_only(tmp_path, monkeypatch):
    settings, client, auth, agent = _world(tmp_path, monkeypatch)
    _box, worker = _ask(agent, {"site": "example.test", "level": "act"})
    card = _wait_pending(client, auth)
    from atlas.phone.devices import PhoneStore, phone_db_path

    (settings.state_dir / "phone-manifest.json").write_text(json.dumps({
        "version": 1, "enabled": True, "private_name": NAME, "cockpit_port": 8765,
    }), encoding="utf-8")
    sid = PhoneStore(phone_db_path(settings)).create_session("Test phone", now=time.time())
    phone = client.post(f"/api/approvals/{card['id']}", headers={
        "Host": NAME, "Cookie": f"atlas_phone={sid}", "Origin": f"https://{NAME}", "Authorization": "",
    }, json={"decision": "allow_read"})
    assert phone.status_code == 403
    assert SiteGrants(settings.state_dir).all() == {}
    client.post(f"/api/approvals/{card['id']}", headers=auth, json={"decision": "deny"})
    worker.join(5)
