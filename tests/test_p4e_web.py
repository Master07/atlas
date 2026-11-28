"""P4e E4: the cockpit's browser routes (sites, screenshots, state)."""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from atlas.approvals import ApprovalBroker, Confirmation
from atlas.browser.sites import ACT, READ, SiteGrants
from atlas.config import Settings
from atlas.interfaces.web import build_app


@pytest.fixture
def cockpit(tmp_path: Path):
    (tmp_path / "ws").mkdir()
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    app = build_app(settings)
    client = TestClient(app, base_url="http://127.0.0.1:8765",
                        headers={"Authorization": "Bearer " + app.state.auth.token})
    return settings, app, client


def test_the_sites_list_and_remove(cockpit):
    settings, _, c = cockpit
    assert c.get("/api/browser/sites").json() == {"sites": []}
    grants = SiteGrants(settings.state_dir)
    grants.grant("lovable.dev", ACT)
    grants.grant("supplier.test", READ)
    assert c.get("/api/browser/sites").json() == {"sites": [
        {"site": "lovable.dev", "level": "act"}, {"site": "supplier.test", "level": "read"}]}
    assert c.delete("/api/browser/sites/lovable.dev").status_code == 204
    assert c.delete("/api/browser/sites/lovable.dev").status_code == 404
    assert grants.all() == {"supplier.test": READ}


def test_screenshots_are_served_by_their_own_names_only(cockpit):
    settings, _, c = cockpit
    shots = settings.browser_dir / "shots"
    shots.mkdir(parents=True)
    name = "a" * 32 + ".jpg"
    (shots / name).write_bytes(b"\xff\xd8\xff fake jpeg")
    (settings.browser_dir / "sites.json").write_text("{}", encoding="utf-8")
    response = c.get(f"/api/browser/shots/{name}")
    assert response.status_code == 200 and response.headers["content-type"] == "image/jpeg"
    assert response.content.startswith(b"\xff\xd8\xff")
    for bad in ("../sites.json", "..%2Fsites.json", "sites.json", "A" * 32 + ".jpg", "b" * 32 + ".jpg",
                "a" * 31 + ".jpg", "a" * 32 + ".png"):
        assert c.get(f"/api/browser/shots/{bad}").status_code == 404, bad


def test_the_browser_routes_need_the_login(cockpit):
    settings, app, _ = cockpit
    anonymous = TestClient(app, base_url="http://127.0.0.1:8765")
    assert anonymous.get("/api/browser/sites").status_code == 401
    assert anonymous.get(f"/api/browser/shots/{'a' * 32}.jpg").status_code == 401
    assert anonymous.post("/api/browser/takeover").status_code == 401
    SiteGrants(settings.state_dir).grant("lovable.dev", ACT)
    assert anonymous.delete("/api/browser/sites/lovable.dev").status_code == 401
    browser = TestClient(app, base_url="http://127.0.0.1:8765")
    browser.post("/api/login", json={"token": app.state.auth.token})
    assert browser.delete("/api/browser/sites/lovable.dev",
                          headers={"Origin": "https://evil.example"}).status_code == 403
    assert SiteGrants(settings.state_dir).all() == {"lovable.dev": ACT}


def test_the_state_without_a_browser_does_not_start_one(cockpit):
    _, _, c = cockpit
    closed = {"open": False, "taken_over": False, "url": None, "closed_by_you": False}
    assert c.get("/api/browser/state").json() == closed
    assert c.post("/api/browser/takeover").json() == closed
    assert c.post("/api/browser/close").json() == closed


def test_browser_cards_carry_the_screenshot_and_are_never_for_the_conversation():
    broker = ApprovalBroker(timeout=1)
    conf = Confirmation(tool="browser_click", question="", kind="browser_action", target='the button "Pay now"',
                        browser_url="https://supplier.test/bill", screenshot="a" * 32 + ".jpg",
                        always_ask="This looks like a payment.")
    seen = []
    broker.on_event = lambda kind, data, sid: seen.append((kind, data))
    broker.decide("web", conf)
    payload = next(d for k, d in seen if k == "approval")
    assert payload["screenshot"] == "a" * 32 + ".jpg"
    assert payload["browser_url"] == "https://supplier.test/bill"
    assert payload["always_ask"] == "This looks like a payment."
    assert payload["grantable"] is False
