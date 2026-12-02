"""P5a section 6: the cockpit's task routes. Only the user's Start runs a task."""
from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from atlas.config import Settings
from atlas.interfaces.web import build_app
from atlas.providers.base import LLMResponse, ToolCall


class Client:
    model, base_url = "test-model", "http://127.0.0.1:11434"

    def __init__(self):
        self.calls = 0

    def chat(self, messages, tools):
        text = next(m["content"] for m in messages if m["role"] == "user")
        if "propose two" in text and not any(m["role"] == "tool" for m in messages):
            return LLMResponse(text="", tool_calls=[
                ToolCall("a", "task_propose", {"title": "Sum spending", "goal": "Add up November",
                                               "limits": {"minutes": 5, "steps": 10}}),
                ToolCall("b", "task_propose", {"title": "Tidy notes", "goal": "Sort notes"})])
        if "Background task" in text and "slow" in text:
            time.sleep(2)
        return LLMResponse(text="REPORT: all done" if "Background task" in text else "proposed", tool_calls=[])


@pytest.fixture
def cockpit(tmp_path, monkeypatch):
    monkeypatch.setattr("atlas.interfaces.web.build_client", lambda *a, **k: Client())
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    settings.workspace.mkdir()
    app = build_app(settings)
    with TestClient(app, base_url="http://127.0.0.1:8765",
                    headers={"Authorization": "Bearer " + app.state.auth.token}) as c:
        yield app, c


def until(check, seconds=10.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.05)
    return False


def state(c, task_id):
    return next(t for t in c.get("/api/tasks").json()["tasks"] if t["id"] == task_id)


def test_chat_proposes_and_only_start_runs_a_task(cockpit):
    app, c = cockpit
    sid = c.post("/api/sessions").json()["id"]
    c.post(f"/api/sessions/{sid}/run", json={"text": "propose two background tasks"})
    assert until(lambda: len(c.get("/api/tasks").json()["tasks"]) == 2)
    a, b = c.get("/api/tasks").json()["tasks"]
    assert {a["state"], b["state"]} == {"proposed"} and a["limits"]["minutes"] == 5
    time.sleep(0.5)
    assert state(c, a["id"])["state"] == "proposed"  # nothing runs on its own
    r = c.post(f"/api/tasks/{a['id']}/start", json={"limits": {"minutes": 3, "steps": 5, "spend_usd": 0.5}})
    assert r.status_code == 200 and r.json()["limits"] == {"minutes": 3, "steps": 5, "spend_usd": 0.5}
    assert until(lambda: state(c, a["id"])["state"] == "done")
    assert state(c, a["id"])["report"] == "REPORT: all done"
    assert c.post(f"/api/tasks/{b['id']}/discard").json()["state"] == "discarded"
    assert b["id"] not in {t["id"] for t in c.get("/api/tasks").json()["tasks"]}
    assert any(e["kind"] == "task_finished" for e in app.state.bus.ring)


def test_bad_limits_and_folders_are_refused_plainly(cockpit):
    app, c = cockpit
    t = c.post("/api/tasks", json={"title": "Mine", "goal": "g"}).json()
    r = c.post(f"/api/tasks/{t['id']}/start", json={"limits": {"steps": 10_000}})
    assert r.status_code == 400 and "step limit" in r.json()["detail"]
    r = c.post(f"/api/tasks/{t['id']}/start", json={"folders": ["/etc"]})
    assert r.status_code == 400 and "outside the folders" in r.json()["detail"]
    assert c.post("/api/tasks/not-a-task/start").status_code == 404
    assert state(c, t["id"])["state"] == "proposed"


def test_a_running_task_conversation_cant_be_chatted_into_or_deleted_and_stop_works(cockpit):
    app, c = cockpit
    t = c.post("/api/tasks", json={"title": "Slow", "goal": "be slow"}).json()
    c.post(f"/api/tasks/{t['id']}/start")
    assert until(lambda: state(c, t["id"])["state"] == "running" and state(c, t["id"])["session_id"])
    sid = state(c, t["id"])["session_id"]
    assert c.post(f"/api/sessions/{sid}/run", json={"text": "hi"}).status_code == 409
    assert c.delete(f"/api/sessions/{sid}").status_code == 409
    assert c.post(f"/api/sessions/{sid}/stop").json() == {"stopped": True}
    assert until(lambda: state(c, t["id"])["state"] == "stopped")
    r = c.post(f"/api/tasks/{t['id']}/resume", json={"limits": {"minutes": 2, "steps": 3, "spend_usd": 0}})
    assert r.json()["state"] == "queued" and r.json()["limits"]["steps"] == 3


def test_task_routes_need_the_login(cockpit):
    app, c = cockpit
    t = c.post("/api/tasks", json={"title": "Mine", "goal": "g"}).json()
    anon = TestClient(app, base_url="http://127.0.0.1:8765")
    assert anon.post(f"/api/tasks/{t['id']}/start").status_code == 401
    assert anon.get("/api/tasks").status_code == 401


def test_a_stopped_task_conversation_is_read_only_until_cleared(cockpit):
    app, c = cockpit
    t = c.post("/api/tasks", json={"title": "Slow", "goal": "be slow"}).json()
    c.post(f"/api/tasks/{t['id']}/start")
    assert until(lambda: state(c, t["id"])["state"] == "running")
    c.post(f"/api/tasks/{t['id']}/stop")
    assert until(lambda: state(c, t["id"])["state"] == "stopped")
    sid = state(c, t["id"])["session_id"]
    r = c.post(f"/api/sessions/{sid}/run", json={"text": "slip something in"})
    assert r.status_code == 409 and "belongs to a background task" in r.json()["detail"]
    assert c.delete(f"/api/sessions/{sid}").status_code == 409
    c.post(f"/api/tasks/{t['id']}/clear")
    assert c.delete(f"/api/sessions/{sid}").status_code == 204
