"""Fix 1: queued /stop races the runner's claim — failing-first tests.

Two stores on one database file, interleaved, as the two processes have.
Telegram never writes the task row for a stop: it always records a stop
request. The queued->stopped change and the claim are one conditional,
atomic change in SQLite, so exactly one wins. The runner honours a
pending request at claim time and while running.
"""
from __future__ import annotations

import time

import pytest

from atlas.config import Settings
from atlas.interfaces import telegram as tg
from atlas.tasks.store import TaskStore


@pytest.fixture
def settings(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    return Settings(workspace=ws, state_dir=tmp_path / "state")


def _queued(web_store):
    return web_store.start(web_store.propose("Job", "do the work").id)


def test_telegram_stop_on_a_queued_task_only_records_a_request(settings):
    web = TaskStore(settings)
    telegram = TaskStore(settings)
    task = _queued(web)
    reply = tg.stop_from_telegram(telegram, task.id)
    # Telegram never writes the row: still queued, request pending, reply says Stopping.
    assert telegram.pending_stop_requests() == [task.id]
    assert web.get(task.id).state == "queued"
    assert "Stopping" in reply


def test_claim_refuses_when_a_stop_request_is_pending(settings):
    web = TaskStore(settings)
    telegram = TaskStore(settings)
    task = _queued(web)
    telegram.request_stop(task.id, "Stopped from Telegram")
    claimed = web.claim(task.id)
    assert claimed is None
    assert web.get(task.id).state == "queued"


def test_interleaved_telegram_stop_between_claim_read_and_write_wins(settings, monkeypatch):
    web = TaskStore(settings)
    telegram = TaskStore(settings)
    task = _queued(web)
    real_get = web.get
    injected = {"done": False}

    def interleaved_get(task_id):
        result = real_get(task_id)
        if not injected["done"] and task_id == task.id:
            injected["done"] = True
            # Telegram stop arrives after the runner has read "queued"
            # but before it writes "running".
            tg.stop_from_telegram(telegram, task.id)
        return result

    monkeypatch.setattr(web, "get", interleaved_get)
    claimed = web.claim(task.id)
    # Exactly one wins: the stop wins, so the claim must not start it.
    assert claimed is None
    state = TaskStore(settings).get(task.id).state
    assert state != "running"
    # The request is still there for the runner to act on (not cleared by Telegram).
    assert telegram.pending_stop_requests() == [task.id]


def test_runner_stops_a_queued_task_from_a_request(settings):
    from atlas.approvals import ApprovalBroker
    from atlas.tasks.runner import TaskRunner

    web = TaskStore(settings)
    telegram = TaskStore(settings)
    task = _queued(web)
    broker = ApprovalBroker(timeout=5, log_path=settings.state_dir / "approvals.log",
                            allow_mutations=("web",))
    runner = TaskRunner(settings, web, broker=broker,
                        make_agent=lambda scoped, sid: None, new_session=lambda: "s1", tick=0.02)
    telegram.request_stop(task.id, "Stopped from Telegram")
    runner._apply_stop_requests()
    stopped = web.get(task.id)
    assert stopped.state == "stopped"
    assert stopped.reason == "Stopped from Telegram"
    assert telegram.pending_stop_requests() == []


def test_runner_honours_a_stop_request_while_running(settings):
    from atlas.approvals import ApprovalBroker
    from atlas.tasks.runner import TaskRunner

    web = TaskStore(settings)
    telegram = TaskStore(settings)

    class _Agent:
        def __init__(self):
            self.tools = []
            self.messages = []
            self.max_turns = 12
            self.ended_by = None
            self.stop_reason = ""
            self.stop_event = None
            self.guard = None
            self.task_id = None
            self.home_dir = None

        def _current_tools(self):
            return []

    class _Runner:
        def __init__(self):
            self.agent = _Agent()

        def run(self, text, confirm_detail_fn=None, block=False):
            self.agent.stop_event.wait(10)
            return "stopped reply"

    broker = ApprovalBroker(timeout=5, log_path=settings.state_dir / "approvals.log",
                            allow_mutations=("web",))
    runner = TaskRunner(settings, web, broker=broker,
                        make_agent=lambda scoped, sid: _Runner(), new_session=lambda: "sess-1", tick=0.02)
    task = _queued(web)
    runner.start()
    try:
        deadline = time.monotonic() + 10
        while web.get(task.id).state != "running" and time.monotonic() < deadline:
            time.sleep(0.02)
        assert web.get(task.id).state == "running"
        reply = tg.stop_from_telegram(telegram, task.id)
        assert "Stopping" in reply
        assert telegram.pending_stop_requests() == [task.id] or web.get(task.id).state == "stopped"
        deadline = time.monotonic() + 10
        while web.get(task.id).state != "stopped" and time.monotonic() < deadline:
            time.sleep(0.02)
        assert web.get(task.id).state == "stopped"
    finally:
        runner.close()
