"""P5c section 1: cross-process stop requests and the announced table.

The stop request and the announced flag live in their own tables, never in
the task row, so a runner that saves the whole row (steps, last step) can
never overwrite them.
"""
from __future__ import annotations

import threading
import time

import pytest

from atlas.approvals import ApprovalBroker
from atlas.config import Settings
from atlas.tasks.runner import TaskRunner
from atlas.tasks.store import Task, TaskStore


@pytest.fixture
def settings(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    return Settings(workspace=ws, state_dir=tmp_path / "state")


def until(check, seconds=15.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.02)
    return False


# --- stop requests -------------------------------------------------------


def test_stop_request_survives_the_runners_own_row_writes(settings):
    store = TaskStore(settings)
    task = store.start(store.propose("Tidy", "tidy the folder").id)
    store.update(task.id, state="running")
    store.request_stop(task.id)
    # The runner saves the whole row often (steps, last step). That must
    # not erase a stop request written by the other process.
    store.update(task.id, steps=3, last_step="fs_write")
    store.update(task.id, steps=4, last_step="fs_read")
    assert store.pending_stop_requests() == [task.id]


def test_stop_request_can_be_cleared_and_is_per_task(settings):
    store = TaskStore(settings)
    a = store.propose("A", "goal a")
    b = store.propose("B", "goal b")
    store.request_stop(a.id)
    store.request_stop(b.id)
    assert set(store.pending_stop_requests()) == {a.id, b.id}
    store.clear_stop_request(a.id)
    assert store.pending_stop_requests() == [b.id]
    # Clearing twice is harmless.
    store.clear_stop_request(a.id)
    assert store.pending_stop_requests() == [b.id]


def test_stop_requests_persist_across_store_instances(settings):
    first = TaskStore(settings)
    task = first.propose("A", "goal")
    first.request_stop(task.id)
    second = TaskStore(settings)
    assert second.pending_stop_requests() == [task.id]


# --- announced table -----------------------------------------------------


def test_announced_table_remembers_across_instances(settings):
    store = TaskStore(settings)
    task = store.propose("A", "goal")
    assert not store.is_announced(task.id)
    store.mark_announced(task.id)
    assert store.is_announced(task.id)
    assert TaskStore(settings).is_announced(task.id)


# --- the runner reads stop requests each tick ----------------------------


class _BlockingAgent:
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


class _BlockingRunner:
    """A scripted agent mid-run: it waits until its stop event is set."""

    def __init__(self):
        self.agent = _BlockingAgent()

    def run(self, text, confirm_detail_fn=None, block=False):
        # Waits like a long tool call would; Stop ends it at once.
        self.agent.stop_event.wait(10)
        return "stopped reply"


def _build_runner(settings, store):
    broker = ApprovalBroker(timeout=5, log_path=settings.state_dir / "approvals.log",
                            allow_mutations=("web",))
    runners = {}

    def make_agent(scoped, sid):
        runner = _BlockingRunner()
        runners[sid] = runner
        return runner

    return TaskRunner(settings, store, broker=broker, make_agent=make_agent,
                      new_session=lambda: "sess-1", tick=0.02)


def test_runner_stops_a_running_task_asked_from_another_store(settings):
    # Two stores on the same database, as the two processes would have.
    web_store = TaskStore(settings)
    telegram_store = TaskStore(settings)
    runner = _build_runner(settings, web_store)
    task = web_store.start(web_store.propose("Long job", "work for a while").id)
    runner.start()
    try:
        assert until(lambda: web_store.get(task.id).state == "running")
        telegram_store.request_stop(task.id)
        assert until(lambda: web_store.get(task.id).state == "stopped", seconds=10)
        stopped = web_store.get(task.id)
        assert stopped.reason == "Stopped from Telegram"
        # The request is cleared once the runner has acted on it.
        assert until(lambda: telegram_store.pending_stop_requests() == [])
    finally:
        runner.close()


def test_stop_request_for_an_ended_task_is_ignored_and_cleared(settings):
    store = TaskStore(settings)
    runner = _build_runner(settings, store)
    task = store.start(store.propose("Done job", "goal").id)
    store.update(task.id, state="done", ended=time.time(), report="the report")
    store.request_stop(task.id)
    runner._apply_stop_requests()
    assert store.get(task.id).state == "done"
    assert store.get(task.id).report == "the report"
    assert store.pending_stop_requests() == []


def test_runner_stop_request_for_a_queued_task_stops_it(settings):
    store = TaskStore(settings)
    runner = _build_runner(settings, store)
    task = store.start(store.propose("Queued job", "goal").id)
    assert store.get(task.id).state == "queued"
    store.request_stop(task.id)
    runner._apply_stop_requests()
    assert store.get(task.id).state == "stopped"
    assert store.get(task.id).reason == "Stopped from Telegram"
    assert store.pending_stop_requests() == []
