"""Fix 2: overlapping Starts can re-queue a finished task — failing-first tests.

Two stores on one database file, interleaved. Start (proposed -> queued),
discard, resume and the runner's claim are each one conditional atomic
write, so a second writer that read the old state is refused and the
finished row is left untouched.
"""
from __future__ import annotations

import time

import pytest

from atlas.config import Settings
from atlas.tasks.store import TaskError, TaskStore


@pytest.fixture
def settings(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "notes").mkdir()
    return Settings(workspace=ws, state_dir=tmp_path / "state")


def test_interleaved_second_start_is_refused_and_finished_row_untouched(settings, monkeypatch):
    web = TaskStore(settings)
    chat = TaskStore(settings)
    task = web.propose("Job", "do the work")
    real_get = chat.get
    injected = {"done": False}

    def interleaved_get(task_id):
        result = real_get(task_id)
        if not injected["done"] and task_id == task.id:
            injected["done"] = True
            # The other process starts it and it finishes before this
            # process writes its stale "queued" row.
            web.start(task.id)
            web.update(task.id, state="done", session_id="sess-9",
                       report="the report", ended=time.time())
        return result

    monkeypatch.setattr(chat, "get", interleaved_get)
    with pytest.raises(TaskError):
        chat.start(task.id)
    finished = web.get(task.id)
    assert finished.state == "done"
    assert finished.report == "the report"
    assert finished.session_id == "sess-9"


def test_two_stores_start_the_same_proposal_only_once(settings, monkeypatch):
    web = TaskStore(settings)
    chat = TaskStore(settings)
    task = web.propose("Job", "do the work")
    # Force both to read "proposed" before either writes: patch the chat
    # store's read to start it from the other store first.
    real_get = chat.get
    injected = {"done": False}

    def interleaved_get(task_id):
        result = real_get(task_id)
        if not injected["done"] and task_id == task.id:
            injected["done"] = True
            web.start(task.id)
        return result

    monkeypatch.setattr(chat, "get", interleaved_get)
    with pytest.raises(TaskError):
        chat.start(task.id)
    assert web.get(task.id).state == "queued"


def test_interleaved_discard_after_start_is_refused(settings, monkeypatch):
    web = TaskStore(settings)
    chat = TaskStore(settings)
    task = web.propose("Job", "do the work")
    real_get = chat.get
    injected = {"done": False}

    def interleaved_get(task_id):
        result = real_get(task_id)
        if not injected["done"] and task_id == task.id:
            injected["done"] = True
            web.start(task.id)  # now queued, no longer proposed
        return result

    monkeypatch.setattr(chat, "get", interleaved_get)
    with pytest.raises(TaskError):
        chat.discard(task.id)
    assert web.get(task.id).state == "queued"


def test_interleaved_second_resume_is_refused_and_finished_row_untouched(settings, monkeypatch):
    web = TaskStore(settings)
    chat = TaskStore(settings)
    task = web.propose("Job", "do the work")
    web.start(task.id)
    web.update(task.id, state="stopped", reason="Stopped by you", ended=time.time())
    real_get = chat.get
    injected = {"done": False}

    def interleaved_get(task_id):
        result = real_get(task_id)
        if not injected["done"] and task_id == task.id:
            injected["done"] = True
            # The other process resumes it and it finishes again before
            # this process writes its stale "queued" row.
            web.resume(task.id)
            web.update(task.id, state="done", session_id="sess-7",
                       report="second report", ended=time.time())
        return result

    monkeypatch.setattr(chat, "get", interleaved_get)
    with pytest.raises(TaskError):
        chat.resume(task.id)
    finished = web.get(task.id)
    assert finished.state == "done"
    assert finished.report == "second report"
    assert finished.session_id == "sess-7"


def test_interleaved_claim_after_stop_request_does_not_start(settings, monkeypatch):
    # The claim side of the same rule (also covered by Fix 1).
    web = TaskStore(settings)
    other = TaskStore(settings)
    task = web.start(web.propose("Job", "do the work").id)
    real_get = web.get
    injected = {"done": False}

    def interleaved_get(task_id):
        result = real_get(task_id)
        if not injected["done"] and task_id == task.id:
            injected["done"] = True
            other.request_stop(task.id, "Stopped from Telegram")
        return result

    monkeypatch.setattr(web, "get", interleaved_get)
    assert web.claim(task.id) is None
    assert TaskStore(settings).get(task.id).state == "queued"
