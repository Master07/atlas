"""Fix 5: a resumed task that ends again gets a new end message.

The announcement is keyed by the ending (task id plus its ended time),
so ending, announcing, resuming and ending again sends one more message.
"""
from __future__ import annotations

import asyncio
import time

import pytest

from atlas.config import Settings, TelegramConfig
from atlas.interfaces import telegram as tg
from atlas.tasks.store import TaskStore


@pytest.fixture
def settings(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    return Settings(workspace=ws, state_dir=tmp_path / "state",
                    telegram=TelegramConfig(enabled=True, allow_users=[111, 222]))


@pytest.fixture
def store(settings):
    return TaskStore(settings)


class FakeBot:
    def __init__(self):
        self.sent = []

    async def send_message(self, chat_id, text, reply_markup=None, **kwargs):
        self.sent.append({"chat_id": chat_id, "text": text})


def _poll(announcer):
    return asyncio.run(announcer.poll_once())


def test_resumed_task_that_ends_again_gets_a_second_end_message(store, settings):
    bot = FakeBot()
    announcer = tg.TaskEndAnnouncer(store, settings, bot)
    task = store.propose("Job", "do the work")
    store.start(task.id)
    # First ending: stopped, then announced once per person.
    store.update(task.id, state="stopped", reason="Stopped by you", ended=time.time())
    assert _poll(announcer) == 1
    assert len(bot.sent) == 2
    assert _poll(announcer) == 0
    assert len(bot.sent) == 2
    # Resume it (stopped -> queued clears the ended time), then it ends again.
    store.resume(task.id)
    resumed = store.get(task.id)
    assert resumed.state == "queued"
    assert resumed.ended is None
    store.update(task.id, state="done", reason="", report="the report", ended=time.time() + 10)
    assert _poll(announcer) == 1
    assert len(bot.sent) == 4
    assert _poll(announcer) == 0
    assert len(bot.sent) == 4
    # The second message is about the new ending.
    second_round = bot.sent[2:]
    assert all("done" in c["text"] for c in second_round)
