"""Fix 3: end-message delivery is per task and per person — failing-first tests.

A failure for one person neither repeats the message to the others nor
stops later tasks in the same pass. Pending deliveries survive a restart.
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


class FlakyBot:
    """Succeeds for 111, fails for 222 until told to stop failing."""

    def __init__(self, fail_for=()):
        self.sent = []
        self.fail_for = set(fail_for)

    async def send_message(self, chat_id, text, reply_markup=None, **kwargs):
        if chat_id in self.fail_for:
            raise RuntimeError("that person has not started the chat")
        self.sent.append({"chat_id": chat_id, "text": text})


def _poll(announcer):
    return asyncio.run(announcer.poll_once())


def _ended(store, title="Finished job", state="done", reason="", created_offset=0.0):
    task = store.propose(title, "the goal")
    store.update(task.id, state=state, reason=reason, ended=time.time(), created=1000.0 + created_offset)
    return store.get(task.id)


def test_partial_failure_does_not_repeat_the_person_who_got_it(store, settings):
    bot = FlakyBot(fail_for={222})
    announcer = tg.TaskEndAnnouncer(store, settings, bot)
    _ended(store)
    _poll(announcer)
    assert [c["chat_id"] for c in bot.sent] == [111]
    # Two more polls: 111 is not sent again, 222 is retried each time.
    _poll(announcer)
    _poll(announcer)
    assert [c["chat_id"] for c in bot.sent] == [111]
    # When 222 can receive again, only 222 gets it.
    bot.fail_for.clear()
    _poll(announcer)
    assert [c["chat_id"] for c in bot.sent] == [111, 222]
    _poll(announcer)
    assert len(bot.sent) == 2


def test_a_failure_for_one_task_does_not_stop_later_tasks(store, settings):
    bot = FlakyBot(fail_for={222})
    announcer = tg.TaskEndAnnouncer(store, settings, bot)
    first = _ended(store, title="First job", created_offset=1.0)
    second = _ended(store, title="Second job", created_offset=2.0)
    _poll(announcer)
    # Both tasks reached 111 in the same pass, despite 222 failing.
    titles_sent_to_111 = [c["text"] for c in bot.sent if c["chat_id"] == 111]
    assert any("First job" in t for t in titles_sent_to_111)
    assert any("Second job" in t for t in titles_sent_to_111)
    bot.fail_for.clear()
    _poll(announcer)
    # Now 222 gets both, 111 gets neither again.
    assert [c["chat_id"] for c in bot.sent].count(111) == 2
    assert [c["chat_id"] for c in bot.sent].count(222) == 2


def test_pending_delivery_survives_a_restarted_announcer(store, settings):
    bot = FlakyBot(fail_for={222})
    announcer = tg.TaskEndAnnouncer(store, settings, bot)
    _ended(store)
    _poll(announcer)
    assert [c["chat_id"] for c in bot.sent] == [111]
    # A restarted announcer must not treat the pending task as one that
    # ended before the bot started.
    second_bot = FlakyBot(fail_for={222})
    restarted = tg.TaskEndAnnouncer(store, settings, second_bot)
    _poll(restarted)
    assert second_bot.sent == []  # 111 not repeated, 222 still failing
    second_bot.fail_for.clear()
    _poll(restarted)
    assert [c["chat_id"] for c in second_bot.sent] == [222]


def test_a_task_ended_before_the_first_start_is_still_not_announced(store, settings):
    _ended(store)
    bot = FlakyBot()
    announcer = tg.TaskEndAnnouncer(store, settings, bot)
    assert _poll(announcer) == 0
    assert bot.sent == []
