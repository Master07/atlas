"""Fix 4+6: redact the whole title and reason first, then cut.

A registered secret crossing each cut-off must leave no fragment.
The redaction guard tests each cross exactly one boundary, so removing
either masking step makes a test fail.
"""
from __future__ import annotations

import asyncio
import time

import pytest

from atlas.config import Settings, TelegramConfig
from atlas.interfaces import telegram as tg
from atlas.providers.errors import register_secret
from atlas.tasks.store import Task, TaskStore

SECRET = "sk-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd"


@pytest.fixture
def settings(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "notes").mkdir()
    return Settings(workspace=ws, state_dir=tmp_path / "state",
                    telegram=TelegramConfig(enabled=True, allow_users=[111, 222]))


@pytest.fixture
def store(settings):
    return TaskStore(settings)


def _task(title, reason="", state="done"):
    return Task(id="abcd00000001", title=title, goal="the goal", folders=[],
                limits={"minutes": 30.0, "steps": 60, "spend_usd": 1.0},
                state=state, reason=reason, ended=time.time())


def _no_fragment(text):
    assert SECRET not in text
    # No fragment of the secret that crossed the cut may appear either:
    # the opening of the secret is the part a cut would leave behind.
    assert SECRET[:12] not in text
    assert "sk-ABC" not in text
    assert "sk-" not in text


# --- Fix 4: end message ----------------------------------------------------

def test_end_message_title_secret_crossing_the_80_cut_leaves_no_fragment():
    register_secret(SECRET)
    # Secret starts at char 70, so cutting to 80 first would leave "sk-ABCDEFGH".
    task = _task("A" * 70 + SECRET)
    text = tg.end_message(task)
    _no_fragment(text)
    assert "A" * 70 in text


def test_end_message_reason_secret_crossing_the_200_cut_leaves_no_fragment():
    register_secret(SECRET)
    # Secret starts at char 190, so cutting to 200 first would leave a fragment.
    task = _task("Job", reason="x" * 190 + SECRET)
    text = tg.end_message(task)
    _no_fragment(text)


# --- Fix 4: /tasks and the proposal card ------------------------------------

def test_tasks_list_secret_crossing_the_cut_leaves_no_fragment(store):
    register_secret(SECRET)
    store._save(_task("C" * 70 + SECRET, state="proposed"))
    # tasks_text is the text that leaves through _send; check it on its own
    # so the redact-then-cut inside it is what is being tested.
    text = tg.tasks_text(store)
    _no_fragment(text)


def test_proposal_card_secret_crossing_the_cut_leaves_no_fragment(store, settings):
    register_secret(SECRET)
    task = _task("D" * 70 + SECRET, state="proposed")
    store._save(task)
    text = tg.proposal_text(store.get(task.id), settings)
    _no_fragment(text)


def test_proposed_title_secret_crossing_the_title_cut_leaves_no_fragment(store):
    register_secret(SECRET)
    goal = "E" * 70 + SECRET + "\nsecond line"
    task = tg.propose_from_telegram(store, goal)
    # What was stored, and what the later surfaces show, holds no fragment.
    _no_fragment(task.title)
    _no_fragment(tg.tasks_text(store))
    _no_fragment(tg.proposal_text(task, store.settings))


# --- Fix 6: each guard crosses exactly one boundary ---------------------------

def test_end_message_redacts_on_its_own_without_the_send_helper():
    register_secret(SECRET)
    task = _task(f"Job {SECRET}", reason=f"failed near {SECRET}", state="failed")
    # Only end_message's masking is crossed here (no _send).
    text = tg.end_message(task)
    assert SECRET not in text
    assert "Job" in text


class _FakeMessage:
    def __init__(self):
        self.replies = []

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append(text)


class _FakeBot:
    def __init__(self):
        self.sent = []

    async def send_message(self, chat_id, text, reply_markup=None, **kwargs):
        self.sent.append({"chat_id": chat_id, "text": text})


def test_send_helper_redacts_on_its_own_without_end_message():
    register_secret(SECRET)
    bot = _FakeBot()
    # Raw text that has not been through end_message: only _send's masking
    # is crossed here.
    asyncio.run(tg._send(bot, f"plain note {SECRET} end", chat_id=111))
    assert bot.sent
    assert SECRET not in bot.sent[0]["text"]
    assert "plain note" in bot.sent[0]["text"]


def test_send_helper_redacts_a_reply_on_its_own():
    register_secret(SECRET)
    message = _FakeMessage()
    asyncio.run(tg._send(message, f"reply {SECRET}"))
    assert message.replies
    assert SECRET not in message.replies[0]
