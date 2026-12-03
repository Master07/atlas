"""Fix 7: /task with a multi-line goal keeps its line breaks.

The goal is taken from the message text after the command, not from the
split arguments (which join the lines with spaces), so the title is the
goal's first line.
"""
from __future__ import annotations

import asyncio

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


class FakeUser:
    def __init__(self, id):
        self.id = id


class FakeChat:
    def __init__(self, id, type="private"):
        self.id = id
        self.type = type


class FakeMessage:
    def __init__(self, text="", chat=None):
        self.text = text
        self.chat = chat
        self.replies = []

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append({"text": text, "markup": reply_markup})


class FakeUpdate:
    def __init__(self, user_id, chat, message=None, query=None):
        self.effective_user = FakeUser(user_id) if user_id is not None else None
        self.effective_chat = chat
        self.effective_message = message
        self.message = message
        self.callback_query = query


class FakeContext:
    def __init__(self, args=None, bot=None):
        self.args = args or []
        self.bot = bot


def _get_callback(app, command):
    for handlers in app.handlers.values():
        for handler in handlers:
            if command in getattr(handler, "commands", set()):
                return handler.callback
    raise AssertionError(f"no handler for /{command}")


@pytest.fixture
def app(settings, monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "dummy-token")
    return tg.build_application(settings)


def test_task_command_with_a_multiline_goal_keeps_the_line_break(app, store, settings):
    chat = FakeChat(111, "private")
    message = FakeMessage("/task first line\nsecond line", chat)
    update = FakeUpdate(111, chat, message)
    # The chat library splits the arguments on whitespace, losing the break.
    asyncio.run(_get_callback(app, "task")(update, FakeContext(["first", "line", "second", "line"])))
    tasks = store.list()
    assert len(tasks) == 1
    assert tasks[0].goal == "first line\nsecond line"
    assert tasks[0].title == "first line"
    assert tasks[0].state == "proposed"


def test_task_command_with_a_single_line_goal_still_works(app, store):
    chat = FakeChat(111, "private")
    message = FakeMessage("/task tidy the folder", chat)
    update = FakeUpdate(111, chat, message)
    asyncio.run(_get_callback(app, "task")(update, FakeContext(["tidy", "the", "folder"])))
    tasks = store.list()
    assert len(tasks) == 1
    assert tasks[0].goal == "tidy the folder"
    assert tasks[0].title == "tidy the folder"
