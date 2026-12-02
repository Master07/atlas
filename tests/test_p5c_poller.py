"""P5c section 3: one short end message per ended task, and the whole path."""
from __future__ import annotations

import asyncio
import time

import pytest

from atlas.config import Settings, TelegramConfig
from atlas.interfaces import telegram as tg
from atlas.tasks.store import TaskStore


SECRET = "sk-ABCDEFGHIJKLMNOP1234567890abcd"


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
        assert len(text) <= 4096
        self.sent.append({"chat_id": chat_id, "text": text, "markup": reply_markup})


def _poll(announcer):
    return asyncio.run(announcer.poll_once())


def _ended(store, title="Finished job", state="done", reason="", report=""):
    task = store.propose(title, "the goal text")
    store.update(task.id, state=state, reason=reason, report=report, ended=time.time())
    return store.get(task.id)


# --- the message ---------------------------------------------------------


def test_end_message_holds_title_state_and_reason_but_never_the_report(store):
    task = _ended(store, title="November spending", state="done",
                  reason="All done", report="REPORT BODY WITH DETAILS")
    text = tg.end_message(task)
    assert "November spending" in text
    assert "done" in text
    assert "All done" in text
    assert "open the cockpit to read the report" in text
    assert "REPORT BODY" not in text
    assert "the goal text" not in text


def test_end_message_cuts_the_title_and_the_reason(store):
    task = _ended(store, title="T", state="failed", reason="r" * 300)
    # A stored title is at most 80 already; a longer one is cut here too.
    from atlas.tasks.store import Task
    long_task = Task(id=task.id, title="x" * 120, goal="g", folders=[], limits=task.limits,
                     state="failed", reason="r" * 300)
    text = tg.end_message(long_task)
    assert "x" * 81 not in text
    assert "r" * 201 not in text


# --- rule 6: one message per ended task ----------------------------------


def test_poll_sends_one_message_to_each_allowed_user(store, settings):
    bot = FakeBot()
    announcer = tg.TaskEndAnnouncer(store, settings, bot)
    _ended(store)
    assert _poll(announcer) == 1
    assert {call["chat_id"] for call in bot.sent} == {111, 222}
    assert len(bot.sent) == 2
    # A second look sends nothing new.
    assert _poll(announcer) == 0
    assert len(bot.sent) == 2


def test_a_restarted_poller_does_not_announce_twice(store, settings):
    bot = FakeBot()
    announcer = tg.TaskEndAnnouncer(store, settings, bot)
    _ended(store)
    _poll(announcer)
    assert len(bot.sent) == 2
    second_bot = FakeBot()
    restarted = tg.TaskEndAnnouncer(store, settings, second_bot)
    assert _poll(restarted) == 0
    assert second_bot.sent == []


def test_a_task_that_ended_before_the_bot_started_is_not_announced(store, settings):
    _ended(store)
    bot = FakeBot()
    announcer = tg.TaskEndAnnouncer(store, settings, bot)
    assert _poll(announcer) == 0
    assert bot.sent == []


def test_discarded_and_cleared_tasks_are_not_announced(store, settings):
    bot = FakeBot()
    announcer = tg.TaskEndAnnouncer(store, settings, bot)
    gone = tg.propose_from_telegram(store, "discard me")
    tg.discard_from_telegram(store, gone.id)
    cleared = store.propose("Cleared", "goal")
    store.update(cleared.id, state="done", ended=time.time())
    store.clear(cleared.id)
    proposed = tg.propose_from_telegram(store, "still waiting")
    assert _poll(announcer) == 0
    assert bot.sent == []


@pytest.mark.parametrize("state", ["done", "stopped", "failed"])
def test_every_ending_is_announced(store, settings, state):
    bot = FakeBot()
    announcer = tg.TaskEndAnnouncer(store, settings, bot)
    _ended(store, state=state)
    _poll(announcer)
    assert len(bot.sent) == 2
    assert state in bot.sent[0]["text"]


# --- rule 7 through the poller ----------------------------------------------


def test_the_end_message_is_redacted_and_the_report_never_leaves(store, settings):
    from atlas.providers.errors import register_secret

    register_secret(SECRET)
    bot = FakeBot()
    announcer = tg.TaskEndAnnouncer(store, settings, bot)
    _ended(store, title=f"Job {SECRET}", state="failed",
           reason=f"it failed near {SECRET}", report=f"full report {SECRET} and more")
    _poll(announcer)
    assert bot.sent
    for call in bot.sent:
        assert SECRET not in call["text"]
        assert "full report" not in call["text"]


# --- the poller runs with the application -----------------------------------


def test_the_application_starts_and_stops_the_poller(settings, monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "dummy-token")
    app = tg.build_application(settings)
    assert app.post_init is not None
    assert app.post_shutdown is not None


def test_the_poller_runs_until_stopped(store, settings):
    bot = FakeBot()
    announcer = tg.TaskEndAnnouncer(store, settings, bot, interval=0.02)

    async def run_it():
        announcer.start()
        _ended(store, title="Later job")
        end = time.monotonic() + 10
        while not bot.sent and time.monotonic() < end:
            await asyncio.sleep(0.02)
        await announcer.stop()

    asyncio.run(run_it())
    assert len(bot.sent) == 2


# --- the whole path (Build_Learnings 1.13) ------------------------------------


class _Script:
    def __init__(self):
        self.model = "test-model"
        self.base_url = "https://api.example.test"

    def chat(self, messages, tools):
        from atlas.providers.base import LLMResponse, ToolCall

        done = sum(1 for m in messages if m["role"] == "tool")
        if done == 0:
            return LLMResponse(text="", tool_calls=[ToolCall("c0", "fs_write", {"path": "out.txt", "content": "made"})])
        goal = next(m["content"] for m in messages if m["role"] == "user")
        return LLMResponse(text=f"REPORT for: {goal.splitlines()[0]}")


class _FakeUser:
    def __init__(self, id):
        self.id = id


class _FakeChat:
    def __init__(self, id, type="private"):
        self.id = id
        self.type = type


class _FakeMessage:
    def __init__(self, text="", chat=None):
        self.text = text
        self.chat = chat
        self.replies = []

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append({"text": text, "markup": reply_markup})


class _FakeQuery:
    def __init__(self, data, message=None):
        self.data = data
        self.message = message
        self.answers = []

    async def answer(self, text=None, show_alert=False, **kwargs):
        self.answers.append({"text": text, "show_alert": show_alert})


class _FakeUpdate:
    def __init__(self, user_id, chat, message=None, query=None):
        self.effective_user = _FakeUser(user_id)
        self.effective_chat = chat
        self.effective_message = message
        self.message = message
        self.callback_query = query


class _FakeContext:
    def __init__(self, args=None, bot=None):
        self.args = args or []
        self.bot = bot or FakeBot()


def _until(check, seconds=15.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.02)
    return False


def test_the_whole_path_from_a_message_to_one_end_note(settings, store, monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "dummy-token")
    app = tg.build_application(settings)
    callbacks = {}
    buttons = None
    for handlers in app.handlers.values():
        for handler in handlers:
            for command in getattr(handler, "commands", set()):
                callbacks[command] = handler.callback
            if type(handler).__name__ == "CallbackQueryHandler":
                buttons = handler.callback
    chat = _FakeChat(111, "private")

    # 1. /task proposes, with buttons, and runs nothing.
    message = _FakeMessage("/task write a note", chat)
    asyncio.run(callbacks["task"](_FakeUpdate(111, chat, message), _FakeContext(["write", "a", "note"])))
    [task] = store.list()
    assert task.state == "proposed"

    # The poller is watching from now (as it would be while the bot runs).
    bot = FakeBot()
    announcer = tg.TaskEndAnnouncer(store, settings, bot)

    # 2. The Start button queues it.
    query = _FakeQuery(f"task:start:{task.id}", _FakeMessage("proposal", chat))
    asyncio.run(buttons(_FakeUpdate(111, chat, query.message, query), _FakeContext(bot=FakeBot())))
    assert store.get(task.id).state == "queued"

    # 3. A real runner with a scripted agent runs it to done.
    from atlas.agent import Agent
    from atlas.agent.prompts import build_system_prompt
    from atlas.agent.runner import AgentRunner
    from atlas.agent.session import SessionStore
    from atlas.approvals import ApprovalBroker
    from atlas.tasks.runner import TaskRunner
    from atlas.tools import all_tools

    sessions = SessionStore(settings.db_path)
    broker = ApprovalBroker(timeout=5, log_path=settings.state_dir / "approvals.log",
                            allow_mutations=("web",))

    def make_agent(scoped, sid):
        agent = Agent(_Script(), scoped, SessionStore(scoped.db_path), all_tools(),
                      echo=lambda _: None, confirm_fn=lambda _q: False, surface="web")
        agent.session_id = sid
        agent.messages = [{"role": "system", "content": build_system_prompt(scoped, agent.tools)}]
        return AgentRunner(agent)

    runner = TaskRunner(settings, store, broker=broker, make_agent=make_agent,
                        new_session=sessions.new, tick=0.02)
    runner.start()
    try:
        assert _until(lambda: store.get(task.id).state == "done")
    finally:
        runner.close()
    assert (settings.tasks_dir / task.id / "out.txt").read_text() == "made"

    # 4. Exactly one end message per person, and no report in it.
    assert _poll(announcer) == 1
    assert _poll(announcer) == 0
    assert len(bot.sent) == 2  # one per allowed user
    for call in bot.sent:
        assert "done" in call["text"]
        assert "REPORT for" not in call["text"]
        assert "open the cockpit to read the report" in call["text"]
