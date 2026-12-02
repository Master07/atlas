"""P5c section 2: the paired chat, /tasks, /task with its buttons, and /stop."""
from __future__ import annotations

import asyncio
import time

import pytest

from atlas.config import Settings, TelegramConfig
from atlas.interfaces import telegram as tg
from atlas.tasks.store import Task, TaskStore


SECRET = "sk-ABCDEFGHIJKLMNOP1234567890abcd"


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


# --- fakes (the existing stand-ins in tests/test_telegram.py, extended) ---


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


class FakeBot:
    def __init__(self):
        self.sent = []

    async def send_message(self, chat_id, text, reply_markup=None, **kwargs):
        self.sent.append({"chat_id": chat_id, "text": text, "markup": reply_markup})


class FakeQuery:
    def __init__(self, data, message=None):
        self.data = data
        self.message = message
        self.answers = []

    async def answer(self, text=None, show_alert=False, **kwargs):
        self.answers.append({"text": text, "show_alert": show_alert})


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
        self.bot = bot or FakeBot()


def _command_update(user_id, chat_type, text=""):
    chat = FakeChat(user_id if chat_type == "private" else -999, chat_type)
    if chat_type != "private":
        chat.id = -999
    message = FakeMessage(text, chat)
    return FakeUpdate(user_id, chat, message), message


def _get_callback(app, command):
    for handlers in app.handlers.values():
        for handler in handlers:
            if command in getattr(handler, "commands", set()):
                return handler.callback
    raise AssertionError(f"no handler for /{command}")


def _get_button_callback(app):
    for handlers in app.handlers.values():
        for handler in handlers:
            if type(handler).__name__ == "CallbackQueryHandler":
                return handler.callback
    raise AssertionError("no callback handler")


@pytest.fixture
def app(settings, monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "dummy-token")
    return tg.build_application(settings)


def _run(coro):
    return asyncio.run(coro)


# --- rule 1: only the paired chat ----------------------------------------


def test_paired_chat_is_private_and_the_users_own(settings):
    assert tg.is_paired_chat(FakeChat(111, "private"), 111, settings)
    assert not tg.is_paired_chat(FakeChat(-999, "group"), 111, settings)
    assert not tg.is_paired_chat(FakeChat(111, "private"), 999, settings)
    assert not tg.is_paired_chat(FakeChat(222, "private"), 111, settings)
    assert not tg.is_paired_chat(FakeChat(-1, "channel"), 111, settings)
    assert not tg.is_paired_chat(None, 111, settings)


@pytest.mark.parametrize("command,args", [("tasks", []), ("task", ["do", "a", "thing"]), ("stop", ["abcd"])])
def test_task_commands_from_a_stranger_send_no_task_text(app, store, command, args):
    task = store.propose("HiddenTitle", "a secret goal")
    update, message = _command_update(999, "private", f"/{command}")
    _run(_get_callback(app, command)(update, FakeContext(args)))
    sent = " ".join(r["text"] for r in message.replies)
    assert "HiddenTitle" not in sent
    assert "Not authorized" in sent
    assert store.get(task.id).state == "proposed"
    assert len(store.list()) == 1  # /task from a stranger created nothing


@pytest.mark.parametrize("command,args", [("tasks", []), ("task", ["do", "a", "thing"]), ("stop", ["abcd"])])
def test_task_commands_in_a_group_reply_use_your_private_chat(app, store, command, args):
    task = store.propose("HiddenTitle", "a secret goal")
    update, message = _command_update(111, "group", f"/{command}")
    _run(_get_callback(app, command)(update, FakeContext(args)))
    sent = " ".join(r["text"] for r in message.replies)
    assert sent == "Use this in your private chat with Atlas"
    assert "HiddenTitle" not in sent
    assert store.get(task.id).state == "proposed"
    assert len(store.list()) == 1


@pytest.mark.parametrize("user_id,chat_type", [(999, "private"), (111, "group")])
def test_task_buttons_outside_the_paired_chat_do_nothing(app, store, user_id, chat_type):
    task = tg.propose_from_telegram(store, "do the thing")
    chat = FakeChat(user_id if chat_type == "private" else -999, chat_type)
    query = FakeQuery(f"task:start:{task.id}", FakeMessage("proposal", chat))
    update = FakeUpdate(user_id, chat, query.message, query)
    bot = FakeBot()
    _run(_get_button_callback(app)(update, FakeContext(bot=bot)))
    assert store.get(task.id).state == "proposed"
    assert bot.sent == []
    assert query.answers and query.answers[0]["text"] in (
        "Not authorized.", "Use this in your private chat with Atlas")


# --- rule 2: /task only proposes ------------------------------------------


def test_task_proposes_with_defaults_and_a_telegram_mark(store):
    goal = "Tidy my Downloads folder\nSort by type and report back"
    task = tg.propose_from_telegram(store, goal)
    assert task.state == "proposed"
    assert task.title == "Tidy my Downloads folder"
    assert task.goal == goal
    assert task.limits == {"minutes": 30.0, "steps": 60, "spend_usd": 1.0}
    assert task.folders == []
    assert task.outside is False
    assert task.extra.get("from_telegram") is True


def test_task_title_is_the_first_line_cut_to_the_limit(store):
    task = tg.propose_from_telegram(store, "x" * 120 + "\nthe rest")
    assert len(task.title) == 80
    assert task.state == "proposed"


def test_task_empty_and_overlong_goals_get_a_plain_error(store):
    with pytest.raises(Exception) as empty:
        tg.propose_from_telegram(store, "   ")
    assert "what" in str(empty.value).lower() or "say" in str(empty.value).lower()
    with pytest.raises(Exception) as long_:
        tg.propose_from_telegram(store, "y" * 4001)
    assert "too long" in str(long_.value).lower()
    assert store.list() == []


def test_task_command_creates_one_proposed_task_with_buttons(app, store):
    update, message = _command_update(111, "private", "/task tidy the folder")
    _run(_get_callback(app, "task")(update, FakeContext(["tidy", "the", "folder"])))
    tasks = store.list()
    assert len(tasks) == 1 and tasks[0].state == "proposed"
    assert tasks[0].extra.get("from_telegram") is True
    reply = message.replies[0]
    assert tasks[0].title in reply["text"]
    labels = [b.text for row in reply["markup"].inline_keyboard for b in row]
    assert labels == ["Start", "Discard"]
    data = [b.callback_data for row in reply["markup"].inline_keyboard for b in row]
    assert data == [f"task:start:{tasks[0].id}", f"task:discard:{tasks[0].id}"]


def test_a_proposal_starts_nothing_by_itself(app, store, settings):
    task = tg.propose_from_telegram(store, "do the thing")
    from atlas.approvals import ApprovalBroker
    from atlas.tasks.runner import TaskRunner
    broker = ApprovalBroker(timeout=5, log_path=settings.state_dir / "approvals.log",
                            allow_mutations=("web",))
    runner = TaskRunner(settings, store, broker=broker,
                        make_agent=lambda scoped, sid: None, new_session=lambda: "s1", tick=0.02)
    runner._start_queued()
    assert store.get(task.id).state == "proposed"


# --- rule 3: Start goes through the same checks as the Tasks screen -------


def test_start_from_telegram_queues_with_no_changes(store, settings):
    task = tg.propose_from_telegram(store, "do the thing")
    reply = tg.start_from_telegram(store, settings, task.id)
    started = store.get(task.id)
    assert started.state == "queued"
    assert started.folders == [] and started.limits == {"minutes": 30.0, "steps": 60, "spend_usd": 1.0}
    assert "cockpit is open" in reply


def test_start_refuses_while_suspended(store, settings):
    from atlas.lifecycle import suspension
    task = tg.propose_from_telegram(store, "do the thing")
    suspension.suspend(settings, "a test pause", by="cockpit")
    reply = tg.start_from_telegram(store, settings, task.id)
    assert reply == suspension.message(settings)
    assert store.get(task.id).state == "proposed"


def test_start_refuses_a_task_that_is_not_proposed(store, settings):
    task = tg.propose_from_telegram(store, "do the thing")
    tg.start_from_telegram(store, settings, task.id)
    reply = tg.start_from_telegram(store, settings, task.id)
    assert store.get(task.id).state == "queued"
    assert "start" in reply.lower()  # a refusal, and it started only once


def test_start_refuses_a_task_not_proposed_from_telegram(store, settings):
    task = store.propose("From the model", "a goal", folders=["notes"])
    assert task.folders  # it carries an extra folder
    reply = tg.start_from_telegram(store, settings, task.id)
    assert "cockpit" in reply.lower()
    assert store.get(task.id).state == "proposed"
    assert store.get(task.id).folders == task.folders


@pytest.mark.parametrize("bad", ["", "xyz", "ABCDEF123456", "a" * 11, "a" * 13, "task:start:abcd"])
def test_start_refuses_a_malformed_id(store, settings, bad):
    task = tg.propose_from_telegram(store, "do the thing")
    reply = tg.start_from_telegram(store, settings, bad)
    assert reply
    assert store.get(task.id).state == "proposed"


def test_pressing_start_twice_starts_it_once(app, store, settings):
    task = tg.propose_from_telegram(store, "do the thing")
    chat = FakeChat(111, "private")
    for _ in range(2):
        query = FakeQuery(f"task:start:{task.id}", FakeMessage("proposal", chat))
        update = FakeUpdate(111, chat, query.message, query)
        _run(_get_button_callback(app)(update, FakeContext(bot=FakeBot())))
    assert store.get(task.id).state == "queued"
    assert len(store.list()) == 1


def test_malformed_callback_data_is_ignored(app, store):
    task = tg.propose_from_telegram(store, "do the thing")
    chat = FakeChat(111, "private")
    for data in ["task:start:not-an-id", "task:start", "task:fly:" + task.id, "task:start:" + task.id + ":x", ""]:
        query = FakeQuery(data, FakeMessage("proposal", chat))
        update = FakeUpdate(111, chat, query.message, query)
        bot = FakeBot()
        _run(_get_button_callback(app)(update, FakeContext(bot=bot)))
        assert bot.sent == []
    assert store.get(task.id).state == "proposed"


# --- rule 4: Discard -------------------------------------------------------


def test_discard_works_on_a_proposed_task(store):
    task = tg.propose_from_telegram(store, "do the thing")
    reply = tg.discard_from_telegram(store, task.id)
    assert store.get(task.id).state == "discarded"
    assert task.id not in {t.id for t in store.list()}
    assert "Discard" in reply


def test_discard_refuses_a_task_that_is_not_proposed(store, settings):
    task = tg.propose_from_telegram(store, "do the thing")
    tg.start_from_telegram(store, settings, task.id)
    reply = tg.discard_from_telegram(store, task.id)
    assert store.get(task.id).state == "queued"
    assert reply


# --- rule 5, Telegram side -------------------------------------------------


def test_stop_a_queued_task_stops_it_at_once(store, settings):
    task = tg.propose_from_telegram(store, "do the thing")
    tg.start_from_telegram(store, settings, task.id)
    reply = tg.stop_from_telegram(store, task.id)
    # Telegram only records the request; the runner stops it on its next pass.
    assert store.get(task.id).state == "queued"
    assert store.pending_stop_requests() == [task.id]
    assert "Stopping" in reply


@pytest.mark.parametrize("state", ["running", "waiting"])
def test_stop_a_busy_task_writes_a_request(store, state):
    task = store.propose("Busy", "goal")
    store.update(task.id, state=state)
    reply = tg.stop_from_telegram(store, task.id)
    assert store.get(task.id).state == state  # the runner ends it, not this write
    assert store.pending_stop_requests() == [task.id]
    assert reply


def test_stop_accepts_a_unique_prefix_of_four(store, settings):
    task = tg.propose_from_telegram(store, "do the thing")
    tg.start_from_telegram(store, settings, task.id)
    tg.stop_from_telegram(store, task.id[:4])
    assert store.pending_stop_requests() == [task.id]
    assert store.get(task.id).state == "queued"


def test_stop_ambiguous_and_unknown_prefixes_say_so(store):
    for tid, title in [("abcd00000001", "One"), ("abcd00000002", "Two")]:
        store._save(Task(id=tid, title=title, goal="g", folders=[], limits={"minutes": 30.0, "steps": 60, "spend_usd": 1.0},
                         state="queued", created=time.time()))
    assert "more than one" in tg.stop_from_telegram(store, "abcd").lower()
    assert store.get("abcd00000001").state == "queued"
    assert "no task" in tg.stop_from_telegram(store, "eeee").lower()
    assert "at least" in tg.stop_from_telegram(store, "abc").lower() or "4" in tg.stop_from_telegram(store, "abc")
    assert "doesn't look right" in tg.stop_from_telegram(store, "zzzz").lower() or "no task" in tg.stop_from_telegram(store, "zzzz").lower()


def test_stop_an_ended_task_leaves_it_alone(store):
    task = store.propose("Done", "goal")
    store.update(task.id, state="done", ended=time.time())
    reply = tg.stop_from_telegram(store, task.id)
    assert store.get(task.id).state == "done"
    assert store.pending_stop_requests() == []
    assert reply


# --- rules 7 and 8: what leaves, and how it reads --------------------------


def test_tasks_list_is_newest_first_at_most_twenty(store):
    ids = []
    for i in range(25):
        task = store.propose(f"Task {i:02d}", "goal")
        store.update(task.id, created=1000.0 + i)
        ids.append(task.id)
    text = tg.tasks_text(store)
    lines = [line for line in text.splitlines() if line.strip()]
    listed = [line.split(" ")[0] for line in lines]
    assert len(listed) == 20
    assert listed[0] == ids[-1]  # newest first


def test_tasks_list_names_states_plainly(store):
    running = store.propose("Running one", "goal")
    store.update(running.id, state="running", last_step="reading a file")
    waiting = store.propose("Waiting one", "goal")
    store.update(waiting.id, state="waiting")
    queued = store.propose("Queued one", "goal")
    store.update(queued.id, state="queued")
    text = tg.tasks_text(store)
    assert "waiting for you" in text
    assert "reading a file" in text  # the last step for a running task
    assert "it will run when the cockpit is open" in text.lower()
    assert "extra" not in text and "{" not in text


def test_tasks_list_sends_model_proposals_to_the_cockpit(store):
    model_task = store.propose("From the model", "a goal")
    mine = tg.propose_from_telegram(store, "my own goal")
    text = tg.tasks_text(store)
    model_line = next(line for line in text.splitlines() if model_task.id in line)
    assert "start it from the cockpit" in model_line.lower()


def test_tasks_command_redacts_a_secret_in_a_title(app, store, monkeypatch):
    from atlas.providers.errors import register_secret

    register_secret(SECRET)
    store.propose(f"Job {SECRET}", "goal")
    update, message = _command_update(111, "private", "/tasks")
    _run(_get_callback(app, "tasks")(update, FakeContext([])))
    sent = message.replies[0]["text"]
    assert SECRET not in sent
    assert "Job" in sent


def test_tasks_list_hides_cleared_and_discarded(store):
    cleared = store.propose("Cleared one", "goal")
    store.update(cleared.id, state="done", ended=time.time())
    store.clear(cleared.id)
    gone = tg.propose_from_telegram(store, "discard me")
    tg.discard_from_telegram(store, gone.id)
    text = tg.tasks_text(store)
    assert "Cleared one" not in text and "discard me" not in text


def test_start_help_lists_the_task_commands(app):
    update, message = _command_update(111, "private", "/start")
    _run(_get_callback(app, "start")(update, FakeContext([])))
    sent = message.replies[0]["text"]
    assert "/tasks" in sent and "/task" in sent and "/stop" in sent
