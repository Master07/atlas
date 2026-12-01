"""P5a section 4: the task queue, limits, Stop, the approval wait without a slot, and reports."""
from __future__ import annotations

import threading
import time

import pytest

from atlas.agent import Agent
from atlas.agent.prompts import build_system_prompt
from atlas.agent.runner import AgentRunner
from atlas.agent.session import SessionStore
from atlas.approvals import ApprovalBroker
from atlas.config import ModelPrice, Settings
from atlas.providers.base import LLMResponse, ToolCall, Usage
from atlas.tasks.runner import NO_ANSWER, TaskRunner
from atlas.tasks.store import TaskStore
from atlas.tools import all_tools


class Script:
    """A scripted model: each conversation follows `plan(goal)`, a list of (tool, args) then a final reply."""

    def __init__(self, plan, pause=0.0, usage=None):
        self.plan, self.pause, self.usage, self.model = plan, pause, usage, "test-model"
        self.base_url = "https://api.example.test"

    def chat(self, messages, tools):
        time.sleep(self.pause)
        goal = next(m["content"] for m in messages if m["role"] == "user")
        done = sum(1 for m in messages if m["role"] == "tool")
        steps = self.plan(goal)
        if done < len(steps):
            name, args = steps[done]
            return LLMResponse(text="", tool_calls=[ToolCall(f"c{done}", name, args)], usage=self.usage)
        return LLMResponse(text=f"REPORT for: {goal.splitlines()[0]}", usage=self.usage)


@pytest.fixture
def world(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "notes").mkdir()
    settings = Settings(workspace=ws, state_dir=tmp_path / "state")
    settings.tasks.max_running = 2
    return settings


def build(settings, model, events=None):
    sessions = SessionStore(settings.db_path)
    broker = ApprovalBroker(timeout=5, log_path=settings.state_dir / "approvals.log", allow_mutations=("web",))

    def make_agent(scoped, sid):
        agent = Agent(model, scoped, SessionStore(scoped.db_path), all_tools(), echo=lambda _: None,
                      confirm_fn=lambda _q: False, surface="web")
        agent.session_id = sid
        agent.messages = [{"role": "system", "content": build_system_prompt(scoped, agent.tools)}]
        return AgentRunner(agent)

    store = TaskStore(settings)
    runner = TaskRunner(settings, store, broker=broker, make_agent=make_agent, new_session=sessions.new,
                        on_event=(lambda k, d, s: events.append((k, d))) if events is not None else None, tick=0.02)
    return store, runner, broker


def until(check, seconds=15.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.02)
    return False


def test_three_tasks_two_at_a_time_all_finish_with_reports(world):
    model = Script(lambda goal: [("fs_write", {"path": "out.txt", "content": "made"})], pause=0.3)
    store, runner, _ = build(world, model)
    peak = []
    ids = [store.start(store.propose(f"Task {i}", f"goal {i}").id).id for i in range(3)]
    runner.start()
    watcher = threading.Thread(target=lambda: [peak.append(len(runner.running())) or time.sleep(0.02)
                                               for _ in range(150)])
    watcher.start()
    assert until(lambda: all(store.get(i).state == "done" for i in ids))
    watcher.join()
    runner.close()
    assert max(peak) == 2
    for i in ids:
        t = store.get(i)
        assert t.report.startswith("REPORT for: Background task: Task") and t.steps == 1
        assert (world.tasks_dir / i / "out.txt").read_text() == "made"  # written in its own folder, unasked


def test_a_task_waiting_for_you_frees_its_slot(world):
    world.tasks.max_running = 1
    notes = str(world.workspace / "notes" / "n.md")

    def plan(goal):
        return [("fs_write", {"path": notes, "content": "x"})] if "Asker" in goal else []

    store, runner, broker = build(world, Script(plan))
    asker = store.start(store.propose("Asker", "write a note").id).id
    runner.start()
    assert until(lambda: store.get(asker).state == "waiting")
    other = store.start(store.propose("Other", "just report").id).id
    assert until(lambda: store.get(other).state == "done")  # ran while the asker waited
    [pending] = broker.list_pending()
    assert pending["task_title"] == "Asker" and pending["task_id"] == asker
    assert pending["reason"] == "this is outside the task's own folder" and "folder policy" not in pending["question"]
    broker.resolve(pending["id"], "allow")
    assert until(lambda: store.get(asker).state == "done")
    runner.close()


def test_no_answer_stops_the_task_and_nothing_is_approved(world, tmp_path):
    world.tasks.approval_wait = 0.4
    notes = world.workspace / "notes" / "n.md"
    store, runner, _ = build(world, Script(lambda g: [("fs_write", {"path": str(notes), "content": "x"})]))
    t = store.start(store.propose("Asker", "write a note").id).id
    runner.start()
    assert until(lambda: store.get(t).state == "stopped")
    runner.close()
    assert store.get(t).reason.startswith(NO_ANSWER) and not notes.exists()


def test_the_step_limit_stops_a_task_with_a_report_of_how_far_it_got(world):
    store, runner, _ = build(world, Script(lambda g: [("fs_list", {"path": "."})] * 50))
    t = store.start(store.propose("Looper", "list forever").id, limits={"steps": 3}).id
    runner.start()
    assert until(lambda: store.get(t).state == "stopped")
    runner.close()
    task = store.get(t)
    assert task.reason == "Step limit reached (3 steps)" and task.steps == 3
    assert task.report == "Stopped: Step limit reached (3 steps)."  # not "at your request"


def test_the_time_limit_stops_a_long_command(world):
    # A task's shell commands always ask (auto-approve doesn't apply in a task); the time limit pauses while it waits.
    store, runner, broker = build(world, Script(lambda g: [("shell_run", {"command": "sleep 30", "timeout": 60})]))
    t = store.start(store.propose("Sleeper", "sleep").id).id
    store.update(t, limits={"minutes": 0.02, "steps": 10, "spend_usd": 1.0})  # 1.2 seconds, below the bounds
    runner.start()
    assert until(lambda: broker.list_pending())
    broker.resolve(broker.list_pending()[0]["id"], "allow")
    began = time.monotonic()
    assert until(lambda: store.get(t).state == "stopped", 10)
    runner.close()
    assert time.monotonic() - began < 6 and store.get(t).reason.startswith("Time limit reached")


def test_the_spending_cap_stops_a_task(world):
    world.usage.prices = {"test-model": ModelPrice(input=1_000_000, cached_input=0, output=0)}  # $1 a token
    model = Script(lambda g: [("fs_list", {"path": "."})] * 20, usage=Usage(1, 0, 1))
    store, runner, _ = build(world, model)
    t = store.start(store.propose("Spender", "spend").id, limits={"spend_usd": 3}).id
    runner.start()
    assert until(lambda: store.get(t).state == "stopped")
    runner.close()
    task = store.get(t)
    assert task.reason == "Spending cap reached ($3)" and 3 <= task.cost_usd < 5


def test_stop_ends_a_running_command_within_two_seconds(world):
    store, runner, broker = build(world, Script(lambda g: [("shell_run", {"command": "sleep 30", "timeout": 60})]))
    t = store.start(store.propose("Sleeper", "sleep").id).id
    runner.start()
    assert until(lambda: broker.list_pending())  # a task's commands always ask
    broker.resolve(broker.list_pending()[0]["id"], "allow")
    assert until(lambda: store.get(t).last_step == "shell_run")
    time.sleep(0.3)
    began = time.monotonic()
    runner.stop(t)
    assert until(lambda: store.get(t).state == "stopped", 5)
    runner.close()
    assert time.monotonic() - began < 2 and store.get(t).reason == "Stopped by you"


def test_stopping_a_queued_task_never_starts_it(world):
    world.tasks.max_running = 1
    store, runner, _ = build(world, Script(lambda g: [], pause=0.5))
    first = store.start(store.propose("First", "g").id).id
    second = store.start(store.propose("Second", "g").id).id
    runner.start()
    assert until(lambda: store.get(first).state == "running")
    runner.stop(second)
    assert until(lambda: store.get(first).state == "done")
    time.sleep(0.2)
    runner.close()
    assert store.get(second).state == "stopped" and store.get(second).session_id is None


def test_a_resumed_task_continues_its_own_conversation(world):
    store, runner, _ = build(world, Script(lambda g: [("fs_list", {"path": "."})] * 50))
    t = store.start(store.propose("Looper", "list").id, limits={"steps": 2}).id
    runner.start()
    assert until(lambda: store.get(t).state == "stopped")
    session = store.get(t).session_id
    store.update(t, limits={"minutes": 30, "steps": 4, "spend_usd": 1.0})
    store.resume(t)
    assert until(lambda: store.get(t).state == "stopped" and store.get(t).steps == 4)
    runner.close()
    assert store.get(t).session_id == session


def test_task_requests_are_never_granted_for_the_session(world):
    from atlas.approvals import Confirmation, _grantable

    conf = Confirmation(tool="fs_write", question="Write?", args={"path": "/w/notes/n.md"})
    assert _grantable(conf)  # in a chat, a file write can be allowed for the conversation
    conf.task_id, conf.task_title = "abcabcabcabc", "T"
    assert not _grantable(conf)
    broker = ApprovalBroker(timeout=5, log_path=world.state_dir / "a.log", allow_mutations=("web",))
    result = []
    threading.Thread(target=lambda: result.append(broker.decide("web", conf, timeout=5))).start()
    assert until(lambda: broker.list_pending())
    pending = broker.list_pending()[0]
    assert pending["grantable"] is False
    with pytest.raises(ValueError):
        broker.resolve(pending["id"], "session")
    broker.resolve(pending["id"], "allow")
    assert until(lambda: result == [True])


def test_an_answer_after_the_chat_timeout_still_counts_for_a_task(world):
    from atlas.approvals import Confirmation

    broker = ApprovalBroker(timeout=0.2, log_path=world.state_dir / "a.log", allow_mutations=("web",))
    conf = Confirmation(tool="fs_write", question="Write?", args={"path": "/w/n.md"}, task_id="abcabcabcabc")
    result = []
    threading.Thread(target=lambda: result.append(broker.decide("web", conf, timeout=5))).start()
    assert until(lambda: broker.list_pending())
    time.sleep(0.5)  # past the chat's wait, well within the task's
    assert broker.resolve(broker.list_pending()[0]["id"], "allow")
    assert until(lambda: result == [True])


def test_a_task_stopped_just_before_its_thread_claims_it_never_runs(world):
    model = Script(lambda g: [("fs_write", {"path": "x.txt", "content": "ran"})])
    store, runner, _ = build(world, model)
    t = store.start(store.propose("Racer", "g").id).id
    runner._stops[t] = threading.Event()  # the dispatcher made its thread; it hasn't claimed the task yet
    runner.stop(t)
    runner._run_task(t, runner._stops[t])
    assert store.get(t).state == "stopped" and store.get(t).session_id is None
    assert not (world.tasks_dir / t / "x.txt").exists()


def test_a_model_with_no_price_doesnt_stop_the_task_but_says_the_cost_is_incomplete(world):
    model = Script(lambda g: [("fs_list", {"path": "."})], usage=Usage(1000, 0, 1000))
    model.model = "unpriced-model"
    store, runner, _ = build(world, model)
    t = store.start(store.propose("Unpriced", "g").id, limits={"spend_usd": 0}).id
    runner.start()
    assert until(lambda: store.get(t).state == "done")
    runner.close()
    assert store.get(t).cost_complete is False and store.get(t).cost_usd == 0


def test_auto_approved_file_writes_still_ask_outside_a_task_folder(world):
    from atlas.safety.policy import decide
    from atlas.tasks.scope import task_settings
    from atlas.tools import get_tool

    world.policy.auto_approve = ["fs_write"]
    scoped = task_settings(world, [str(world.tasks_dir / "abcabcabcabc")])
    outside = {"path": str(world.workspace / "notes" / "n.md"), "content": "x"}
    assert decide(get_tool("fs_write"), outside, world)[0] == "allow"  # a chat, with auto_approve
    assert decide(get_tool("fs_write"), outside, scoped)[0] == "ask"  # a task asks anyway


def test_the_task_step_limit_governs_not_the_chat_turn_limit(world):
    world.max_turns = 3  # a chat would stop after 3 model turns
    store, runner, _ = build(world, Script(lambda g: [("fs_list", {"path": "."})] * 6))
    t = store.start(store.propose("Long", "list six times").id, limits={"steps": 10}).id
    runner.start()
    assert until(lambda: store.get(t).state in ("done", "stopped", "failed"))
    runner.close()
    task = store.get(t)
    assert task.state == "done" and task.steps == 6 and task.report.startswith("REPORT")


def test_a_model_error_fails_the_task_with_a_plain_reason(world):
    from atlas.providers.errors import ModelError

    class Broken:
        model, base_url = "test-model", "https://api.example.test"

        def chat(self, messages, tools):
            raise ModelError("rate_limit", "The model provider refused the request (rate limited).")

    store, runner, _ = build(world, Broken())
    t = store.start(store.propose("Doomed", "g").id).id
    runner.start()
    assert until(lambda: store.get(t).state == "failed")
    runner.close()
    assert "rate limited" in store.get(t).reason and store.get(t).report == ""


def test_a_task_prompt_and_tool_list_mention_only_what_it_can_use(world):
    seen = {}

    class Spy(Script):
        def chat(self, messages, tools):
            seen["system"] = messages[0]["content"]
            seen["tools"] = [t.name for t in tools]
            return LLMResponse(text="REPORT done")

    store, runner, _ = build(world, Spy(lambda g: []))
    t = store.start(store.propose("Spy", "g").id).id
    runner.start()
    assert until(lambda: store.get(t).state == "done")
    runner.close()
    for name in ("task_propose", "skill_use", "skill_propose", "skill_forget", "tool_propose"):
        assert name not in seen["tools"] and name not in seen["system"], name
    assert "fs_write" in seen["tools"] and "fs_write" in seen["system"]


def test_the_queue_runs_in_the_order_you_pressed_start(world):
    world.tasks.max_running = 1
    order = []

    class Recorder(Script):
        def chat(self, messages, tools):
            goal = next(m["content"] for m in messages if m["role"] == "user")
            title = goal.splitlines()[0]
            if title not in order:
                order.append(title)
            return super().chat(messages, tools)

    store, runner, _ = build(world, Recorder(lambda g: [], pause=0.2))
    a = store.propose("Older", "g")
    b = store.propose("Newer", "g")
    store.start(b.id)
    time.sleep(0.01)
    store.start(a.id)
    runner.start()
    assert until(lambda: all(store.get(i).state == "done" for i in (a.id, b.id)))
    runner.close()
    assert order == ["Background task: Newer", "Background task: Older"]


def test_an_expired_request_stops_its_task_without_waiting_for_a_place(world):
    world.tasks.max_running = 1
    world.tasks.approval_wait = 0.4
    notes = str(world.workspace / "notes" / "n.md")

    def plan(goal):
        if "Asker" in goal:
            return [("fs_write", {"path": notes, "content": "x"})]
        return [("shell_run", {"command": "sleep 5", "timeout": 30})]

    store, runner, broker = build(world, Script(plan))
    asker = store.start(store.propose("Asker", "write").id).id
    runner.start()
    assert until(lambda: store.get(asker).state == "waiting")
    busy = store.start(store.propose("Busy", "sleep").id).id
    # Busy's command asks too (a task's commands always do); allow it, so Busy holds the only running place.
    assert until(lambda: any(p["task_title"] == "Busy" for p in broker.list_pending()))
    broker.resolve(next(p for p in broker.list_pending() if p["task_title"] == "Busy")["id"], "allow")
    assert until(lambda: store.get(busy).state == "running" and store.get(busy).last_step == "shell_run")
    assert until(lambda: store.get(asker).state == "stopped", 3)  # while Busy still holds the only place
    runner.close()
