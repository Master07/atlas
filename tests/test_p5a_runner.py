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


def test_the_time_limit_stops_a_long_command(world):
    world.policy.auto_approve = ["shell_run"]
    store, runner, _ = build(world, Script(lambda g: [("shell_run", {"command": "sleep 30", "timeout": 60})]))
    t = store.start(store.propose("Sleeper", "sleep").id).id
    store.update(t, limits={"minutes": 0.02, "steps": 10, "spend_usd": 1.0})  # 1.2 seconds, below the bounds
    runner.start()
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
    world.policy.auto_approve = ["shell_run"]
    store, runner, _ = build(world, Script(lambda g: [("shell_run", {"command": "sleep 30", "timeout": 60})]))
    t = store.start(store.propose("Sleeper", "sleep").id).id
    runner.start()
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
