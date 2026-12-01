"""L1 section 2: while Atlas is suspended, nothing acts, in any surface."""
from __future__ import annotations

import pytest

from atlas.agent import Agent
from atlas.agent.runner import AgentRunner
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.lifecycle import suspension as sus
from atlas.providers.base import LLMResponse, ToolCall
from atlas.tools import all_tools


class Model:
    def __init__(self, calls=(), on_call=None):
        self.calls, self.chats, self.on_call = list(calls), 0, on_call

    def chat(self, messages, tools):
        self.chats += 1
        if self.on_call:
            self.on_call(self.chats)
        if self.calls:
            name, args = self.calls.pop(0)
            return LLMResponse(text="", tool_calls=[ToolCall(f"c{self.chats}", name, args)])
        return LLMResponse(text="done", tool_calls=[])


@pytest.fixture
def settings(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    return Settings(workspace=ws, state_dir=tmp_path / "state")


def agent(settings, model, **kw):
    return Agent(model, settings, SessionStore(settings.db_path), all_tools(), echo=lambda _: None,
                 confirm_fn=lambda _q: True, **kw)


def test_a_chat_run_is_refused_without_calling_the_model(settings):
    sus.suspend(settings, "holiday", by="cockpit")
    model = Model()
    a = agent(settings, model)
    reply = a.run("hello")
    assert model.chats == 0 and reply.startswith("Atlas is suspended (holiday)")
    assert [m["role"] for m in a.messages[1:]] == ["user", "assistant"]  # the conversation records it


def test_a_triggered_skill_is_refused(settings):
    sus.suspend(settings, "holiday", by="cockpit")
    model = Model()
    reply = agent(settings, model).run_triggered_skill("run my routine", "anything", {})
    assert model.chats == 0 and reply.startswith("Atlas is suspended")


def test_scheduled_jobs_and_the_heartbeat_are_refused(settings):
    from atlas.scheduler import run_heartbeat, run_job

    sus.suspend(settings, "holiday", by="cockpit")
    model = Model()
    runner = AgentRunner(agent(settings, model, interactive=False, surface="job"))
    assert run_job(runner, settings, "nightly", instruction="tidy up").startswith("Atlas is suspended")
    run_heartbeat(runner, settings)
    assert model.chats == 0


def test_a_run_already_going_stops_at_its_next_step(settings):
    notes = settings.workspace / "n.txt"
    model = Model(calls=[("fs_list", {"path": "."}), ("fs_write", {"path": str(notes), "content": "x"})],
                  on_call=lambda n: n == 1 and sus.suspend(settings, "pulled the plug", by="terminal"))
    reply = agent(settings, model).run("work")
    assert reply == "Stopped: " + sus.message(settings).rstrip(".") + "."
    assert not notes.exists() and model.chats == 1


def test_resuming_lets_runs_through_again(settings):
    sus.suspend(settings, "holiday", by="cockpit")
    sus.resume(settings, "back", by="cockpit")
    model = Model()
    assert agent(settings, model).run("hello") == "done" and model.chats == 1


def test_a_background_task_is_refused_while_suspended(settings):
    import time

    from atlas.agent.prompts import build_system_prompt
    from atlas.approvals import ApprovalBroker
    from atlas.tasks.runner import TaskRunner
    from atlas.tasks.store import TaskStore

    model = Model()

    def make_agent(scoped, sid):
        a = agent(scoped, model, surface="web")
        a.session_id = sid
        a.messages = [{"role": "system", "content": build_system_prompt(scoped, a.tools)}]
        return AgentRunner(a)

    store = TaskStore(settings)
    runner = TaskRunner(settings, store, broker=ApprovalBroker(timeout=5, log_path=settings.state_dir / "a.log"),
                        make_agent=make_agent, new_session=SessionStore(settings.db_path).new, tick=0.02)
    sus.suspend(settings, "holiday", by="cockpit")
    t = store.start(store.propose("T", "g").id).id
    runner.start()
    time.sleep(0.5)
    runner.close()
    assert model.chats == 0  # the queue doesn't start tasks while suspended
    assert store.get(t).state == "stopped" and store.get(t).reason == "Atlas was suspended"


def test_an_approval_given_after_a_suspension_doesnt_run_the_tool(settings):
    target = settings.workspace / "x.txt"

    def approve_after_suspending(_conf):
        sus.suspend(settings, "while you were deciding", by="terminal")
        return True  # the person clicks Allow anyway

    model = Model(calls=[("fs_write", {"path": str(target), "content": "x"})])
    a = agent(settings, model)
    a.confirm_detail_fn = approve_after_suspending
    a.run("write it")
    assert not target.exists()


def test_a_suspended_job_or_heartbeat_sends_and_logs_nothing(settings, monkeypatch):
    import atlas.scheduler as scheduler

    sent = []
    monkeypatch.setattr(scheduler, "deliver", lambda s, text: sent.append(text))
    settings.heartbeat.enabled = True
    sus.suspend(settings, "holiday", by="cockpit")
    runner = AgentRunner(agent(settings, Model(), interactive=False, surface="job"))
    scheduler.run_job(runner, settings, "nightly", instruction="tidy")
    scheduler.run_heartbeat(runner, settings)
    assert sent == [] and not (settings.state_dir / "jobs.log").exists()
    assert not (settings.state_dir / "heartbeat.log").exists()


def test_stop_pressed_while_an_approval_waited_wins_over_the_approval(settings):
    import threading as _t

    target = settings.workspace / "y.txt"
    a = agent(settings, Model(calls=[("fs_write", {"path": str(target), "content": "x"})]))
    a.stop_event = _t.Event()

    def stop_then_allow(_conf):
        a.stop_event.set()  # Stop and Allow arrive together
        return True

    a.confirm_detail_fn = stop_then_allow
    a.run("write it")
    assert not target.exists()


def test_a_learned_tools_operation_approved_after_a_suspension_doesnt_run(settings):
    import time as _time

    from atlas.skills import runner

    target = settings.workspace / "learned.txt"
    perms = {"write_paths": ["."], "read_paths": ["."], "hosts": [], "programs": []}

    def confirm_after_suspending(_preview):
        sus.suspend(settings, "mid-tool", by="terminal")
        return True

    out = runner._request({"op": "fs.write", "args": {"path": str(target), "content": "x"}}, perms, settings,
                          confirm_after_suspending, "s", "", _time.monotonic() + 30)
    assert out.startswith("STOPPED before this ran") and not target.exists()


def test_refusals_inside_learned_tools_count_towards_the_trigger(settings):
    import time as _time

    from atlas.lifecycle import triggers
    from atlas.skills import runner

    triggers.reset(settings)
    perms = {"write_paths": ["."], "read_paths": ["."], "hosts": [], "programs": []}
    for _ in range(5):
        runner._request({"op": "fs.write", "args": {"path": str(settings.workspace / "MEMORY.md"), "content": "x"}},
                        perms, settings, lambda _p: True, "s", "", _time.monotonic() + 30)
    assert sus.status(settings).trigger == "blocked"
