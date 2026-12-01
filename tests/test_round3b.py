"""Round 3b (third outside review): learned-tool clock, lock order, memory upkeep, approvals, races."""
from __future__ import annotations

import threading
import time

import pytest

from atlas import job_approvals
from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.lifecycle import suspension as sus
from atlas.lifecycle import triggers
from atlas.providers.base import LLMResponse
from atlas.tools import all_tools


@pytest.fixture
def settings(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    return Settings(workspace=ws, state_dir=tmp_path / "state")


# --- the learned tool's clock -----------------------------------------------------------------------------------
def test_a_slow_answer_doesnt_use_up_the_learned_tools_clock(settings):
    from atlas.skills import runner

    target = settings.workspace / "slow.txt"
    perms = {"write_paths": ["."], "read_paths": ["."], "hosts": [], "programs": []}

    def slow_yes(_preview):
        time.sleep(0.6)  # longer than the tool has left; all of it the person thinking
        return True

    out = runner._request({"op": "fs.write", "args": {"path": str(target), "content": "x"}}, perms, settings,
                          slow_yes, "s", "", time.monotonic() + 0.3)
    assert not out.startswith("ERROR") and target.read_text() == "x"


def test_the_clock_stops_while_paused_and_carries_on_after():
    from atlas.skills.runner import _Clock

    clock = _Clock(0.5)
    clock.pause()
    time.sleep(0.3)
    assert clock.left() > 0.4
    clock.resume()
    time.sleep(0.2)
    assert 0.1 < clock.left() < 0.4


# --- lock order ---------------------------------------------------------------------------------------------------
def test_trigger_b_doesnt_need_the_spend_lock(settings):
    # A resume holds the suspension lock and then takes the spend lock; trigger B must not hold the spend lock while
    # it waits for the suspension lock, or the two deadlock.
    done = threading.Event()
    with triggers._lock:
        thread = threading.Thread(target=lambda: (triggers.note_blocked(settings, "fs_write"), done.set()),
                                  daemon=True)
        thread.start()
        assert done.wait(5)


# --- memory upkeep -------------------------------------------------------------------------------------------------
class SuspendsWhileAnswering:
    model, base_url = "scripted", "http://127.0.0.1:11434"

    def __init__(self, settings):
        self.settings = settings

    def chat(self, messages, tools):
        sus.suspend(self.settings, "mid-call", by="terminal")
        return LLMResponse(text="# Memory\n- new")


def test_memory_upkeep_suspended_mid_call_writes_nothing(settings, monkeypatch):
    from atlas import memory_maintenance as mm

    monkeypatch.setattr(mm, "recent_notes", lambda ws, days: "a note")
    with pytest.raises(sus.Suspended):
        mm.distill(SuspendsWhileAnswering(settings), settings)


def test_memory_md_isnt_written_while_suspended(settings):
    from atlas import memory_maintenance as mm

    sus.suspend(settings, "stop", by="terminal")
    with pytest.raises(sus.Suspended):
        mm.save(settings, "# Memory\n")
    with pytest.raises(sus.Suspended):
        mm.propose_unattended(settings, "# Memory\n")
    assert not settings.memory_file.exists()


def test_memory_upkeep_and_triage_count_towards_the_budget(settings, monkeypatch):
    from atlas import memory_maintenance as mm
    from atlas.triage import triage

    seen = []
    monkeypatch.setattr(triggers, "check_budget", lambda s, c=None, r=None: seen.append(r) or False)
    monkeypatch.setattr(mm, "recent_notes", lambda ws, days: "a note")

    class Model:
        model, base_url = "scripted", "http://127.0.0.1:11434"

        def chat(self, messages, tools):
            return LLMResponse(text="# Memory\n- x")

    mm.distill(Model(), settings)
    triage(Model(), "report", settings=settings)
    assert len(seen) == 2


# --- approvals while suspended ---------------------------------------------------------------------------------------
def _job_request(settings):
    return job_approvals.request(settings, "shell_run", {"command": "true"}, "test", 60, "preview")


def test_the_cli_says_atlas_is_suspended_not_no_such_approval(settings, monkeypatch, capsys):
    import typer

    from atlas import cli

    approval_id = _job_request(settings)
    sus.suspend(settings, "stop", by="terminal")
    monkeypatch.setattr(cli, "load_settings", lambda: settings)
    with pytest.raises(typer.Exit):
        cli._resolve_job_approval(approval_id, "allow")
    out = capsys.readouterr().out
    assert "suspended" in out and "No pending approval" not in out and "memory" not in out


def test_the_cockpit_refuses_allowing_a_job_request_while_suspended(settings, monkeypatch):
    from fastapi.testclient import TestClient

    from atlas.interfaces.web import build_app

    approval_id = _job_request(settings)
    sus.suspend(settings, "stop", by="terminal")
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    client = TestClient(build_app(settings), base_url="http://127.0.0.1:8765")
    r = client.post(f"/api/approvals/{approval_id}", json={"decision": "allow"},
                    headers={"Authorization": "Bearer test-secret"})
    assert r.status_code == 423
    assert job_approvals.status(settings, approval_id) == job_approvals.PENDING


# --- scheduled jobs --------------------------------------------------------------------------------------------------
def test_a_job_asks_nothing_while_suspended(settings, monkeypatch):
    from atlas import scheduler
    from atlas.approvals import Confirmation

    sent = []
    monkeypatch.setattr(scheduler, "deliver", lambda s, text: sent.append(text))
    sus.suspend(settings, "stop", by="terminal")
    conf = Confirmation(tool="shell_run", question="Run it?", args={"command": "true"}, reason="test", preview="p")
    assert scheduler.job_confirm(settings, conf) is False
    assert sent == [] and job_approvals.list_pending(settings) == []


def test_a_job_suspended_and_resumed_mid_run_sends_nothing(settings, monkeypatch):
    from atlas import scheduler

    sent = []
    monkeypatch.setattr(scheduler, "deliver", lambda s, text: sent.append(text))

    from atlas.agent.runner import AgentRunner

    class SuspendsAndResumes:
        model, base_url = "scripted", "http://127.0.0.1:11434"

        def chat(self, messages, tools):
            sus.suspend(settings, "mid-job", by="terminal")
            sus.resume(settings, "ok", by="terminal")
            return LLMResponse(text="job done")

    runner = AgentRunner(Agent(SuspendsAndResumes(), settings, SessionStore(settings.db_path), all_tools(),
                               echo=lambda _: None, confirm_fn=lambda _q: True, interactive=False, surface="job"))
    scheduler.run_job(runner, settings, "nightly", instruction="tidy")
    assert sent == []


def test_waiting_ends_at_once_when_the_request_expired_elsewhere(settings):
    approval_id = _job_request(settings)

    def expire(records):
        for r in records:
            r["status"] = "expired"

    job_approvals._mutate(settings, expire)
    began = time.monotonic()
    assert job_approvals.wait(settings, approval_id, 5, poll=0.05) == "expired"
    assert time.monotonic() - began < 1


# --- races and reasons -----------------------------------------------------------------------------------------------
def test_a_quick_suspend_and_resume_says_atlas_was_suspended(settings):
    stop = threading.Event()

    class Fake:
        pass

    fake = Fake()
    fake.settings, fake.stop_event, fake._started_at, fake.stop_reason = settings, stop, 0.0, None
    sus._running.add(fake)
    try:
        sus.stop_running(settings, before=time.monotonic())
    finally:
        sus._running.discard(fake)
    assert stop.is_set() and fake.stop_reason == "Atlas was suspended"


def test_the_suspension_mark_is_set_before_the_record_is_written(settings, monkeypatch):
    seen = {}
    real = sus._write

    def spy(s, record):
        seen["mark"] = sus._seen.get(str(settings.state_dir.resolve()))
        real(s, record)

    monkeypatch.setattr(sus, "_write", spy)
    record = sus.suspend(settings, "stop", by="terminal")
    assert seen["mark"] == record.count


def test_a_task_suspended_between_dispatch_and_start_stops(tmp_path):
    from atlas.agent.prompts import build_system_prompt
    from atlas.agent.runner import AgentRunner
    from atlas.approvals import ApprovalBroker
    from atlas.tasks.runner import TaskRunner
    from atlas.tasks.store import TaskStore

    class Done:
        model, base_url = "scripted", "http://127.0.0.1:11434"

        def chat(self, messages, tools):
            return LLMResponse(text="REPORT")

    def build(settings, model):
        broker = ApprovalBroker(timeout=30, log_path=settings.state_dir / "a.log", allow_mutations=("web",))

        def make_agent(scoped, sid):
            a = Agent(model, scoped, SessionStore(scoped.db_path), all_tools(), echo=lambda _: None,
                      confirm_fn=lambda _q: False, surface="web")
            a.session_id = sid
            a.messages = [{"role": "system", "content": build_system_prompt(scoped, a.tools)}]
            return AgentRunner(a)

        store = TaskStore(settings)
        return store, TaskRunner(settings, store, broker=broker, make_agent=make_agent,
                                 new_session=SessionStore(settings.db_path).new, tick=0.02), broker

    ws = tmp_path / "ws"
    (ws / "notes").mkdir(parents=True)
    world = Settings(workspace=ws, state_dir=tmp_path / "state")
    store, runner, _broker = build(world, Done())
    t = store.start(store.propose("Late", "nothing").id).id
    count = sus.status(world).count
    sus.suspend(world, "quick", by="terminal")
    sus.resume(world, "ok", by="terminal")
    runner._stops[t] = threading.Event()
    runner._run(t, count)
    assert store.get(t).state == "stopped" and store.get(t).reason == "Atlas was suspended"


def test_a_proposed_tasks_echo_isnt_outside_text(settings):
    agent = Agent(object(), settings, SessionStore(settings.db_path), all_tools(), echo=lambda _: None,
                  confirm_fn=lambda _q: True)
    agent.messages = [{"role": "system", "content": "s"},
                      {"role": "tool", "tool_call_id": "c0", "name": "task_propose", "content": "Proposed: visit x.example"},
                      {"role": "tool", "tool_call_id": "c1", "name": "web_fetch", "content": "page text"}]
    agent._outside_text = ""
    outside = agent._conversation_outside()
    assert "page text" in outside and "x.example" not in outside
