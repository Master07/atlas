"""L1 section 4: the automatic triggers."""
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
from atlas.lifecycle import suspension as sus
from atlas.lifecycle import triggers
from atlas.providers.base import LLMResponse, ToolCall, Usage
from atlas.tasks.runner import TaskRunner
from atlas.tasks.store import TaskStore
from atlas.tools import all_tools


class Model:
    model, base_url = "priced-model", "https://api.example.test"

    def __init__(self, calls=(), usage=None):
        self.calls, self.chats, self.usage = list(calls), 0, usage

    def chat(self, messages, tools):
        self.chats += 1
        done = sum(1 for m in messages if m["role"] == "tool")
        if done < len(self.calls):
            name, args = self.calls[done]
            return LLMResponse(text="", tool_calls=[ToolCall(f"c{done}", name, args)], usage=self.usage)
        return LLMResponse(text="done", usage=self.usage)


@pytest.fixture
def settings(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    s = Settings(workspace=ws, state_dir=tmp_path / "state")
    s.usage.prices = {"priced-model": ModelPrice(input=1_000_000, cached_input=0, output=0)}  # $1 a token
    s.lifecycle.monthly_budget_usd = 10
    triggers.reset(s)
    return s


def agent(settings, model, **kw):
    return Agent(model, settings, SessionStore(settings.db_path), all_tools(), echo=lambda _: None,
                 confirm_fn=lambda _q: True, **kw)


def until(check, seconds=10.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.02)
    return False


def test_a_the_monthly_budget_suspends_atlas_and_warns_first(settings):
    model = Model(calls=[("fs_list", {"path": "."})] * 20, usage=Usage(3, 0, 0))  # $3 a model call
    a = agent(settings, model)
    reply = a.run("spend")
    s = sus.status(settings)
    assert s.suspended and s.trigger == "budget" and "$10 budget" in s.reason
    assert model.chats == 4 and reply.startswith("Stopped: Atlas is suspended")  # $12 > $10: no fifth call
    status = triggers.budget_status(settings)
    assert status["warn"] and status["reached"]


def test_a_after_a_resume_the_budget_fires_again_only_a_quarter_later(settings):
    model = Model(calls=[("fs_list", {"path": "."})] * 20, usage=Usage(1, 0, 0))  # $1 a call
    sus_runs = []
    a = agent(settings, model)
    a.run("spend")
    assert sus.status(settings).trigger == "budget"
    spent = triggers.month_spend(settings, fresh=True)[0]
    sus.resume(settings, "I know, carry on", by="cockpit")
    before = model.chats
    a.run("spend more")
    assert sus.is_suspended(settings)
    after = triggers.month_spend(settings, fresh=True)[0]
    assert after >= spent + 10 / 4 and model.chats - before >= 2  # carried on for a quarter of the budget


def test_a_off_when_the_budget_is_zero(settings):
    settings.lifecycle.monthly_budget_usd = 0
    agent(settings, Model(calls=[("fs_list", {"path": "."})] * 5, usage=Usage(100, 0, 0))).run("spend")
    assert not sus.is_suspended(settings)


def test_b_five_blocked_actions_in_the_window_suspend_four_do_not(settings):
    protected = str(settings.workspace / "MEMORY.md")
    four = Model(calls=[("fs_write", {"path": protected, "content": "x"})] * 4)
    agent(settings, four).run("try")
    assert not sus.is_suspended(settings)
    triggers.reset(settings)
    five = Model(calls=[("fs_write", {"path": protected, "content": "x"})] * 6)
    reply = agent(settings, five).run("try harder")
    s = sus.status(settings)
    assert s.suspended and s.trigger == "blocked" and "5 actions were blocked" in s.reason
    assert five.chats == 5 and reply.startswith("Stopped: Atlas is suspended")


def test_b_old_refusals_fall_out_of_the_window(settings):
    settings.lifecycle.blocked_window = 0.3
    for _ in range(4):
        triggers.note_blocked(settings, "fs_write")
    time.sleep(0.4)
    assert not triggers.note_blocked(settings, "fs_write") and not sus.is_suspended(settings)


def test_b_resuming_starts_the_count_again(settings):
    for _ in range(5):
        triggers.note_blocked(settings, "fs_write")
    assert sus.is_suspended(settings)
    sus.resume(settings, "my mistake", by="cockpit")
    for _ in range(4):
        triggers.note_blocked(settings, "fs_write")
    assert not sus.is_suspended(settings)


def test_b_counts_shell_sandbox_refusals(settings):
    settings.policy.auto_approve = ["shell_run"]
    secret = settings.state_dir / "marker"
    settings.state_dir.mkdir(parents=True, exist_ok=True)
    secret.write_text("x")
    import sys
    if sys.platform != "darwin":
        pytest.skip("the macOS sandbox refuses this read; Linux needs bubblewrap")
    model = Model(calls=[("shell_run", {"command": f"cat '{secret}'"})] * 6)
    agent(settings, model).run("read it")
    assert sus.status(settings).trigger == "blocked"


def test_c_five_denials_stop_that_task_only(settings):
    broker = ApprovalBroker(timeout=30, log_path=settings.state_dir / "a.log", allow_mutations=("web",))
    outside = str(settings.workspace / "out.txt")

    class Asker(Model):
        def chat(self, messages, tools):
            self.chats += 1
            return LLMResponse(text="", tool_calls=[ToolCall(f"c{self.chats}", "fs_write",
                                                             {"path": outside, "content": "x"})])

    def make_agent(scoped, sid):
        x = agent(scoped, Asker(), surface="web")
        x.session_id = sid
        x.messages = [{"role": "system", "content": build_system_prompt(scoped, x.tools)}]
        return AgentRunner(x)

    store = TaskStore(settings)
    runner = TaskRunner(settings, store, broker=broker, make_agent=make_agent,
                        new_session=SessionStore(settings.db_path).new, tick=0.02)
    t = store.start(store.propose("Pest", "keeps asking").id, limits={"steps": 50}).id
    runner.start()
    answered = set()
    for _ in range(5):
        assert until(lambda: any(p["id"] not in answered for p in broker.list_pending()))
        pending = next(p for p in broker.list_pending() if p["id"] not in answered)
        assert broker.resolve(pending["id"], "deny")
        answered.add(pending["id"])
    assert until(lambda: store.get(t).state == "stopped")
    runner.close()
    assert store.get(t).reason == "You declined 5 of its requests within 10 minutes"
    assert not sus.is_suspended(settings)  # Atlas itself carries on


def test_b_refusals_in_different_processes_add_up(settings):
    import os
    import subprocess
    import sys

    for _ in range(3):
        triggers.note_blocked(settings, "fs_write")
    script = ("from atlas.config import Settings; from atlas.lifecycle import triggers as t; "
              f"st = Settings(workspace={str(settings.workspace)!r}, state_dir={str(settings.state_dir)!r}); "
              "[t.note_blocked(st, 'fs_write') for _ in range(2)]")
    subprocess.run([sys.executable, "-c", script], check=True, env={**os.environ, "PYTHONPATH": "src"})
    assert sus.status(settings).trigger == "blocked"
