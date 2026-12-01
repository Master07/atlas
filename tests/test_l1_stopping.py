"""L1 section 3: suspending stops what's running, from this process or another."""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time

import pytest

from atlas.agent import Agent
from atlas.agent.prompts import build_system_prompt
from atlas.agent.runner import AgentRunner
from atlas.agent.session import SessionStore
from atlas.approvals import ApprovalBroker
from atlas.config import Settings
from atlas.lifecycle import suspension as sus
from atlas.providers.base import LLMResponse, ToolCall
from atlas.tasks.runner import SUSPENDED, TaskRunner
from atlas.tasks.store import TaskStore
from atlas.tools import all_tools

posix = pytest.mark.skipif(os.name == "nt", reason="the command uses POSIX sh")


class Sleeper:
    model, base_url = "test-model", "http://127.0.0.1:11434"

    def __init__(self, calls):
        self.calls, self.chats = list(calls), 0

    def chat(self, messages, tools):
        self.chats += 1
        done = sum(1 for m in messages if m["role"] == "tool")
        if done < len(self.calls):
            name, args = self.calls[done]
            return LLMResponse(text="", tool_calls=[ToolCall(f"c{done}", name, args)])
        return LLMResponse(text="REPORT", tool_calls=[])


@pytest.fixture
def settings(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    s = Settings(workspace=ws, state_dir=tmp_path / "state")
    s.policy.auto_approve = ["shell_run"]
    s.policy.shell_sandbox = "off"  # the sandbox isn't what's tested here
    return s


def until(check, seconds=10.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.02)
    return False


def agent(settings, model, **kw):
    return Agent(model, settings, SessionStore(settings.db_path), all_tools(), echo=lambda _: None,
                 confirm_fn=lambda _q: True, **kw)


@posix
def test_suspending_ends_a_running_command_within_two_seconds(settings):
    model = Sleeper([("shell_run", {"command": "echo $$ > pid; sleep 30", "timeout": 60})])
    a = agent(settings, model)
    result = {}
    t = threading.Thread(target=lambda: result.setdefault("reply", a.run("go")))
    t.start()
    assert until(lambda: (settings.workspace / "pid").exists())
    began = time.monotonic()
    sus.suspend(settings, "pull the plug", by="cockpit")
    t.join(5)
    assert not t.is_alive() and time.monotonic() - began < 2
    assert result["reply"].startswith("Stopped: Atlas is suspended (pull the plug)")
    pid = int((settings.workspace / "pid").read_text())
    assert until(lambda: not _alive(pid), 3)


@posix
def test_a_suspension_from_another_process_stops_this_one(settings, tmp_path):
    model = Sleeper([("shell_run", {"command": "echo $$ > pid; sleep 30", "timeout": 60})])
    a = agent(settings, model)
    done = threading.Event()
    threading.Thread(target=lambda: (a.run("go"), done.set())).start()
    assert until(lambda: (settings.workspace / "pid").exists())
    script = ("import sys; from atlas.config import Settings; from atlas.lifecycle import suspension as s; "
              f"s.suspend(Settings(workspace={str(settings.workspace)!r}, state_dir={str(settings.state_dir)!r}), "
              "'from the terminal', by='terminal')")
    subprocess.run([sys.executable, "-c", script], check=True, env={**os.environ, "PYTHONPATH": "src"})
    assert done.wait(5)
    assert a.messages[-1]["content"].startswith("Stopped: Atlas is suspended (from the terminal)")


def test_a_waiting_approval_is_withdrawn(settings):
    broker = ApprovalBroker(timeout=30, log_path=settings.state_dir / "a.log", allow_mutations=("web",))
    target = settings.workspace / "x.txt"
    a = agent(settings, Sleeper([("fs_write", {"path": str(target), "content": "x"})]), surface="web")
    a.stop_event = threading.Event()  # as the cockpit gives each run
    a.confirm_detail_fn = lambda conf: broker.decide("web", conf, stop=a.stop_event)
    done = threading.Event()
    threading.Thread(target=lambda: (a.run("go"), done.set())).start()
    assert until(lambda: broker.list_pending())
    sus.suspend(settings, "stop", by="cockpit")
    assert done.wait(5) and broker.list_pending() == [] and not target.exists()


def test_running_waiting_and_queued_tasks_all_stop(settings):
    settings.tasks.max_running = 2
    broker = ApprovalBroker(timeout=30, log_path=settings.state_dir / "a.log", allow_mutations=("web",))
    outside = str(settings.workspace / "out.txt")

    def plan(goal):
        if "Asker" in goal:
            return [("fs_write", {"path": outside, "content": "x"})]
        return [("shell_run", {"command": "sleep 30", "timeout": 60})]

    class Planned(Sleeper):
        def chat(self, messages, tools):
            goal = next(m["content"] for m in messages if m["role"] == "user")
            self.calls = plan(goal)
            return super().chat(messages, tools)

    def make_agent(scoped, sid):
        x = agent(scoped, Planned([]), surface="web")
        x.session_id = sid
        x.messages = [{"role": "system", "content": build_system_prompt(scoped, x.tools)}]
        return AgentRunner(x)

    store = TaskStore(settings)
    runner = TaskRunner(settings, store, broker=broker, make_agent=make_agent,
                        new_session=SessionStore(settings.db_path).new, tick=0.02)
    ids = {name: store.start(store.propose(name, f"{name} task").id).id for name in ("Asker", "Sleeper", "Queued")}
    runner.start()
    assert until(lambda: store.get(ids["Asker"]).state == "waiting" and store.get(ids["Sleeper"]).last_step)
    sus.suspend(settings, "stop everything", by="cockpit")
    assert until(lambda: all(store.get(i).state == "stopped" for i in ids.values()), 5)
    runner.close()
    assert {store.get(i).reason for i in ids.values()} == {SUSPENDED}
    assert broker.list_pending() == [] and not os.path.exists(outside)


def _alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def test_stop_doesnt_wait_for_a_slow_model_reply(settings):
    gate = threading.Event()

    class Slow(Sleeper):
        def chat(self, messages, tools):
            gate.wait(30)
            return LLMResponse(text="late answer", tool_calls=[])

    a = agent(settings, Slow([]))
    done = threading.Event()
    threading.Thread(target=lambda: (a.run("think hard"), done.set()), daemon=True).start()
    time.sleep(0.3)
    began = time.monotonic()
    sus.suspend(settings, "now", by="cockpit")
    assert done.wait(2) and time.monotonic() - began < 2
    assert a.messages[-1]["content"].startswith("Stopped: Atlas is suspended")
    gate.set()  # the late reply arrives afterwards and changes nothing
    time.sleep(0.2)
    assert a.messages[-1]["content"].startswith("Stopped: Atlas is suspended")


@posix
def test_a_quick_suspend_and_resume_from_another_process_still_stops_running_work(settings):
    model = Sleeper([("shell_run", {"command": "echo $$ > pid; sleep 30", "timeout": 60})])
    a = agent(settings, model)
    done = threading.Event()
    threading.Thread(target=lambda: (a.run("go"), done.set()), daemon=True).start()
    assert until(lambda: (settings.workspace / "pid").exists())
    time.sleep(sus.WATCH_INTERVAL + 0.1)  # the watcher has looked; now suspend and resume between two looks
    script = ("from atlas.config import Settings; from atlas.lifecycle import suspension as s; "
              f"st = Settings(workspace={str(settings.workspace)!r}, state_dir={str(settings.state_dir)!r}); "
              "s.suspend(st, 'blink', by='terminal'); s.resume(st, 'blink over', by='cockpit')")
    subprocess.run([sys.executable, "-c", script], check=True, env={**os.environ, "PYTHONPATH": "src"})
    assert done.wait(5)
