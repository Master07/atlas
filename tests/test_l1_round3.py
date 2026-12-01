"""Round 3 (second outside review): the suspension record, the watcher and trigger B."""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time

import pytest

from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.lifecycle import suspension as sus
from atlas.lifecycle import triggers
from atlas.providers.base import LLMResponse, ToolCall
from atlas.tools import all_tools

posix = pytest.mark.skipif(os.name == "nt", reason="the command uses POSIX sh")


class Sleeper:
    model, base_url = "scripted", "http://127.0.0.1:11434"

    def __init__(self, calls):
        self.calls, self.chats = list(calls), 0

    def chat(self, messages, tools):
        self.chats += 1
        done = sum(1 for m in messages if m["role"] == "tool")
        if done < len(self.calls):
            name, args = self.calls[done]
            return LLMResponse(text="", tool_calls=[ToolCall(f"c{done}", name, args)])
        return LLMResponse(text="REPORT")


@pytest.fixture
def settings(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    s = Settings(workspace=ws, state_dir=tmp_path / "state")
    s.policy.auto_approve = ["shell_run"]
    s.policy.shell_sandbox = "off"
    return s


def agent(settings, model):
    return Agent(model, settings, SessionStore(settings.db_path), all_tools(), echo=lambda _: None,
                 confirm_fn=lambda _q: True)


def until(check, seconds=10.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.02)
    return False


def start_sleeper(settings, name="pid"):
    a = agent(settings, Sleeper([("shell_run", {"command": f"echo $$ > {name}; sleep 30", "timeout": 60})]))
    done = threading.Event()
    threading.Thread(target=lambda: (a.run("go"), done.set()), daemon=True).start()
    assert until(lambda: (settings.workspace / name).exists())
    return a, done


@posix
def test_a_damaged_record_stops_what_is_running(settings):
    a, done = start_sleeper(settings)
    time.sleep(sus.WATCH_INTERVAL + 0.1)
    sus.path(settings).parent.mkdir(parents=True, exist_ok=True)
    sus.path(settings).write_text("{damaged", encoding="utf-8")
    assert done.wait(5)


@posix
def test_work_started_after_a_quick_suspend_and_resume_isnt_stopped(settings):
    a, done = start_sleeper(settings, "first")
    sus.suspend(settings, "blink", by="cockpit")
    assert done.wait(5)  # the run going at the time stops
    sus.resume(settings, "over", by="cockpit")
    b, done_b = start_sleeper(settings, "second")  # started right after the resume
    time.sleep(sus.WATCH_INTERVAL * 3)
    assert not done_b.is_set()  # the watcher doesn't stop it
    b.stop_event.set()
    assert done_b.wait(5)


@posix
def test_after_a_quick_cycle_in_another_process_only_older_work_stops(settings):
    # A sanity check across processes; the rule itself is pinned by the in-process test above.
    old, done_old = start_sleeper(settings, "old")
    time.sleep(sus.WATCH_INTERVAL + 0.1)
    script = ("from atlas.config import Settings; from atlas.lifecycle import suspension as s; "
              f"st = Settings(workspace={str(settings.workspace)!r}, state_dir={str(settings.state_dir)!r}); "
              "s.suspend(st, 'blink', by='terminal'); s.resume(st, 'over', by='cockpit')")
    subprocess.run([sys.executable, "-c", script], check=True, env={**os.environ, "PYTHONPATH": "src"})
    new, done_new = start_sleeper(settings, "new")  # started after the cycle, before the watcher's next look
    assert done_old.wait(5)
    time.sleep(sus.WATCH_INTERVAL * 2)
    assert not done_new.is_set()
    new.stop_event.set()
    assert done_new.wait(5)


def test_a_rewrite_by_another_process_within_the_same_timestamp_is_still_seen(settings):
    sus.suspend(settings, "one", by="cockpit")
    sus.resume(settings, "two", by="cockpit")
    st = sus.path(settings).stat()
    assert not sus.is_suspended(settings)  # cached in this process now
    # Another process suspends, and its file ends up with the very same timestamp (a coarse clock tick).
    script = ("import os; from atlas.config import Settings; from atlas.lifecycle import suspension as s; "
              f"st = Settings(workspace={str(settings.workspace)!r}, state_dir={str(settings.state_dir)!r}); "
              "s.suspend(st, 'three', by='terminal'); "
              f"os.utime(s.path(st), ns=({st.st_atime_ns}, {st.st_mtime_ns}))")
    subprocess.run([sys.executable, "-c", script], check=True, env={**os.environ, "PYTHONPATH": "src"})
    assert sus.is_suspended(settings)


def test_resetting_the_blocked_count_waits_for_a_writer(settings, monkeypatch):
    import atlas._filelock as filelock

    seen = []
    real = filelock.exclusive_lock

    def spy(p):
        seen.append(str(p))
        return real(p)

    monkeypatch.setattr(filelock, "exclusive_lock", spy)
    triggers.note_blocked(settings, "fs_write")
    triggers.reset(settings)
    assert sum(1 for p in seen if p.endswith(".lifecycle-blocked.lock")) == 2
    assert not triggers._blocked_file(settings).exists()
