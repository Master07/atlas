"""P4b L4: Stop, through the real cockpit app, session manager and approval broker."""
from __future__ import annotations

import os
import subprocess
import threading
import time
from pathlib import Path

import sys
import pytest
from fastapi.testclient import TestClient

@pytest.fixture(autouse=True)
def _real_process_numbers(monkeypatch):
    """These tests follow processes by their number. On Linux the shell sandbox (bubblewrap) gives commands
    their own numbering, so a number written by `echo $!` means nothing outside it; run them unsandboxed.
    test_stop_ends_a_sandboxed_command_for_good covers the sandbox."""
    if sys.platform.startswith("linux"):
        from atlas.tools import shell_sandbox
        monkeypatch.setattr(shell_sandbox, "sandboxed", lambda argv, settings: (argv, "off: test follows pids"))


from atlas.config import Settings
from atlas.interfaces.web import build_app
from atlas.providers.base import LLMResponse, ToolCall

posix_only = pytest.mark.skipif(os.name == "nt", reason="the test commands use POSIX sh syntax and signals")


class Script:
    """A fake model that answers from a list; each item is a response or a callable(messages)."""

    def __init__(self, *responses) -> None:
        self.responses = list(responses)
        self.seen: list[list] = []

    def chat(self, messages, tools):
        self.seen.append(list(messages))
        item = self.responses.pop(0) if self.responses else LLMResponse(text="answer", tool_calls=[])
        return item(messages) if callable(item) else item


def shell_call(call_id: str, command: str) -> ToolCall:
    return ToolCall(call_id, "shell_run", {"command": command, "timeout": 120})


def cockpit(monkeypatch, tmp_path: Path, model: Script):
    monkeypatch.setattr("atlas.interfaces.web.build_client", lambda *a, **k: model)
    workspace = tmp_path / "ws"
    workspace.mkdir(exist_ok=True)
    app = build_app(Settings(workspace=workspace, state_dir=tmp_path / "state", memory_autolog=False))
    client = TestClient(app, base_url="http://127.0.0.1:8765",
                        headers={"Authorization": "Bearer " + app.state.auth.token})
    return app, client, workspace


class AutoApprove:
    """Allows every approval as it appears (the person clicking Allow)."""

    def __init__(self, app) -> None:
        self.broker = app.state.broker
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self) -> None:
        while not self.done.wait(0.05):
            for approval_id in list(self.broker._pending):
                self.broker.resolve(approval_id, "allow")

    def close(self) -> None:
        self.done.set()
        self.thread.join(5)


def wait_for(predicate, seconds: float = 20.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def busy(app, sid: str) -> bool:
    return bool(app.state.sessions.runners.get(sid, {}).get("busy"))


def ring(app, sid: str, kind: str) -> list[dict]:
    return [e for e in app.state.bus.ring if e["session_id"] == sid and e["kind"] == kind]


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def read_pid(path: Path) -> int:
    assert wait_for(lambda: path.exists() and path.read_text(encoding="utf-8").strip() != ""), "no pid written"
    return int(path.read_text(encoding="utf-8").strip())


def assert_history_valid(messages: list[dict]) -> None:
    """Every assistant tool call has a tool result before the next assistant message."""
    for i, m in enumerate(messages):
        if m.get("role") == "assistant" and m.get("tool_calls"):
            ids = {c.id for c in m["tool_calls"]}
            answered = set()
            for later in messages[i + 1:]:
                if later.get("role") != "tool":
                    break
                answered.add(later.get("tool_call_id"))
            assert ids <= answered, (ids, answered)


@posix_only
def test_stop_during_a_command_kills_it_and_ends_the_run(monkeypatch, tmp_path: Path) -> None:
    pidfile = tmp_path / "ws" / "bg.pid"
    model = Script(LLMResponse(text="", tool_calls=[
        shell_call("c1", f"sleep 30 & echo $! > '{pidfile}'; echo started; sleep 30")]))
    app, c, _ = cockpit(monkeypatch, tmp_path, model)
    approver = AutoApprove(app)
    pid = None
    try:
        sid = c.post("/api/sessions").json()["id"]
        assert c.post(f"/api/sessions/{sid}/run", json={"text": "go"}).status_code == 202
        pid = read_pid(pidfile)
        stopped_at = time.monotonic()
        assert c.post(f"/api/sessions/{sid}/stop").json() == {"stopped": True}
        assert wait_for(lambda: not busy(app, sid), 15), "the session stayed busy"
        assert time.monotonic() - stopped_at < 8
        assert wait_for(lambda: not alive(pid), 5), "the command outlived Stop"
        done = ring(app, sid, "done")
        assert done and done[-1]["data"]["reply"] == "Stopped at your request."
        assert done[-1]["data"]["stopped"] is True
        messages = c.get(f"/api/sessions/{sid}").json()["messages"]
        assert messages[-1] == {"role": "assistant", "text": "Stopped at your request.",
                                "message_index": messages[-1]["message_index"]}
        tool_result = next(m for m in messages if m.get("call_id") == "c1")
        assert tool_result["text"].startswith("STOPPED by you after ")
        assert "started" in tool_result["text"]
        assert len(model.seen) == 1, "the model was asked again after Stop"
        # The session takes a new run, and the history it sends is valid.
        assert c.post(f"/api/sessions/{sid}/run", json={"text": "next"}).status_code == 202
        assert wait_for(lambda: len(ring(app, sid, "done")) == 2 and not busy(app, sid))
        assert ring(app, sid, "done")[-1]["data"]["reply"] == "answer"
        assert_history_valid(model.seen[-1])
    finally:
        approver.close()
        if pid is not None and alive(pid):
            os.kill(pid, 9)


@posix_only
def test_stop_declines_a_waiting_approval_at_once(monkeypatch, tmp_path: Path) -> None:
    marker = tmp_path / "ws" / "ran"
    model = Script(LLMResponse(text="", tool_calls=[shell_call("c1", f"touch '{marker}'")]))
    app, c, _ = cockpit(monkeypatch, tmp_path, model)
    sid = c.post("/api/sessions").json()["id"]
    assert c.post(f"/api/sessions/{sid}/run", json={"text": "go"}).status_code == 202
    assert wait_for(lambda: bool(app.state.broker._pending)), "no approval was requested"
    stopped_at = time.monotonic()
    assert c.post(f"/api/sessions/{sid}/stop").json() == {"stopped": True}
    assert wait_for(lambda: not busy(app, sid), 10)
    assert time.monotonic() - stopped_at < 3, "the run waited for the approval to time out"
    resolved = ring(app, sid, "approval_resolved")
    assert resolved and resolved[-1]["data"]["decision"] == "deny"
    assert not marker.exists()
    messages = c.get(f"/api/sessions/{sid}").json()["messages"]
    tool_result = next(m for m in messages if m.get("call_id") == "c1")
    assert tool_result["text"] == "STOPPED by you while this waited for your OK."
    assert messages[-1]["text"] == "Stopped at your request."


@posix_only
def test_stop_between_two_tool_calls_runs_neither_again(monkeypatch, tmp_path: Path) -> None:
    first_pid = tmp_path / "ws" / "first.pid"
    second = tmp_path / "ws" / "second-ran"
    model = Script(LLMResponse(text="", tool_calls=[
        shell_call("c1", f"echo $$ > '{first_pid}'; sleep 30"),
        shell_call("c2", f"touch '{second}'"),
    ]))
    app, c, _ = cockpit(monkeypatch, tmp_path, model)
    approver = AutoApprove(app)
    try:
        sid = c.post("/api/sessions").json()["id"]
        assert c.post(f"/api/sessions/{sid}/run", json={"text": "go"}).status_code == 202
        read_pid(first_pid)
        assert c.post(f"/api/sessions/{sid}/stop").json() == {"stopped": True}
        assert wait_for(lambda: not busy(app, sid), 15)
        assert not second.exists(), "the second call ran after Stop"
        messages = c.get(f"/api/sessions/{sid}").json()["messages"]
        results = {m["call_id"]: m["text"] for m in messages if m.get("call_id")}
        assert results["c1"].startswith("STOPPED by you after ")
        assert results["c2"] == "STOPPED by you before this ran."
        assert c.post(f"/api/sessions/{sid}/run", json={"text": "next"}).status_code == 202
        assert wait_for(lambda: len(ring(app, sid, "done")) == 2 and not busy(app, sid))
        assert ring(app, sid, "done")[-1]["data"]["reply"] == "answer"
        assert_history_valid(model.seen[-1])
    finally:
        approver.close()


def test_a_reply_that_arrives_after_stop_is_dropped(monkeypatch, tmp_path: Path) -> None:
    entered, release = threading.Event(), threading.Event()
    marker = tmp_path / "ws" / "ran"

    def slow(messages):
        entered.set()
        release.wait(10)
        return LLMResponse(text="", tool_calls=[shell_call("c1", f"touch '{marker}'")])

    model = Script(slow)
    app, c, _ = cockpit(monkeypatch, tmp_path, model)
    approver = AutoApprove(app)
    try:
        sid = c.post("/api/sessions").json()["id"]
        assert c.post(f"/api/sessions/{sid}/run", json={"text": "go"}).status_code == 202
        assert entered.wait(10)
        assert c.post(f"/api/sessions/{sid}/stop").json() == {"stopped": True}
        release.set()
        assert wait_for(lambda: not busy(app, sid), 10)
        assert not marker.exists()
        assert not ring(app, sid, "tool_start")
        messages = c.get(f"/api/sessions/{sid}").json()["messages"]
        assert [m["text"] for m in messages] == ["go", "Stopped at your request."]
    finally:
        approver.close()


def test_stop_with_nothing_running_and_unknown_sessions(monkeypatch, tmp_path: Path) -> None:
    app, c, _ = cockpit(monkeypatch, tmp_path, Script())
    sid = c.post("/api/sessions").json()["id"]
    assert c.post(f"/api/sessions/{sid}/stop").json() == {"stopped": False}
    assert c.post(f"/api/sessions/{'0' * 12}/stop").status_code == 404
    assert c.post("/api/sessions/not-an-id/stop").status_code == 404


def test_stop_needs_the_token_and_our_own_origin(monkeypatch, tmp_path: Path) -> None:
    app, c, _ = cockpit(monkeypatch, tmp_path, Script())
    sid = c.post("/api/sessions").json()["id"]
    anonymous = TestClient(app, base_url="http://127.0.0.1:8765")
    assert anonymous.post(f"/api/sessions/{sid}/stop").status_code == 401
    browser = TestClient(app, base_url="http://127.0.0.1:8765")
    assert browser.post("/api/login", json={"token": app.state.auth.token}).status_code == 200
    assert browser.post(f"/api/sessions/{sid}/stop", headers={"Origin": "https://evil.example"}).status_code == 403
    assert browser.post(f"/api/sessions/{sid}/stop").status_code == 403  # a cookie alone, no Origin
    ok = browser.post(f"/api/sessions/{sid}/stop", headers={"Origin": "http://127.0.0.1:8765"})
    assert ok.status_code == 200 and ok.json() == {"stopped": False}


def test_a_stop_for_one_run_never_reaches_the_next(tmp_path: Path) -> None:
    from atlas.agent.session import SessionStore
    from atlas.agent.sessions import SessionManager

    class Runner:
        def __init__(self) -> None:
            self.agent = type("A", (), {"stop_event": None})()

    store = SessionStore(tmp_path / "db")
    sid = store.new()
    manager = SessionManager(store, lambda _sid: Runner())
    runner = manager.reserve(sid)
    first = runner.agent.stop_event
    assert manager.stop(sid) is True and first.is_set()
    manager.release(sid)
    assert manager.stop(sid) is False
    runner = manager.reserve(sid)
    assert runner.agent.stop_event is not first and not runner.agent.stop_event.is_set()


@posix_only
def test_stop_reaches_a_learned_tool_and_its_ctx_shell(tmp_path: Path) -> None:
    from atlas.skills.model import Skill
    from atlas.skills.runner import run_tool
    from atlas.tools.streaming import CallStream, call_stream

    settings = Settings(workspace=tmp_path, state_dir=tmp_path / "state")
    cases = [
        ("def run(ctx):\n    while True: pass", ""),
        ('def run(ctx):\n    return ctx.shell.run(["sleep", "41"])', 'programs = ["sleep"]'),
    ]
    for code, permissions in cases:
        skill = Skill(name="loop", description="d", body="", kind="tool", code=code,
                      manifest="[permissions]\n" + permissions)
        stream = CallStream()
        timer = threading.Timer(1.5, stream.stop.set)
        timer.start()
        started = time.monotonic()
        try:
            with call_stream(stream):
                result = run_tool(settings, skill, {}, confirm=lambda q: True, session_id="t")
        finally:
            timer.cancel()
        assert str(result) == "STOPPED by you.", result
        assert time.monotonic() - started < 8
    assert wait_for(lambda: subprocess.run(["pgrep", "-f", "^sleep 41$"], capture_output=True).returncode != 0, 5), \
        "ctx.shell's command outlived Stop"
