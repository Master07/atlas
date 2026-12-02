"""P4b L2: the agent streams tool_output events, redacted and throttled, one call at a time."""
from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path

import pytest

from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.providers.base import LLMResponse, ToolCall
from atlas.providers.errors import register_secret
from atlas.tools import all_tools

posix_only = pytest.mark.skipif(os.name == "nt", reason="the test commands use POSIX sh syntax")
PY = sys.executable.replace("\\", "/")


class OneCommand:
    """A fake model: run one shell command, then answer."""

    def __init__(self, command: str, timeout: int = 60) -> None:
        self.command, self.timeout, self.n = command, timeout, 0

    def chat(self, messages, tools):
        self.n += 1
        if self.n == 1:
            return LLMResponse(text="", tool_calls=[
                ToolCall("call-1", "shell_run", {"command": self.command, "timeout": self.timeout})])
        return LLMResponse(text="done", tool_calls=[])


def make_agent(tmp_path: Path, command: str, events: list, **kwargs) -> Agent:
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state", memory_autolog=False)
    (tmp_path / "ws").mkdir(exist_ok=True)
    return Agent(OneCommand(command), settings, SessionStore(tmp_path / "s.db"), all_tools(),
                 echo=lambda _line: None, confirm_fn=lambda _q: True,
                 on_event=lambda kind, data: events.append((time.monotonic(), kind, data)), **kwargs)


def outputs(events: list) -> list[dict]:
    return [d for _t, k, d in events if k == "tool_output"]


def stdout_text(events: list) -> str:
    return "\n".join(d["text"] for d in outputs(events) if d["stream"] == "stdout")


@posix_only
def test_lines_arrive_before_tool_end_in_order(tmp_path: Path) -> None:
    events: list = []
    agent = make_agent(tmp_path, "echo one; sleep 0.8; echo two; sleep 0.8; echo three", events)
    assert agent.run("go") == "done"
    kinds = [k for _t, k, _d in events]
    end = kinds.index("tool_end")
    live = [(t, d) for t, k, d in events if k == "tool_output"]
    assert len(live) >= 2, "all output arrived in one event: nothing was live"
    assert all(kinds.index("tool_output") < end for _ in live)
    assert max(i for i, k in enumerate(kinds) if k == "tool_output") < end
    assert [d["seq"] for _t, d in live] == sorted(d["seq"] for _t, d in live)
    assert len({d["seq"] for _t, d in live}) == len(live)
    assert all(d["call_id"] == "call-1" for _t, d in live)
    assert stdout_text(events) == "one\ntwo\nthree"
    # The first line was on screen well before the command ended.
    end_time = events[end][0]
    assert end_time - live[0][0] >= 1.0


@posix_only
def test_a_registered_secret_split_over_two_lines_never_streams(tmp_path: Path) -> None:
    secret = "Zq8vR2mXpL4tN7wK9sY3bH6c"
    register_secret(secret)
    events: list = []
    agent = make_agent(tmp_path, f"echo {secret[:12]}; sleep 0.6; echo {secret[12:]}; echo after", events)
    agent.run("go")
    streamed = "".join(d["text"] for d in outputs(events))
    assert outputs(events), "nothing streamed"
    windows = {secret[i:i + 8] for i in range(len(secret) - 7)}
    assert not [w for w in windows if w in streamed], streamed
    assert "after" in streamed


@posix_only
def test_a_key_shape_split_over_two_lines_never_streams(tmp_path: Path) -> None:
    head, tail = "sk-proj-AbCdEfGh", "IjKlMnOpQrStUvWxYz0123456789"
    events: list = []
    # "[after]": a letters-only line right after a split key is masked too, on purpose
    # (it could be more of the key); a bracket ends the key.
    agent = make_agent(tmp_path, f"echo {head}; sleep 0.6; echo {tail}; echo '[after]'", events)
    agent.run("go")
    streamed = "".join(d["text"] for d in outputs(events))
    assert "AbCdEfGh" not in streamed and "IjKlMnOp" not in streamed, streamed
    assert "[after]" in streamed


@posix_only
def test_fast_output_is_throttled_and_accounted_for(tmp_path: Path) -> None:
    lines, width = 20000, 99
    events: list = []
    agent = make_agent(tmp_path, f"\"{PY}\" -c \"[print('x'*{width}) for _ in range({lines})]\"", events)
    started = time.monotonic()
    agent.run("go")
    elapsed = time.monotonic() - started
    live = [d for d in outputs(events) if d["stream"] == "stdout"]
    assert live
    assert all(len(d["text"].encode("utf-8")) <= 4096 for d in live)
    assert len(live) <= elapsed * 4 + 3, (len(live), elapsed)
    # Every byte is either shown or counted as left out.
    shown = sum(len(d["text"].encode("utf-8")) for d in live)
    left_out = sum(d["skipped_bytes"] for d in live)
    assert shown + left_out + len(live) == lines * (width + 1)
    assert left_out > 0


@posix_only
def test_two_concurrent_sessions_see_only_their_own_output(tmp_path: Path) -> None:
    results: dict[str, list] = {"a": [], "b": []}
    agents = {}
    for name in "ab":
        folder = tmp_path / name
        folder.mkdir()
        agents[name] = make_agent(folder, f"echo {name}1; sleep 0.5; echo {name}2; sleep 0.5; echo {name}3",
                                  results[name])
    threads = [threading.Thread(target=agents[n].run, args=("go",)) for n in "ab"]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert stdout_text(results["a"]) == "a1\na2\na3"
    assert stdout_text(results["b"]) == "b1\nb2\nb3"


def test_values_arrive_verbatim(tmp_path: Path) -> None:
    events: list = []
    agent = make_agent(tmp_path, "echo 'my_file.txt {\"a_b\": 1}'", events)
    agent.run("go")
    assert stdout_text(events) == 'my_file.txt {"a_b": 1}'


@posix_only
def test_stderr_is_streamed_separately(tmp_path: Path) -> None:
    events: list = []
    agent = make_agent(tmp_path, "echo fine; echo warning 1>&2", events)
    agent.run("go")
    assert stdout_text(events) == "fine"
    assert "\n".join(d["text"] for d in outputs(events) if d["stream"] == "stderr") == "warning"


@posix_only
def test_nothing_streams_after_tool_end(tmp_path: Path) -> None:
    """A background child still writing after the call ends must not add to a finished card."""
    events: list = []
    agent = make_agent(tmp_path, "(sleep 6; echo late) & echo now", events)
    agent.run("go")
    time.sleep(1.5)  # the child prints "late" about 1 s after shell_run gave up waiting for it
    kinds = [k for _t, k, _d in events]
    end = kinds.index("tool_end")
    assert "tool_output" not in kinds[end + 1:]
    assert "late" not in stdout_text(events)


def test_the_terminal_gets_each_line_at_once(tmp_path: Path) -> None:
    printed: list[tuple[str, str]] = []
    events: list = []
    command = "Write-Output out; [Console]::Error.WriteLine('err')" if os.name == "nt" else "echo out; echo err 1>&2"
    agent = make_agent(tmp_path, command, events,
                       stream_output=lambda stream, line: printed.append((stream, line)))
    agent.run("go")
    assert ("stdout", "out") in printed and ("stderr", "err") in printed


def test_a_tool_does_not_start_once_stop_is_set(tmp_path: Path) -> None:
    marker = tmp_path / "ws" / "ran.txt"
    events: list = []
    agent = make_agent(tmp_path, f"echo x > '{marker}'", events)
    agent.stop_event = threading.Event()
    agent.stop_event.set()
    result = agent._execute("shell_run", {"command": f"echo x > '{marker}'"}, "c1")
    assert result == "STOPPED by you before this ran."
    assert not marker.exists()
    end = [d for _t, k, d in events if k == "tool_end"][-1]
    assert end["ok"] is False


def test_a_skill_stops_at_a_stopped_step() -> None:
    from atlas.skills.model import Skill, SkillStep as Step
    from atlas.skills.runtime import execute_skill

    ran: list[str] = []

    def executor(tool: str, args: dict) -> str:
        ran.append(args["command"])
        return "STOPPED by you after 3 s. Output so far:\n" if len(ran) == 1 else "exit=0\nok"

    skill = Skill(name="two", description="d", body="b",
                  steps=[Step(tool="shell_run", args={"command": "one"}),
                         Step(tool="shell_run", args={"command": "two"})])
    result = execute_skill(skill, {}, executor, platform_name="macos")
    assert result.startswith("STOPPED skill 'two' at step 1")
    assert ran == ["one"]


def test_live_output_redaction_is_linear_on_adversarial_input() -> None:
    """§2.4: 200 KB as one line, and as 20,000 short lines, with ten registered secrets."""
    from atlas.tools.streaming import LiveOutput

    for i in range(10):
        register_secret(f"Secret{i}Value{i}XyZ{i}qWeRtY")

    def cost(lines: list[str]) -> float:
        live = LiveOutput("c", lambda data: None)
        started = time.process_time()
        for line in lines:
            live.line("stdout", line)
        live.close()
        return time.process_time() - started

    for shape in (lambda n: ["sk-" + "A" * n], lambda n: ["Secret1Val" + "b" * 8] * (n // 18)):
        # The fastest of three each: one slow run on a busy machine shouldn't look like quadratic growth.
        small = min(cost(shape(100_000)) for _ in range(3))
        large = min(cost(shape(200_000)) for _ in range(3))
        assert large < 20.0, large
        assert large <= max(small, 0.05) * 3.5, (small, large)
