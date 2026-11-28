from __future__ import annotations

from pathlib import Path

import atlas.tools.shell as shell
from atlas.tools import get_tool
from atlas.tools.shell import MAX_TIMEOUT, _clamp_timeout


def test_clamp_timeout_caps_upper_bound() -> None:
    assert _clamp_timeout(999999) == MAX_TIMEOUT


def test_clamp_timeout_floors_at_one() -> None:
    assert _clamp_timeout(0) == 1
    assert _clamp_timeout(-5) == 1


def test_clamp_timeout_passes_normal_values() -> None:
    assert _clamp_timeout(30) == 30


def test_shell_run_captures_output() -> None:
    out = shell.shell_run("echo hi")
    assert "exit=0" in out
    assert "hi" in out


def test_shell_run_streams_to_the_current_call() -> None:
    from atlas.tools.streaming import CallStream, call_stream

    seen: list[str] = []
    with call_stream(CallStream(on_line=lambda stream, line: seen.append(line))):
        out = shell.shell_run("printf 'a\\nb\\n'")
    assert seen == ["a", "b"]
    assert "a" in out and "b" in out


def test_shell_run_timeout() -> None:
    out = shell.shell_run("sleep 5", timeout=1)
    assert "timed out" in out


def test_shell_run_description_says_workspace_default() -> None:
    tool = get_tool("shell_run")
    assert "workspace" in (tool.description or "").lower()
    # C3: the cwd help names both defaults, the agent's and a direct call's.
    cwd_help = tool.parameters["properties"]["cwd"]["description"].lower()
    assert "workspace" in cwd_help and "process cwd" in cwd_help


def test_shell_run_without_cwd_uses_process_cwd(tmp_path: Path, monkeypatch) -> None:
    """No cwd arg and no loop to fill it: plain subprocess semantics (R1).

    The agent loop always passes its own workspace as `cwd`; the tool itself
    no longer re-reads config from disk (see tests/test_loop_cwd.py).
    """
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    out = shell.shell_run("pwd")
    assert str(elsewhere.resolve()) in out


def test_shell_run_explicit_cwd_overrides_process_cwd(tmp_path: Path, monkeypatch) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(tmp_path)
    out = shell.shell_run("pwd", cwd=str(elsewhere))
    assert str(elsewhere.resolve()) in out
