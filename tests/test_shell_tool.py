from __future__ import annotations

import atlas.tools.shell as shell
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


def test_shell_run_streams_to_sink() -> None:
    seen: list[str] = []
    shell.set_stream_sink(seen.append)
    try:
        out = shell.shell_run("printf 'a\\nb\\n'")
    finally:
        shell.set_stream_sink(None)
    assert seen == ["a", "b"]
    assert "a" in out and "b" in out


def test_shell_run_timeout() -> None:
    out = shell.shell_run("sleep 5", timeout=1)
    assert "timed out" in out
