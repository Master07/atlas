"""P4b L1: each call has its own live output stream, and a command is stopped as a whole."""
from __future__ import annotations

import _thread
import os
import signal
import sys
import threading
import time
from pathlib import Path

import pytest

@pytest.fixture(autouse=True)
def _real_process_numbers(monkeypatch):
    """These tests follow processes by their number. On Linux the shell sandbox (bubblewrap) gives commands
    their own numbering, so a number written by `echo $!` means nothing outside it; run them unsandboxed.
    test_stop_ends_a_sandboxed_command_for_good covers the sandbox."""
    if sys.platform.startswith("linux"):
        from atlas.tools import shell_sandbox
        monkeypatch.setattr(shell_sandbox, "sandboxed", lambda argv, settings: (argv, "off: test follows pids"))


import atlas.tools.shell as shell

posix_only = pytest.mark.skipif(os.name == "nt", reason="process groups and signals are POSIX here; Windows uses taskkill")


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _wait_gone(pid: int, seconds: float = 5.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if not _alive(pid):
            return True
        time.sleep(0.05)
    return False


def _pid_from(path: Path, seconds: float = 10.0) -> int:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            text = path.read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            text = ""
        if text:
            return int(text)
        time.sleep(0.05)
    raise AssertionError("the command never wrote its background pid")


def _cleanup(pid: int | None) -> None:
    if pid is not None and _alive(pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


@posix_only
def test_timeout_kills_background_children_and_returns_promptly(tmp_path: Path) -> None:
    """Before P4b only the shell was killed: its background child kept the pipe open (a 5 s hang) and lived on."""
    pidfile = tmp_path / "bg.pid"
    started = time.monotonic()
    pid = None
    try:
        out = shell.shell_run(f"sleep 30 & echo $! > '{pidfile}'; sleep 30", timeout=1)
        elapsed = time.monotonic() - started
        pid = _pid_from(pidfile)
        assert out == "ERROR command timed out after 1s"
        assert elapsed < 4.5, elapsed
        assert _wait_gone(pid), "the background child outlived the timeout"
    finally:
        _cleanup(pid)


@posix_only
def test_stop_returns_output_so_far_and_kills_the_group(tmp_path: Path) -> None:
    from atlas.tools.streaming import CallStream, call_stream

    pidfile = tmp_path / "bg.pid"
    first = threading.Event()
    stream = CallStream(on_line=lambda s, line: first.set() if line == "started" else None)
    result: dict[str, str] = {}

    def work() -> None:
        with call_stream(stream):
            result["out"] = shell.shell_run(f"sleep 30 & echo $! > '{pidfile}'; echo started; sleep 30", timeout=60)

    t = threading.Thread(target=work)
    t.start()
    pid = None
    try:
        assert first.wait(15), "the first line never arrived"
        pid = _pid_from(pidfile)
        stopped_at = time.monotonic()
        stream.stop.set()
        t.join(15)
        assert not t.is_alive()
        assert time.monotonic() - stopped_at < 5
        assert result["out"].startswith("STOPPED by you after ")
        assert "started" in result["out"]
        assert _wait_gone(pid), "the background child outlived Stop"
    finally:
        stream.stop.set()
        t.join(15)
        _cleanup(pid)


@posix_only
def test_a_child_that_ignores_sigterm_is_killed_after_the_grace(tmp_path: Path) -> None:
    from atlas.tools.streaming import CallStream, call_stream

    pidfile = tmp_path / "bg.pid"
    stream = CallStream()
    stream.stop.set()  # stop at once: the group gets SIGTERM, then SIGKILL
    pid = None
    try:
        with call_stream(stream):
            out = shell.shell_run(
                f"sh -c 'trap \"\" TERM; echo $$ > \"{pidfile}\"; while :; do sleep 0.1; done' & sleep 0.5; wait",
                timeout=60,
            )
        pid = _pid_from(pidfile)
        assert out.startswith("STOPPED")
        assert _wait_gone(pid), "a child that ignores SIGTERM survived"
    finally:
        _cleanup(pid if pid is not None else (_pid_from(pidfile, 0.1) if pidfile.exists() else None))


@posix_only
def test_ctrl_c_while_waiting_kills_the_group_and_reraises(tmp_path: Path) -> None:
    """With its own process group the child no longer gets the terminal's Ctrl-C, so Atlas must kill it."""
    pidfile = tmp_path / "bg.pid"
    timer = threading.Timer(1.5, _thread.interrupt_main)
    timer.start()
    pid = None
    try:
        with pytest.raises(KeyboardInterrupt):
            shell.shell_run(f"sleep 30 & echo $! > '{pidfile}'; sleep 30", timeout=60)
        pid = _pid_from(pidfile)
        assert _wait_gone(pid), "the command outlived Ctrl-C"
    finally:
        timer.cancel()
        _cleanup(pid if pid is not None else (_pid_from(pidfile, 0.1) if pidfile.exists() else None))


def test_stdout_and_stderr_lines_reach_the_stream_labelled() -> None:
    from atlas.tools.streaming import CallStream, call_stream

    seen: list[tuple[str, str]] = []
    with call_stream(CallStream(on_line=lambda s, line: seen.append((s, line)))):
        out = shell.shell_run("Write-Output out1; [Console]::Error.WriteLine('err1'); Write-Output out2"
                              if os.name == "nt" else "echo out1; echo err1 1>&2; echo out2")
    assert ("stdout", "out1") in seen and ("stdout", "out2") in seen
    assert ("stderr", "err1") in seen
    assert [line for s, line in seen if s == "stdout"] == ["out1", "out2"]
    # The result the model sees keeps today's format.
    assert out.startswith("exit=0\nout1\nout2")
    assert out.endswith("[stderr]\nerr1")


def test_concurrent_calls_each_see_only_their_own_lines() -> None:
    from atlas.tools.streaming import CallStream, call_stream

    seen: dict[str, list[str]] = {"a": [], "b": []}
    barrier = threading.Barrier(2)

    def work(name: str) -> None:
        stream = CallStream(on_line=lambda s, line: seen[name].append(line))
        barrier.wait()
        with call_stream(stream):
            shell.shell_run(f'foreach ($i in 1..5) {{ Write-Output "{name}$i"; Start-Sleep -Milliseconds 50 }}'
                            if os.name == "nt" else f"for i in 1 2 3 4 5; do echo {name}$i; sleep 0.05; done")

    threads = [threading.Thread(target=work, args=(n,)) for n in "ab"]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert seen["a"] == [f"a{i}" for i in range(1, 6)]
    assert seen["b"] == [f"b{i}" for i in range(1, 6)]


def test_no_stream_means_nothing_is_streamed_and_the_result_is_unchanged() -> None:
    from atlas.tools import streaming

    assert streaming.current() is None
    assert shell.shell_run("echo hi") == "exit=0\nhi"


def test_the_context_is_reset_when_the_block_ends() -> None:
    from atlas.tools.streaming import CallStream, call_stream, current

    outer = CallStream()
    with call_stream(outer):
        inner = CallStream()
        with call_stream(inner):
            assert current() is inner
        assert current() is outer
    assert current() is None


def test_a_bad_listener_does_not_break_the_command() -> None:
    from atlas.tools.streaming import CallStream, call_stream

    def boom(stream: str, line: str) -> None:
        raise RuntimeError("listener failed")

    with call_stream(CallStream(on_line=boom)):
        assert shell.shell_run("echo ok") == "exit=0\nok"


def test_python_output_is_unbuffered_unless_the_user_chose_otherwise(monkeypatch) -> None:
    py = sys.executable.replace("\\", "/")
    command = f"\"{py}\" -c \"import os; print(os.environ.get('PYTHONUNBUFFERED'))\""
    command = ("& " if os.name == "nt" else "") + command
    monkeypatch.delenv("PYTHONUNBUFFERED", raising=False)
    assert shell.shell_run(command).endswith("\n1")
    monkeypatch.setenv("PYTHONUNBUFFERED", "0")
    assert shell.shell_run(command).endswith("\n0")


def test_python_lines_arrive_while_the_command_runs() -> None:
    """A Python child holds its output until exit when it isn't unbuffered (the lead's probe)."""
    from atlas.tools.streaming import CallStream, call_stream

    arrivals: list[float] = []
    py = sys.executable.replace("\\", "/")
    command = f"\"{py}\" -c \"import time; print('a'); time.sleep(2); print('b')\""
    command = ("& " if os.name == "nt" else "") + command
    started = time.monotonic()
    with call_stream(CallStream(on_line=lambda s, line: arrivals.append(time.monotonic() - started))):
        out = shell.shell_run(command, timeout=60)
    total = time.monotonic() - started
    assert out.endswith("a\nb")
    assert len(arrivals) == 2
    assert arrivals[1] - arrivals[0] >= 1.0, "both lines arrived together, at exit"
    assert arrivals[0] < total - 1.0


@posix_only
def test_commands_still_running_are_stopped_when_atlas_exits(tmp_path: Path) -> None:
    """Commands have their own process group now, so a Ctrl-C on `atlas web` no longer reaches
    them through the terminal: Atlas must stop them itself on the way out."""
    import subprocess as sp

    pidfile = tmp_path / "bg.pid"
    script = (
        "import sys, threading, time, pathlib\n"
        "import atlas.tools.shell as shell\n"
        # The child is a fresh Python, so the unsandboxed patch above doesn't reach it; on Linux the
        # sandbox would give `$!` a number only meaningful inside it (3 on GitHub's runners).
        "if sys.platform.startswith('linux'):\n"
        "    from atlas.tools import shell_sandbox\n"
        "    shell_sandbox.sandboxed = lambda argv, settings: (argv, 'off: test follows pids')\n"
        f"pidfile = pathlib.Path({str(pidfile)!r})\n"
        "threading.Thread(target=shell.shell_run, args=(f\"sleep 77 & echo $! > '{pidfile}'; sleep 77\",),\n"
        "                 kwargs={'timeout': 120}, daemon=True).start()\n"
        "while not (pidfile.exists() and pidfile.read_text().strip()): time.sleep(0.05)\n"
    )
    pid = None
    try:
        sp.run([sys.executable, "-c", script], timeout=60, check=True)
        pid = _pid_from(pidfile)
        assert _wait_gone(pid), "a command outlived Atlas"
    finally:
        _cleanup(pid if pid is not None else (_pid_from(pidfile, 0.1) if pidfile.exists() else None))


def test_a_hangup_acts_like_ctrl_c_unless_atlas_was_told_to_ignore_it(monkeypatch) -> None:
    import signal as sig

    from atlas import cli

    if not hasattr(sig, "SIGHUP"):
        pytest.skip("no hangup signal on this platform")
    previous = sig.getsignal(sig.SIGHUP)
    try:
        sig.signal(sig.SIGHUP, sig.SIG_DFL)
        cli._hangup_acts_like_ctrl_c()
        assert sig.getsignal(sig.SIGHUP) is sig.default_int_handler
        sig.signal(sig.SIGHUP, sig.SIG_IGN)  # started with nohup
        cli._hangup_acts_like_ctrl_c()
        assert sig.getsignal(sig.SIGHUP) is sig.SIG_IGN
    finally:
        sig.signal(sig.SIGHUP, previous)


@posix_only
def test_stop_ends_a_sandboxed_command_for_good(tmp_path: Path, monkeypatch) -> None:
    """With the shell sandbox as configured (bubblewrap on Linux, sandbox-exec on macOS): a background child
    that would write a file two seconds later must never get to, once the call times out."""
    monkeypatch.undo()  # this one keeps the real sandbox
    late = tmp_path / "late.txt"
    out = shell.shell_run(f"(sleep 2; touch '{late}') & echo started; sleep 30", cwd=str(tmp_path), timeout=1)
    assert "started" in out or out.startswith("ERROR")
    time.sleep(3)
    assert not late.exists(), "a background child outlived the timeout"
