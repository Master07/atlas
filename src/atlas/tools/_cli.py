from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
import time

DEFAULT_MAX_OUTPUT = 20000


def _signal_pgrp(pid: int, sig: int) -> bool:
    try:
        os.killpg(pid, sig)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return False


def _kill_proc_group(proc: subprocess.Popen) -> None:
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        try:
            proc.kill()
        except OSError:
            pass
        return

    # Signal the entire process group, then poll the group (not just leader!) so
    # descendants that outlive a prompt leader exit still receive SIGKILL.
    pgid = proc.pid
    if not _signal_pgrp(pgid, signal.SIGTERM):
        try:
            proc.terminate()
        except OSError:
            pass
    deadline = time.monotonic() + 1.5
    while time.monotonic() < deadline:
        proc.poll()
        if not _signal_pgrp(pgid, 0):
            return
        time.sleep(0.05)
    _signal_pgrp(pgid, signal.SIGKILL)
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        pass


def run_cli(argv: list[str], timeout: int = 30, max_output: int = DEFAULT_MAX_OUTPUT) -> str:
    """Run an installed CLI with an argv list (never a shell).

    Stops immediately if Atlas is suspended while the helper tool is running (L2b).
    """
    # The same operating-system sandbox and the same environment as shell_run: these programs take
    # model-chosen arguments, so they must not reach Atlas's own folders or keys either.
    from ..browser.actions import current_settings
    from ..lifecycle import suspension
    from .shell import _child_env
    from .shell_sandbox import CANT_START, NO_SANDBOX_STRICT, failed_to_start, refuses_without_sandbox, sandboxed

    settings = current_settings()
    if settings is not None and suspension.is_suspended(settings):
        return "ERROR " + suspension.message(settings)

    wrapped, sandbox = sandboxed(list(argv), settings)
    from . import streaming

    call = streaming.current()
    if call is not None:
        call.sandbox = sandbox  # recorded in the audit log with the call
    if refuses_without_sandbox(settings, sandbox):
        return "ERROR " + NO_SANDBOX_STRICT

    suspended_stop = threading.Event()
    popen_kwargs: dict = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "env": _child_env(),
        "stdin": subprocess.DEVNULL,
    }
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True

    started_at = time.time()
    try:
        proc = subprocess.Popen(wrapped, **popen_kwargs)
    except FileNotFoundError:
        return f"ERROR '{argv[0]}' is not installed"

    def _on_suspend(before=None) -> None:
        if before is not None and started_at >= before:
            return
        suspended_stop.set()
        _kill_proc_group(proc)

    if settings is not None:
        suspension.when_suspended(settings, _on_suspend)
        if suspension.is_suspended(settings):
            _on_suspend()

    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_proc_group(proc)
        try:
            proc.communicate(timeout=1.0)
        except Exception:  # noqa: BLE001
            pass
        return f"ERROR '{argv[0]}' timed out after {timeout}s"
    finally:
        if settings is not None:
            suspension.forget(settings, _on_suspend)

    if suspended_stop.is_set():
        return "ERROR stopped because Atlas was suspended"

    out = (stdout or "").strip()
    err = (stderr or "").strip()
    # The sandbox started; the program isn't there (macOS: "execvp() of ...", bubblewrap: "bwrap: execvp ...").
    if ("execvp()" in err or err.startswith("bwrap: execvp")) and "No such file" in err:
        return f"ERROR '{argv[0]}' is not installed"
    if failed_to_start(proc.returncode, err):
        return "ERROR " + CANT_START
    if proc.returncode != 0:
        return f"ERROR exit={proc.returncode}: {err or out}"[:max_output]
    return (out or "(no output)")[:max_output]
