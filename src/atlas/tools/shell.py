from __future__ import annotations

import atexit
import os
import signal
import subprocess
import threading
import time

from ..platform import current
from . import streaming
from .base import tool

MAX_OUTPUT = 20_000
MAX_TIMEOUT = 300
#: Output kept per stream while a command runs. The result shows at most MAX_OUTPUT
#: characters, so this only bounds memory for a command that prints without end.
KEEP_PER_STREAM = 1_000_000
#: How long a stopped command gets to exit after SIGTERM before the group is killed.
STOP_GRACE = 2.0

# Commands running right now. Each has its own process group, so a Ctrl-C on Atlas's
# terminal no longer reaches them: Atlas stops them itself when it exits.
_running: set[subprocess.Popen] = set()
_running_lock = threading.Lock()


def _stop_running_commands() -> None:
    """At exit: SIGTERM to every running command's group, a shared grace, then SIGKILL."""
    with _running_lock:
        procs = list(_running)
    if not procs:
        return
    if os.name == "nt":
        for proc in procs:
            _kill_tree(proc)
        return
    alive = [p for p in procs if _signal_group(p, signal.SIGTERM)]
    give_up = time.monotonic() + STOP_GRACE
    while alive and time.monotonic() < give_up:
        alive = [p for p in alive if _signal_group(p, 0)]
        if alive:
            time.sleep(0.05)
    for proc in alive:
        _signal_group(proc, signal.SIGKILL)


atexit.register(_stop_running_commands)


def _clamp_timeout(timeout: int) -> int:
    return max(1, min(int(timeout), MAX_TIMEOUT))


COMMAND_MARK = "ATLAS_RUNNING_COMMAND"


def _child_env() -> dict[str, str]:
    """The environment a shell command runs with: Atlas's own, minus Atlas's secrets.

    Removed: every provider key variable Atlas knows (OPENAI_API_KEY, …), the Telegram
    and web token variables, and any variable whose value holds a registered secret
    (that covers renamed variables too). A command like `env` would otherwise hand them
    to the model. Other variables, including the user's own tokens for other tools
    (GITHUB_TOKEN for `gh`), are kept.
    """
    from ..providers.errors import _known_secret_snapshot
    from ..providers.registry import PROVIDERS

    names = {spec["api_key_env"] for spec in PROVIDERS.values() if spec.get("api_key_env")}
    names |= {"ATLAS_WEB_TOKEN", "TELEGRAM_BOT_TOKEN"}
    # Registered values only, not key *shapes*: another tool's token (GITHUB_TOKEN, ghp_…)
    # isn't Atlas's to withhold.
    secrets_ = [s for s in _known_secret_snapshot() if len(s) >= 8]
    env = {k: v for k, v in os.environ.items()
           if k not in names and not any(s in v for s in secrets_)}
    # Marks a command Atlas runs, so `atlas resume` refuses inside one (lifecycle L1: only a person resumes).
    env[COMMAND_MARK] = "1"
    return env


@tool(
    "shell_run",
    "Run a shell command and return its output. Through the agent it runs in the "
    "workspace unless cwd is given. Gated by the safety policy.",
    {
        "type": "object",
        "properties": {
            "command": {"type": "string", "description": "The shell command to run."},
            "cwd": {
                "type": "string",
                "description": (
                    "Working directory. Optional: when the agent runs the tool, a missing "
                    "cwd means the workspace; a direct call without it uses the process cwd."
                ),
            },
            "timeout": {"type": "integer", "default": 30, "description": "Seconds, at most 300."},
        },
        "required": ["command"],
    },
    risk="confirm",
)
def shell_run(command: str, cwd: str | None = None, timeout: int = 30) -> str:
    # A missing cwd means the process cwd (plain subprocess semantics). The agent
    # loop always fills in its own workspace before this runs (R1), so in normal
    # use the gate, the approval card and execution share one value — without a
    # config + .env re-read on every shell call.
    timeout = _clamp_timeout(timeout)
    # The current call's stream, read here in the calling thread: the reader threads
    # below don't inherit context variables.
    stream = streaming.current()
    started = time.monotonic()
    from ..browser.actions import current_settings
    from .shell_sandbox import NO_SANDBOX_EMPLOYEE, NO_SANDBOX_STRICT, refuses_without_sandbox, sandboxed

    settings = current_settings()
    emp_mode = bool(getattr(getattr(settings, "employee", None), "enabled", False)) or settings.policy.shell_sandbox == "employee"
    if getattr(getattr(settings, "employee", None), "enabled", False) and settings.policy.shell_sandbox != "employee":
        return "ERROR employee mode requires policy.shell_sandbox = 'employee'"
    if emp_mode:
        from ..employees.sandbox import build_a3_config_from_settings, employee_child_env, employee_shell_argv

        try:
            cfg = build_a3_config_from_settings(settings, cwd=cwd)
        except ValueError as exc:
            return f"ERROR {exc}"
        env = employee_child_env(cfg)
        raw_argv = employee_shell_argv(command)
        task_root = os.path.realpath(cfg.task_dir)
        if cwd is None:
            cwd = task_root
        else:
            resolved_cwd = os.path.realpath(os.path.expanduser(cwd))
            if resolved_cwd != task_root and not resolved_cwd.startswith(task_root.rstrip("/") + "/"):
                return f"ERROR cwd escapes employee task folder: {cwd}"
            cwd = resolved_cwd
    else:
        env = _child_env()
        # Python programs hold their output until exit when it goes to a pipe; ask them
        # not to, so it arrives as it's printed. A value the user set is kept.
        env.setdefault("PYTHONUNBUFFERED", "1")
        raw_argv = current().shell_argv(command)

    argv, sandbox = sandboxed(raw_argv, settings)
    if stream is not None:
        stream.sandbox = sandbox  # recorded in the audit log with the call
    if refuses_without_sandbox(settings, sandbox):
        return "ERROR " + (NO_SANDBOX_EMPLOYEE if emp_mode else NO_SANDBOX_STRICT)
    startup_before = None
    if settings is not None and not emp_mode:
        try:
            from ..lifecycle.startup_record import snapshot_startup_entries
            startup_before = snapshot_startup_entries(settings)
        except Exception:  # noqa: BLE001 - never block shell_run
            startup_before = None
    proc = subprocess.Popen(
        argv,
        cwd=cwd,
        env=env,
        # Never Atlas's own input: a command could read whatever Atlas is given there.
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        close_fds=True,
        **_own_group(),
    )
    with _running_lock:
        _running.add(proc)
    try:
        return _supervise(proc, stream, started, timeout)
    finally:
        with _running_lock:
            _running.discard(proc)
        if settings is not None and startup_before is not None:
            try:
                from ..lifecycle.startup_record import (
                    diff_and_record_startup_entries,
                    snapshot_startup_entries,
                )
                startup_after = snapshot_startup_entries(settings)
                diff_and_record_startup_entries(settings, startup_before, startup_after)
            except Exception:  # noqa: BLE001
                pass


def _supervise(proc: subprocess.Popen, stream, started: float, timeout: int) -> str:
    """Collect the command's output, stream it, and enforce the time limit and Stop."""
    out_parts: list[str] = []
    err_parts: list[str] = []

    def reader(pipe, parts: list[str], name: str) -> None:
        if pipe is None:
            return
        kept = 0
        for line in pipe:
            if kept < KEEP_PER_STREAM:
                parts.append(line)
                kept += len(line)
            if stream is not None:
                stream.line(name, line.rstrip("\n"))

    threads = [
        threading.Thread(target=reader, args=(proc.stdout, out_parts, "stdout"), daemon=True),
        threading.Thread(target=reader, args=(proc.stderr, err_parts, "stderr"), daemon=True),
    ]
    for t in threads:
        t.start()

    ended = None  # None: the command finished; else "timeout" or "stop"
    deadline = started + timeout
    try:
        while True:
            try:
                proc.wait(timeout=0.1)
                break
            except subprocess.TimeoutExpired:
                if stream is not None and stream.stopped():
                    ended = "stop"
                    break
                if time.monotonic() >= deadline:
                    ended = "timeout"
                    break
    except BaseException:
        # Ctrl-C (or anything else) while waiting: the command has its own process
        # group, so the terminal's Ctrl-C never reached it. Stop it, then go on.
        _kill_tree(proc)
        raise
    if ended is not None:
        _kill_tree(proc)
    # One shared limit: a background child the command left behind can hold both pipes
    # open, and waiting 5 s for each reader made that 10 s.
    give_up = time.monotonic() + 5
    for t in threads:
        t.join(timeout=max(0.0, give_up - time.monotonic()))

    if ended == "timeout":
        return f"ERROR command timed out after {timeout}s"
    out = "".join(out_parts).strip()
    err = "".join(err_parts).strip()
    from .shell_sandbox import CANT_START, failed_to_start

    if failed_to_start(proc.returncode, err):
        return "ERROR " + CANT_START
    if err:
        out += ("\n[stderr]\n" if out else "[stderr]\n") + err
    if ended == "stop":
        seconds = max(1, round(time.monotonic() - started))
        return f"STOPPED by you after {seconds} s. Output so far:\n{out}"[:MAX_OUTPUT]
    result = f"exit={proc.returncode}\n{out}"[:MAX_OUTPUT]
    note = _permission_note(proc.returncode, err)
    # The command's own output stays verbatim; Atlas's note goes after it.
    return f"{result}\n\n{note}" if note else result


def _own_group() -> dict:
    """Start the command in its own process group, so it can be stopped as a whole."""
    if os.name == "nt":
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def _kill_tree(proc: subprocess.Popen) -> None:
    """Stop the command and everything it started: SIGTERM, a short grace, then SIGKILL.

    Children that deliberately leave the group (``setsid``) aren't reached; see
    docs/KNOWN_LIMITS.md.
    """
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        _kill_leader(proc)
        return
    if not _signal_group(proc, signal.SIGTERM):
        return
    give_up = time.monotonic() + STOP_GRACE
    while time.monotonic() < give_up:
        if not _signal_group(proc, 0):
            return
        time.sleep(0.05)
    _signal_group(proc, signal.SIGKILL)
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass


def _signal_group(proc: subprocess.Popen, sig: int) -> bool:
    """Signal the command's group. False when nothing is left to signal."""
    # Reap a finished leader first: macOS refuses to signal a group whose only member
    # is an exited, unreaped leader (PermissionError), which would hide live children.
    proc.poll()
    try:
        os.killpg(proc.pid, sig)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        # An embedding sandbox can refuse killpg even for our own group.
        _kill_leader(proc)
        return False


def _kill_leader(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass


def _permission_note(returncode: int, err: str) -> str | None:
    """On macOS, a failed command that a privacy setting blocked gets a plain note
    naming the app macOS checked (the app Atlas runs under, not Terminal)."""
    if returncode == 0 or not err or current().name != "darwin":
        return None
    from ..platform import macos as mac

    return mac.permission_hint(err, mac.host_app())
