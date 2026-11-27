from __future__ import annotations

import os
import subprocess
import threading

from ..platform import current
from .base import tool

MAX_OUTPUT = 20_000
MAX_TIMEOUT = 300

_stream_sink = None


def set_stream_sink(sink) -> None:
    """Register a callable that receives each stdout line as it arrives (or None)."""
    global _stream_sink
    _stream_sink = sink


def _clamp_timeout(timeout: int) -> int:
    return max(1, min(int(timeout), MAX_TIMEOUT))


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
    return {k: v for k, v in os.environ.items()
            if k not in names and not any(s in v for s in secrets_)}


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
            "timeout": {"type": "integer", "default": 30, "description": "Seconds."},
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
    sink = _stream_sink
    proc = subprocess.Popen(
        current().shell_argv(command),
        cwd=cwd,
        env=_child_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    out_parts: list[str] = []
    err_parts: list[str] = []

    def read_stdout() -> None:
        if proc.stdout is None:
            return
        for line in proc.stdout:
            out_parts.append(line)
            if sink is not None:
                try:
                    sink(line.rstrip("\n"))
                except Exception:  # noqa: BLE001 - a bad sink must not kill the tool
                    pass

    def read_stderr() -> None:
        if proc.stderr is None:
            return
        for line in proc.stderr:
            err_parts.append(line)

    t_out = threading.Thread(target=read_stdout, daemon=True)
    t_err = threading.Thread(target=read_stderr, daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        timed_out = True
    t_out.join(timeout=5)
    t_err.join(timeout=5)
    flush = getattr(sink, "flush", None)
    if flush is not None:
        try:
            flush()  # release any output a streaming redactor was still holding
        except Exception:  # noqa: BLE001 - a bad sink must not kill the tool
            pass

    if timed_out:
        return f"ERROR command timed out after {timeout}s"

    out = "".join(out_parts).strip()
    err = "".join(err_parts).strip()
    if err:
        out += ("\n[stderr]\n" if out else "[stderr]\n") + err
    return f"exit={proc.returncode}\n{out}"[:MAX_OUTPUT]
