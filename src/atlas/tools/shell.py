from __future__ import annotations

import subprocess

from .base import tool

MAX_OUTPUT = 20_000
MAX_TIMEOUT = 300


def _clamp_timeout(timeout: int) -> int:
    return max(1, min(int(timeout), MAX_TIMEOUT))


@tool(
    "shell_run",
    "Run a shell command and return its output. Gated by the safety policy.",
    {
        "type": "object",
        "properties": {
            "command": {"type": "string", "description": "The shell command to run."},
            "cwd": {"type": "string", "description": "Working directory. Optional."},
            "timeout": {"type": "integer", "default": 30, "description": "Seconds."},
        },
        "required": ["command"],
    },
    risk="confirm",
)
def shell_run(command: str, cwd: str | None = None, timeout: int = 30) -> str:
    timeout = _clamp_timeout(timeout)
    try:
        proc = subprocess.run(
            command,
            shell=True,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return f"ERROR command timed out after {timeout}s"
    except FileNotFoundError as exc:
        return f"ERROR {exc}"

    out = proc.stdout or ""
    if proc.stderr:
        out += ("\n[stderr]\n" if out else "") + proc.stderr
    result = f"exit={proc.returncode}\n{out.strip()}"
    return result[:MAX_OUTPUT]
