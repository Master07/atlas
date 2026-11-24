from __future__ import annotations

import subprocess

DEFAULT_MAX_OUTPUT = 20000


def run_cli(argv: list[str], timeout: int = 30, max_output: int = DEFAULT_MAX_OUTPUT) -> str:
    """Run an installed CLI with an argv list (never a shell)."""
    try:
        proc = subprocess.run(
            argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout
        )
    except FileNotFoundError:
        return f"ERROR '{argv[0]}' is not installed"
    except subprocess.TimeoutExpired:
        return f"ERROR '{argv[0]}' timed out after {timeout}s"
    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    if proc.returncode != 0:
        return f"ERROR exit={proc.returncode}: {err or out}"[:max_output]
    return (out or "(no output)")[:max_output]
