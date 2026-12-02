from __future__ import annotations

import subprocess

DEFAULT_MAX_OUTPUT = 20000


def run_cli(argv: list[str], timeout: int = 30, max_output: int = DEFAULT_MAX_OUTPUT) -> str:
    """Run an installed CLI with an argv list (never a shell)."""
    # The same operating-system sandbox and the same environment as shell_run: these programs take
    # model-chosen arguments, so they must not reach Atlas's own folders or keys either.
    from ..browser.actions import current_settings
    from .shell import _child_env
    from .shell_sandbox import CANT_START, NO_SANDBOX_STRICT, failed_to_start, refuses_without_sandbox, sandboxed

    settings = current_settings()
    wrapped, sandbox = sandboxed(list(argv), settings)
    from . import streaming

    call = streaming.current()
    if call is not None:
        call.sandbox = sandbox  # recorded in the audit log with the call
    if refuses_without_sandbox(settings, sandbox):
        return "ERROR " + NO_SANDBOX_STRICT
    try:
        proc = subprocess.run(
            wrapped, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
            env=_child_env(), stdin=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        return f"ERROR '{argv[0]}' is not installed"
    except subprocess.TimeoutExpired:
        return f"ERROR '{argv[0]}' timed out after {timeout}s"
    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    # The sandbox started; the program isn't there (macOS: "execvp() of ...", bubblewrap: "bwrap: execvp ...").
    if ("execvp()" in err or err.startswith("bwrap: execvp")) and "No such file" in err:
        return f"ERROR '{argv[0]}' is not installed"
    if failed_to_start(proc.returncode, err):
        return "ERROR " + CANT_START
    if proc.returncode != 0:
        return f"ERROR exit={proc.returncode}: {err or out}"[:max_output]
    return (out or "(no output)")[:max_output]
