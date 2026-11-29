"""The operating system's sandbox around every shell command Atlas runs.

The approval policy reads a command and decides; but a command can hide what it touches
(``python3 -c "open(…)"``), and the policy then only asks. The sandbox makes the operating
system refuse it, whatever the command looks like and whatever it starts.

Modes (``policy.shell_sandbox``):
- ``standard`` (default): every read and write of Atlas's own config and state (API keys,
  browser sign-ins, logs, conversations) is refused, and so is every write to a protected
  file (skills, memory, persona, scope, logs). Your other credential folders (``~/.ssh``,
  ``~/.aws``, ``gh``) stay with the approval policy, so ``git push``, ``gh`` and ``aws`` keep
  working when Atlas runs them.
- ``strict``: the whole deny list is refused too (``~/.ssh``, ``~/.aws``, keychains, browser
  and mail data …). Programs that need those (``git push`` over SSH, ``gh``, ``aws``) then
  fail when Atlas runs them.
- ``off``: no sandbox (for troubleshooting).

macOS uses ``sandbox-exec``; Linux uses bubblewrap when it's installed. The network stays
open in every mode. Windows has no equivalent yet (docs/KNOWN_LIMITS.md).
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

#: The exit code ``sandbox-exec`` uses when it can't apply its profile.
SANDBOX_FAILED = 71
CANT_START = ("The shell sandbox couldn't start (Atlas may already be running inside another sandbox). "
              "Commands won't run without it; set policy.shell_sandbox = \"off\" in config.toml to run them "
              "unsandboxed.")


def _real(path: Path) -> str:
    return os.path.realpath(os.path.expanduser(str(path)))


def blocked_places(settings) -> tuple[list[str], list[str]]:
    """(no reading or writing, no writing) for this mode, as real paths, without repeats."""
    from ..platform import current
    from ..safety.policy import _protected_paths

    mode = settings.policy.shell_sandbox
    own = [settings.state_dir, settings.browser_dir, *current().config_state_dirs()]
    unreadable = own + (settings.deny_roots() if mode == "strict" else [])
    unwritable = _protected_paths(settings)

    def unique(paths) -> list[str]:
        out: list[str] = []
        for p in paths:
            real = _real(p)
            if real not in out and real != "/":
                out.append(real)
        return out

    hidden = unique(unreadable)
    return hidden, [p for p in unique(unwritable) if not any(p == h or p.startswith(h + "/") for h in hidden)]


def _macos_profile(hidden: list[str], read_only: list[str]) -> str:
    lines = ["(version 1)", "(allow default)"]
    if hidden:
        lines.append("(deny file-read* file-write* " + " ".join(f"(subpath {json.dumps(p)})" for p in hidden) + ")")
    if read_only:
        lines.append("(deny file-write* " + " ".join(f"(subpath {json.dumps(p)})" for p in read_only) + ")")
    return "\n".join(lines)


def sandboxed(argv: list[str], settings) -> tuple[list[str], str]:
    """The command wrapped in the sandbox for this mode, and a word for the audit log."""
    mode = settings.policy.shell_sandbox
    if mode == "off":
        return argv, "off"
    hidden, read_only = blocked_places(settings)
    if sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists():
        return ["/usr/bin/sandbox-exec", "-p", _macos_profile(hidden, read_only), *argv], f"{mode}: macOS sandbox"
    if sys.platform.startswith("linux"):
        bwrap = shutil.which("bwrap")
        if bwrap:
            args = [bwrap, "--dev-bind", "/", "/", "--die-with-parent"]
            for p in hidden:
                if os.path.isdir(p):
                    args += ["--tmpfs", p]
                elif os.path.exists(p):
                    args += ["--ro-bind", "/dev/null", p]
            for p in read_only:
                if os.path.exists(p):
                    args += ["--ro-bind", p, p]
            return [*args, "--", *argv], f"{mode}: Linux bubblewrap"
        return argv, "unavailable: bubblewrap isn't installed"
    return argv, "unavailable: no sandbox for this system"


def failed_to_start(returncode: int, stderr: str) -> bool:
    return returncode == SANDBOX_FAILED and "sandbox" in stderr.lower()
