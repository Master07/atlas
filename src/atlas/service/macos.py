"""Starting Atlas at login on macOS: one launchd agent for this user.

This module's one job is the macOS login file and its service manager.
It is never a daemon and never runs as another user. Shared names, the
record of what install wrote, and the service-manager runner live in
`atlas.service.common`; the three public commands that choose between
systems live in `atlas.service.manage`.
"""
from __future__ import annotations

import plistlib
from pathlib import Path

from .common import (
    LABEL,
    Runner,
    ServiceError,
    atomic_write,
    cockpit_address,
    external_drive_warning,
    log_path,
    path_value,
    refuse_control_characters,
    write_manifest,
)

_PLIST_NAME = f"{LABEL}.plist"


def plist_path(home: Path) -> Path:
    """Where this user's launchd agent file lives."""
    return home / "Library" / "LaunchAgents" / _PLIST_NAME


def build_plist(settings, *, executable: str) -> bytes:
    """The launchd agent file install writes.

    It does: name the program and its arguments as data, so a path with
    spaces or marks is never read as shell words. It refuses: a program,
    workspace, or log path with a newline or control character. It must
    never: hold a secret, a token, an environment name that supplies one,
    or a user or group name (it runs as the user who installed it).
    """
    refuse_control_characters(executable, "program path")
    refuse_control_characters(str(settings.workspace), "workspace folder")
    refuse_control_characters(str(log_path(settings)), "log path")
    data = {
        "Label": LABEL,
        "ProgramArguments": [executable, "-m", "atlas", "service", "run"],
        "WorkingDirectory": str(settings.workspace),
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": 30,
        "StandardOutPath": str(log_path(settings)),
        "StandardErrorPath": str(log_path(settings)),
        "EnvironmentVariables": {"PATH": path_value(executable)},
    }
    return plistlib.dumps(data)


def install_macos(settings, *, runner: Runner, home: Path, executable: str,
                  uid: int, which, now_fn=None) -> list[str]:
    """Write, check, and load the agent. See `install_service` for the
    promises every system keeps; here the checked file is in place before
    the old service is stopped, so a refused file leaves it running."""
    target = plist_path(home)
    domain = f"gui/{uid}"

    def check(tmp: str) -> None:
        if which("plutil"):
            code, _out = runner(["/usr/bin/plutil", "-lint", tmp])
            if code != 0:
                raise ServiceError("The file for starting Atlas at login didn't pass its check, "
                                   "so it wasn't installed.")

    atomic_write(target, build_plist(settings, executable=executable), check=check)
    runner(["launchctl", "bootout", f"{domain}/{LABEL}"])  # not loaded yet is fine (exit 3)
    code, _out = runner(["launchctl", "bootstrap", domain, str(target)])
    if code != 0:
        raise ServiceError("macOS couldn't start Atlas. The login file was written; "
                           "try `atlas service uninstall`, then install again.")
    write_manifest(settings, platform_name="darwin", files=[target],
                   executable=executable, now_fn=now_fn)
    lines = [
        f"Wrote {target}",
        "Atlas will now start when you log in, and keep running in the background.",
        f"Open the cockpit at {cockpit_address(settings)} — the first time, it asks for the "
        "login token; get the login link any time with `atlas web --print-login`.",
        f"Log: {log_path(settings)}",
    ]
    warning = external_drive_warning(executable)
    if warning:
        lines.insert(1, warning)
    return lines


def status_macos(*, runner: Runner, home: Path, uid: int) -> tuple[bool, str]:
    """Whether the agent is installed, and whether it is running.

    Loaded is not running: only a live process (a process id, or the
    running state) counts. A crashed agent waiting to be restarted says
    so plainly. Never returns raw service-manager output.
    """
    installed = plist_path(home).exists()
    code, out = (runner(["launchctl", "print", f"gui/{uid}/{LABEL}"]) if installed else (113, ""))
    pid: int | None = None
    state = ""
    if code == 0:
        for line in out.splitlines():
            stripped = line.strip()
            if stripped.startswith("pid ="):
                try:
                    pid = int(stripped.split("=", 1)[1].strip())
                except ValueError:
                    pid = None
            elif stripped.startswith("state ="):
                state = stripped.split("=", 1)[1].strip().lower()
    running = code == 0 and (pid is not None or state == "running")
    if running:
        return installed, f"running (process {pid})" if pid else "running"
    if installed and code == 0:
        return installed, "set to start but not running right now (it will be restarted)"
    return installed, "not running"
