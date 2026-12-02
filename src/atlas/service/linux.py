"""Starting Atlas at login on Linux: one systemd unit for this user.

This module's one job is the Linux login file and its service manager.
It is always a ``--user`` unit, never a system one. Shared names, the
record of what install wrote, and the service-manager runner live in
`atlas.service.common`; the three public commands that choose between
systems live in `atlas.service.manage`.
"""
from __future__ import annotations

from pathlib import Path

from .common import (
    UNIT_NAME,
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


def unit_path(home: Path) -> Path:
    """Where this user's systemd unit lives."""
    return home / ".config" / "systemd" / "user" / UNIT_NAME


def _systemd_quote(value: str, what: str) -> str:
    """One systemd word in double quotes: backslash and quote escaped, a
    literal percent doubled so it is not read as a specifier and a dollar
    doubled so it is not read as a variable. A newline or other control
    character would inject lines into the unit, so it refuses."""
    refuse_control_characters(value, what)
    escaped = (value.replace("\\", "\\\\").replace('"', '\\"')
               .replace("%", "%%").replace("$", "$$"))
    return f'"{escaped}"'


def build_unit(settings, *, executable: str) -> str:
    """The systemd user unit install writes.

    It does: quote every path the manager will read, so spaces, percent
    signs, and dollars stay literal. It refuses: any of those paths with
    a newline or control character. It must never: hold a secret or name
    a user or group (a ``--user`` unit already runs as its owner), or ask
    for the cockpit on any address but the one in the settings, which the
    caller has already checked is on this computer.
    """
    log = log_path(settings)
    return (
        "[Unit]\n"
        "Description=Atlas (starts at login)\n"
        "After=network.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={_systemd_quote(executable, 'program path')} -m atlas service run\n"
        f"WorkingDirectory={_systemd_quote(str(settings.workspace), 'workspace folder')}\n"
        "Restart=on-failure\n"
        "RestartSec=30\n"
        f"StandardOutput=append:{_systemd_quote(str(log), 'log path')}\n"
        f"StandardError=append:{_systemd_quote(str(log), 'log path')}\n"
        f"Environment=PATH={_systemd_quote(path_value(executable), 'program path')}\n"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def install_linux(settings, *, runner: Runner, home: Path, executable: str,
                  now_fn=None) -> list[str]:
    """Write and enable the unit. See `install_service` for the promises
    every system keeps; here the new unit is built before the old one is
    stopped, so a refused unit leaves the old service running."""
    target = unit_path(home)
    data = build_unit(settings, executable=executable).encode("utf-8")
    # Stop the old process first: `enable --now` alone would leave it running
    # with the old file, so a repeat install must replace it, not stack.
    runner(["systemctl", "--user", "disable", "--now", UNIT_NAME])
    atomic_write(target, data)
    runner(["systemctl", "--user", "daemon-reload"])
    code, _out = runner(["systemctl", "--user", "enable", "--now", UNIT_NAME])
    if code != 0:
        raise ServiceError("systemd couldn't start Atlas. The unit file was written; "
                           "try `atlas service uninstall`, then install again.")
    write_manifest(settings, platform_name="linux", files=[target],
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


def status_linux(*, runner: Runner, home: Path) -> tuple[bool, str]:
    """Whether the unit is installed, and whether it is running.
    Never returns raw service-manager output."""
    installed = unit_path(home).exists()
    if not installed:
        return False, "not running"
    code, out = runner(["systemctl", "--user", "is-active", UNIT_NAME])
    running = code == 0 and out.strip() == "active"
    return True, "running" if running else "not running"
