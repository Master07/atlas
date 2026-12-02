"""Starting Atlas at login on Linux: one systemd unit for this user.

This module's one job is the Linux login file and its service manager.
It is always a ``--user`` unit, never a system one. Shared names, the
record of what install wrote, and the service-manager runner live in
`atlas.service.common`; the three public commands that choose between
systems live in `atlas.service.manage`.
"""
from __future__ import annotations

import os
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


def _validate_unit(tmp: str) -> None:
    """The staged unit, checked before anything is stopped: readable
    text holding the sections the manager needs."""
    try:
        text = Path(tmp).read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        raise ServiceError("The new file for starting Atlas at login didn't "
                           "pass its check, so it wasn't installed.") from None
    if "[Service]" not in text or "ExecStart=" not in text:
        raise ServiceError("The new file for starting Atlas at login didn't "
                           "pass its check, so it wasn't installed.")


def _start_old_again(runner: Runner, target: Path, old: bytes | None) -> None:
    """Put the old unit back (when there was one) and start it again.
    Best effort: the refusal that follows says what was attempted."""
    if old is not None:
        try:
            atomic_write(target, old)
        except OSError:
            pass
    runner(["systemctl", "--user", "daemon-reload"])
    if old is not None:
        runner(["systemctl", "--user", "enable", "--now", UNIT_NAME])


def install_linux(settings, *, runner: Runner, home: Path, executable: str,
                  now_fn=None) -> list[str]:
    """Write and enable the unit. See `install_service` for the promises
    every system keeps; here the new unit is written and checked at a
    staged path before the old one is stopped, so a failed write leaves
    the old service running, and a failed replace or start puts the old
    file back and starts it again."""
    target = unit_path(home)
    data = build_unit(settings, executable=executable).encode("utf-8")
    old = target.read_bytes() if target.exists() else None
    staged = target.with_name(target.name + ".staged")
    try:
        atomic_write(staged, data, check=_validate_unit)
    except ServiceError:
        raise
    except OSError:
        try:
            staged.unlink(missing_ok=True)
        except OSError:
            pass
        raise ServiceError(
            "Atlas couldn't write the new file for starting at login, so "
            "nothing was changed and the old service is still as it was."
            if old is not None else
            "Atlas couldn't write the file for starting at login, so "
            "nothing was installed.") from None
    # Stop the old process: `enable --now` alone would leave it running
    # with the old file, so a repeat install must replace it, not stack.
    runner(["systemctl", "--user", "disable", "--now", UNIT_NAME])
    try:
        os.replace(staged, target)
    except OSError:
        runner(["systemctl", "--user", "daemon-reload"])
        if old is not None:
            runner(["systemctl", "--user", "enable", "--now", UNIT_NAME])
        raise ServiceError(
            "Atlas couldn't put the new file for starting at login in place, "
            + ("so it started the old service again." if old is not None
               else "so nothing was set to start at login.")) from None
    runner(["systemctl", "--user", "daemon-reload"])
    code, _out = runner(["systemctl", "--user", "enable", "--now", UNIT_NAME])
    if code != 0:
        if old is not None:
            _start_old_again(runner, target, old)
            raise ServiceError(
                "systemd couldn't start Atlas with the new file, so Atlas "
                "put the old one back and started it again.")
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
        runner(["systemctl", "--user", "daemon-reload"])
        raise ServiceError("systemd couldn't start Atlas. "
                           "Try `atlas service uninstall`, then install again.")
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
