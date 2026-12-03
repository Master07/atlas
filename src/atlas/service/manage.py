"""`atlas service install|uninstall|status`: choosing the system (phase 4c).

This module's one job is the three commands every system shares. The
login file and service manager for each system live in their own module
(`macos`, `linux`, `windows`); what they share lives in `common`. Never
root, never a daemon, only ever this user's login entry.
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

from ..lifecycle import suspension
from ..platform.base import effective_platform
from .common import (
    ALREADY_RUNNING,
    LABEL,
    TASK_NAME,
    UNIT_NAME,
    Runner,
    ServiceError,
    check_allowed,
    cockpit_address,
    current_euid,
    current_uid,
    default_runner,
    format_when,
    lock_owner,
    log_path,
    manifest_path,
    read_manifest,
    remove_recorded_files,
    service_lock_held,
    validate_manifest_files,
)
from .linux import build_unit, install_linux, status_linux, unit_path
from .macos import build_plist, install_macos, plist_path, status_macos
from .windows import build_task_xml, install_windows, status_windows, task_xml_path

# Kept importable here for callers written against the single module this
# used to be; the builders' homes are the per-system modules above.
__all__ = [
    "build_plist",
    "build_task_xml",
    "build_unit",
    "install_service",
    "plist_path",
    "service_status",
    "task_xml_path",
    "unit_path",
    "uninstall_service",
]


def _expected_files(home: Path, settings) -> list[Path]:
    """The only files install ever writes, by exact path: one service
    entry per system plus the record of the install itself."""
    return [plist_path(home), unit_path(home), task_xml_path(settings),
            manifest_path(settings)]


def _managed_service_running(settings, runner: Runner, home: Path,
                             name: str, uid: int) -> bool:
    """Whether the service manager itself says the managed service is
    running. Install trusts the lock's role record only together with
    this: a record alone could be stale, a manager alone could be
    looking at a service that is already on its way out."""
    if name == "darwin":
        _installed, text = status_macos(runner=runner, home=home, uid=uid)
    elif name == "linux":
        _installed, text = status_linux(runner=runner, home=home)
    elif name == "win32":
        _installed, text = status_windows(settings, runner=runner)
    else:
        return False
    return text == "running" or text.startswith("running ")


def install_service(settings, *, runner: Runner | None = None, home: Path | None = None,
                    platform_name: str | None = None, executable: str | None = None,
                    euid: int | None = None, uid: int | None = None,
                    which=None, username: str | None = None,
                    now_fn=None) -> list[str]:
    """Install the per-user service entry for this platform.

    It does: build and check the new login file, replace any old service
    with it, start it, and record what it wrote. It refuses: to run as
    root, when the cockpit address is not on this computer, and while a
    hand-started Atlas is running (the managed service itself may be
    replaced). It must never: write a file for the whole
    machine instead of this user, put a secret or a token in what it
    writes, stop the old service for a new file it then refuses, or start
    a second Atlas. Returns the lines to show. Every outside effect has
    one seam: ``runner`` for the service manager, ``which`` for finding a
    checking program, ``euid``/``uid``/``username`` for who installs, and
    ``now_fn`` for the clock.
    """
    run = runner or default_runner
    home = Path(home) if home is not None else Path.home()
    name = platform_name or effective_platform()
    executable = executable or sys.executable
    effective_uid = current_uid() if uid is None else uid
    check_allowed(settings, current_euid() if euid is None else euid, name)
    if service_lock_held(settings):
        # Who holds the lock decides: the managed service may be replaced
        # (each system's install stops it and starts the new one), but a
        # hand-started Atlas may not — starting another would mean two
        # schedulers and two bots. The role record counts only when the
        # service manager agrees the managed service is running.
        managed = lock_owner(settings) == "service" and _managed_service_running(
            settings, run, home, name, effective_uid)
        if not managed:
            raise ServiceError(ALREADY_RUNNING)
    Path(settings.state_dir).mkdir(parents=True, exist_ok=True)
    if name == "darwin":
        return install_macos(settings, runner=run, home=home, executable=executable,
                             uid=effective_uid,
                             which=which or shutil.which, now_fn=now_fn)
    if name == "linux":
        return install_linux(settings, runner=run, home=home, executable=executable,
                             now_fn=now_fn)
    if name == "win32":
        return install_windows(settings, runner=run, home=home, executable=executable,
                               username=username, now_fn=now_fn)
    raise ServiceError("Starting Atlas at login isn't available on this system yet.")


def uninstall_service(settings, *, runner: Runner | None = None, home: Path | None = None,
                      platform_name: str | None = None, uid: int | None = None) -> list[str]:
    """Stop the service and remove everything install wrote.

    It does: stop this machine's service, then remove only the exact
    files install writes and say what it removed and that it kept the
    log. It refuses: to act on a record that isn't readable — then it
    stops and removes nothing. It must never: remove a file install
    didn't write, follow a link, or take its orders from the record's
    idea of the platform (the record is a file a program could rewrite;
    which manager to stop is a fact about this machine). Returns the
    lines to show.
    """
    run = runner or default_runner
    home = Path(home) if home is not None else Path.home()
    manifest = read_manifest(settings)  # raises on a record that isn't JSON
    if manifest is not None:
        validate_manifest_files(settings, manifest)  # before anything is stopped
    name = platform_name or effective_platform()
    uid = current_uid() if uid is None else uid
    fallback = [plist_path(home), unit_path(home), task_xml_path(settings)]
    present = manifest is not None or any(p.exists() for p in fallback)
    if name == "darwin":
        if present:
            run(["launchctl", "bootout", f"gui/{uid}/{LABEL}"])  # exit 3 (not loaded) is fine
    elif name == "linux":
        if present:
            run(["systemctl", "--user", "disable", "--now", UNIT_NAME])
    elif name == "win32":
        if present:
            # End first: deleting the entry alone leaves a running task
            # running, so the task is ended before its entry is removed.
            run(["schtasks", "/End", "/TN", TASK_NAME])
            run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])
    if not present:
        lines = ["Atlas is not set to start at login; nothing to remove."]
        try:
            from ..phone.access import is_phone_on

            if is_phone_on(settings):
                lines.append("Phone access is still on; turn it off with `atlas phone off`.")
        except Exception:  # noqa: BLE001 - the note must not break uninstall
            pass
        return lines
    lines = remove_recorded_files(settings, manifest, fallback,
                                  _expected_files(home, settings))
    if name == "linux":
        run(["systemctl", "--user", "daemon-reload"])
    lines.append(f"Kept the log at {log_path(settings)}; delete it if you don't need it.")
    try:
        from ..phone.access import is_phone_on

        if is_phone_on(settings):
            lines.append("Phone access is still on; turn it off with `atlas phone off`.")
    except Exception:  # noqa: BLE001 - the note must not break uninstall
        pass
    return lines


def service_status(settings, *, runner: Runner | None = None, home: Path | None = None,
                   platform_name: str | None = None, uid: int | None = None) -> str:
    """The state of the background service, in plain English.

    It does: say installed or not, running or not, since when, the
    cockpit's address, whether Atlas is suspended, and where the log is.
    It refuses: nothing — a record it can't read costs it the "since"
    line, not the whole answer. It must never: show the login token, raw
    service-manager output, a field name, or JSON.
    """
    run = runner or default_runner
    home = Path(home) if home is not None else Path.home()
    name = platform_name or effective_platform()
    uid = current_uid() if uid is None else uid
    try:
        manifest = read_manifest(settings)
    except ServiceError:
        manifest = None  # telling the truth must not fail on a bad record
    if name == "darwin":
        installed, running_text = status_macos(runner=run, home=home, uid=uid)
    elif name == "linux":
        installed, running_text = status_linux(runner=run, home=home)
    elif name == "win32":
        installed, running_text = status_windows(settings, runner=run)
    else:
        installed, running_text = False, "not running"
    if running_text == "not running" and service_lock_held(settings):
        running_text = ("running (the service Atlas runs at login)"
                        if lock_owner(settings) == "service" else
                        "running (started by hand, not by the service manager)")
    lines: list[str] = []
    if installed:
        since = format_when(float(manifest["installed_at"])) if manifest and isinstance(
            manifest.get("installed_at"), (int, float)) else None
        lines.append(f"Start at login: installed" + (f" (since {since})" if since else ""))
    else:
        lines.append("Start at login: not installed — run `atlas service install` to set it up")
    lines.append(f"Background service: {running_text}" if installed
                 else "Background service: not running")
    lines.append(f"Cockpit: {cockpit_address(settings)} — open it in your browser; the first "
                 "time it asks for the login token (`atlas web --print-login` shows the link)")
    current = suspension.status(settings)
    if current.suspended:
        lines.append(f"Atlas is suspended since {format_when(current.since)}: {current.reason}")
    else:
        lines.append("Atlas is not suspended")
    lines.append(f"Log: {log_path(settings)}")
    return "\n".join(lines)
