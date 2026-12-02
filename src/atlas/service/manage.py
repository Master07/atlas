"""`atlas service install|uninstall|status` (phase 4c).

One per-user service entry per platform: a launchd agent on macOS, a systemd
user unit on Linux, a Task Scheduler task on Windows. Never root, never a
daemon. Everything the service manager is asked to do goes through the
injectable runner from `service.common`; install records what it wrote in a
small manifest in the state folder, written last, and uninstall removes
only the exact files install writes, never a link.
"""
from __future__ import annotations

import json
import os
import plistlib
import shutil
import sys
import time
from pathlib import Path

from ..lifecycle import suspension
from ..platform.base import effective_platform
from .common import (
    ALREADY_RUNNING,
    LABEL,
    MANIFEST_NAME,
    TASK_NAME,
    UNIT_NAME,
    Runner,
    ServiceError,
    cockpit_address,
    current_euid,
    current_uid,
    default_runner,
    log_path,
    loopback_problem,
    manifest_path,
    service_lock_held,
)

_PLIST_NAME = f"{LABEL}.plist"


# --- helpers -------------------------------------------------------------------


def _when(ts: float | None) -> str:
    return time.strftime("%d %b %Y, %H:%M", time.localtime(ts)) if ts else "unknown"


def _check_allowed(settings, euid: int, platform_name: str | None = None) -> None:
    """Rules 1 and 2, before anything is written or any manager is called.

    Root is a POSIX idea, so the refusal follows the platform being
    installed for (a simulated install for Windows has no root to refuse),
    not the OS this process happens to run on.
    """
    posix = platform_name != "win32" if platform_name is not None else os.name != "nt"
    if posix and euid == 0:
        raise ServiceError(
            "Don't run this as root (with sudo): Atlas starts at your login, as yourself. "
            "Run `atlas service install` again as yourself.")
    problem = loopback_problem(settings)
    if problem is not None:
        raise ServiceError(problem)


def _path_value(executable: str) -> str:
    parts = [os.path.dirname(executable), "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
    out: list[str] = []
    for part in parts:
        if part and part not in out:
            out.append(part)
    return ":".join(out)


def _external_drive_warning(executable: str) -> str | None:
    if executable.startswith("/Volumes/"):
        return ("Note: Atlas lives on an external drive, so it won't start at login while "
                "that drive isn't connected.")
    return None


def _atomic_write(path: Path, data: bytes, mode: int = 0o644) -> Path:
    """Write `data` to a temp file in the same folder, then rename it over
    `path`. Returns the temp path used (already renamed away)."""
    import tempfile

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".writing", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        if os.name != "nt":
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return Path(tmp)


def _write_manifest(settings, *, platform_name: str, files: list[Path],
                    executable: str) -> None:
    record = {
        "version": 1,
        "platform": platform_name,
        "label": LABEL,
        "files": [str(p) for p in files],
        "log": str(log_path(settings)),
        "python": executable,
        "installed_at": time.time(),
    }
    _atomic_write(manifest_path(settings),
                  json.dumps(record, indent=1).encode("utf-8"))


def _read_manifest(settings) -> dict | None:
    """The install record, or None when there is none. A record that isn't
    valid JSON is refused, never followed."""
    path = manifest_path(settings)
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError:
        raise ServiceError("The service record couldn't be read, so nothing was removed.") from None
    try:
        data = json.loads(raw)
    except ValueError:
        raise ServiceError(
            "The service record isn't readable, so nothing was removed. "
            f"It is at {path}.") from None
    if not isinstance(data, dict):
        raise ServiceError("The service record isn't readable, so nothing was removed.")
    return data


def _expected_files(home: Path, settings) -> list[Path]:
    """The only files install ever writes, by exact path: one service entry
    per platform plus the record of the install itself."""
    return [plist_path(home), unit_path(home), task_xml_path(settings),
            manifest_path(settings)]


def _remove_recorded(settings, manifest: dict | None, fallback: list[Path],
                     home: Path) -> list[str]:
    """Remove each recorded file — only an exact file install writes, never
    a link — then the manifest itself. The whole record is checked before
    anything is removed. Returns the lines to show the user."""
    if manifest is not None:
        raw = manifest.get("files")
        if not isinstance(raw, list) or not raw or any(
                not isinstance(entry, str) for entry in raw):
            raise ServiceError(
                "The service record isn't readable, so nothing was removed. "
                f"It is at {manifest_path(settings)}.")
        files = [Path(entry) for entry in raw]
    else:
        files = [p for p in fallback if p.exists()]
    expected = set()
    for candidate in _expected_files(home, settings):
        try:
            expected.add(candidate.resolve())
        except OSError:
            expected.add(candidate)
    # Decide every entry first; only then remove anything.
    decisions: list[tuple[Path, str | None]] = []
    for path in files:
        if path.is_symlink():
            decisions.append((path, f"Kept {path}: it is a link, so Atlas won't remove it."))
            continue
        try:
            resolved = path.resolve()
        except OSError:
            resolved = path
        if resolved not in expected:
            decisions.append((path, f"Kept {path}: it is not a file Atlas's install writes."))
        else:
            decisions.append((path, None))
    lines: list[str] = []
    for path, kept in decisions:
        if kept is not None:
            lines.append(kept)
            continue
        try:
            path.unlink()
            lines.append(f"Removed {path}")
        except FileNotFoundError:
            pass  # already gone: fine
        except OSError:
            lines.append(f"Couldn't remove {path}; remove it yourself if you want it gone.")
    record = manifest_path(settings)
    if record.is_symlink():
        lines.append(f"Kept {record}: it is a link, so Atlas won't remove it.")
    else:
        try:
            record.unlink()
            lines.append(f"Removed {record}")
        except FileNotFoundError:
            pass
    return lines


# --- macOS: a launchd agent ------------------------------------------------------


def plist_path(home: Path) -> Path:
    return home / "Library" / "LaunchAgents" / _PLIST_NAME


def build_plist(settings, *, executable: str) -> bytes:
    data = {
        "Label": LABEL,
        "ProgramArguments": [executable, "-m", "atlas", "service", "run"],
        "WorkingDirectory": str(settings.workspace),
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": 30,
        "StandardOutPath": str(log_path(settings)),
        "StandardErrorPath": str(log_path(settings)),
        "EnvironmentVariables": {"PATH": _path_value(executable)},
    }
    return plistlib.dumps(data)


def _install_macos(settings, *, runner: Runner, home: Path, executable: str,
                   uid: int, which) -> list[str]:
    target = plist_path(home)
    domain = f"gui/{uid}"
    runner(["launchctl", "bootout", f"{domain}/{LABEL}"])  # not loaded yet is fine (exit 3)
    import tempfile

    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".writing", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(build_plist(settings, executable=executable))
        if os.name != "nt":
            os.chmod(tmp, 0o644)
        if which("plutil"):
            code, _out = runner(["/usr/bin/plutil", "-lint", tmp])
            if code != 0:
                raise ServiceError("The file for starting Atlas at login didn't pass its check, "
                                   "so it wasn't installed.")
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    code, _out = runner(["launchctl", "bootstrap", domain, str(target)])
    if code != 0:
        raise ServiceError("macOS couldn't start Atlas. The login file was written; "
                           "try `atlas service uninstall`, then install again.")
    _write_manifest(settings, platform_name="darwin", files=[target], executable=executable)
    lines = [
        f"Wrote {target}",
        "Atlas will now start when you log in, and keep running in the background.",
        f"Open the cockpit at {cockpit_address(settings)} — the first time, it asks for the "
        "login token; get the login link any time with `atlas web --print-login`.",
        f"Log: {log_path(settings)}",
    ]
    warning = _external_drive_warning(executable)
    if warning:
        lines.insert(1, warning)
    return lines


def _status_macos(settings, *, runner: Runner, home: Path, uid: int,
                  manifest: dict | None) -> tuple[bool, str]:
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
    # Loaded is not running: only a live process (a pid, or state = running)
    # counts. A crashed agent waiting to be restarted says so plainly.
    running = code == 0 and (pid is not None or state == "running")
    if running:
        return installed, f"running (process {pid})" if pid else "running"
    if installed and code == 0:
        return installed, "set to start but not running right now (it will be restarted)"
    return installed, "not running"


# --- the three commands, every platform -------------------------------------------


def install_service(settings, *, runner: Runner | None = None, home: Path | None = None,
                    platform_name: str | None = None, executable: str | None = None,
                    euid: int | None = None, uid: int | None = None,
                    which=None, username: str | None = None) -> list[str]:
    """Install the per-user service entry. Returns the lines to show."""
    run = runner or default_runner
    home = Path(home) if home is not None else Path.home()
    name = platform_name or effective_platform()
    executable = executable or sys.executable
    _check_allowed(settings, current_euid() if euid is None else euid, name)
    if service_lock_held(settings):
        # A hand-started Atlas (or the service itself) is already running:
        # starting another would mean two schedulers and two bots.
        raise ServiceError(ALREADY_RUNNING)
    Path(settings.state_dir).mkdir(parents=True, exist_ok=True)
    if name == "darwin":
        return _install_macos(settings, runner=run, home=home, executable=executable,
                              uid=current_uid() if uid is None else uid,
                              which=which or shutil.which)
    if name == "linux":
        return _install_linux(settings, runner=run, home=home, executable=executable)
    if name == "win32":
        return _install_windows(settings, runner=run, home=home, executable=executable,
                                username=username)
    raise ServiceError(f"Starting Atlas at login isn't available on {name} yet.")


def uninstall_service(settings, *, runner: Runner | None = None, home: Path | None = None,
                      platform_name: str | None = None, uid: int | None = None) -> list[str]:
    """Stop the service and remove everything install wrote. Returns lines."""
    run = runner or default_runner
    home = Path(home) if home is not None else Path.home()
    manifest = _read_manifest(settings)  # raises on a record that isn't JSON
    name = platform_name or (manifest or {}).get("platform") or effective_platform()
    uid = current_uid() if uid is None else uid
    fallback = [plist_path(home), home / ".config" / "systemd" / "user" / UNIT_NAME,
                Path(settings.state_dir) / "atlas-service-task.xml"]
    present = manifest is not None or any(p.exists() for p in fallback)
    if name == "darwin":
        if present:
            run(["launchctl", "bootout", f"gui/{uid}/{LABEL}"])  # exit 3 (not loaded) is fine
    elif name == "linux":
        if present:
            run(["systemctl", "--user", "disable", "--now", UNIT_NAME])
    elif name == "win32":
        if present:
            run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])
    if not present:
        return ["Atlas is not set to start at login; nothing to remove."]
    lines = _remove_recorded(settings, manifest, fallback, home)
    if name == "linux":
        run(["systemctl", "--user", "daemon-reload"])
    lines.append(f"Kept the log at {log_path(settings)}; delete it if you don't need it.")
    return lines


def service_status(settings, *, runner: Runner | None = None, home: Path | None = None,
                   platform_name: str | None = None, uid: int | None = None) -> str:
    """Plain English: installed or not, running or not, since when, the
    cockpit's address, whether Atlas is suspended, and where the log is.
    Never the login token, never raw service-manager output."""
    run = runner or default_runner
    home = Path(home) if home is not None else Path.home()
    name = platform_name or effective_platform()
    uid = current_uid() if uid is None else uid
    manifest = _read_manifest(settings)
    if name == "darwin":
        installed, running_text = _status_macos(settings, runner=run, home=home, uid=uid,
                                                manifest=manifest)
    elif name == "linux":
        installed, running_text = _status_linux(settings, runner=run, home=home)
    elif name == "win32":
        installed, running_text = _status_windows(settings, runner=run, home=home)
    else:
        installed, running_text = False, "not running"
    if running_text == "not running" and service_lock_held(settings):
        running_text = "running (started by hand, not by the service manager)"
    lines: list[str] = []
    if installed:
        since = _when(float(manifest["installed_at"])) if manifest and isinstance(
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
        lines.append(f"Atlas is suspended since {_when(current.since)}: {current.reason}")
    else:
        lines.append("Atlas is not suspended")
    lines.append(f"Log: {log_path(settings)}")
    return "\n".join(lines)


# --- Linux: a systemd user unit ---------------------------------------------------


def unit_path(home: Path) -> Path:
    return home / ".config" / "systemd" / "user" / UNIT_NAME


def _systemd_quote(value: str, what: str) -> str:
    """One systemd word in double quotes: backslash and quote escaped, a
    literal percent doubled so it is not read as a specifier. A newline or
    other control character would inject lines into the unit, so it refuses."""
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ServiceError(
            f"Atlas can't write the start-at-login file: the {what} has a newline or "
            "control character in it. Move Atlas or the workspace to a path without one.")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return f'"{escaped}"'


def build_unit(settings, *, executable: str) -> str:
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
        f"Environment=PATH={_systemd_quote(_path_value(executable), 'program path')}\n"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def _install_linux(settings, *, runner: Runner, home: Path, executable: str) -> list[str]:
    target = unit_path(home)
    # Stop the old process first: `enable --now` alone would leave it running
    # with the old file, so a repeat install must replace it, not stack.
    runner(["systemctl", "--user", "disable", "--now", UNIT_NAME])
    _atomic_write(target, build_unit(settings, executable=executable).encode("utf-8"))
    runner(["systemctl", "--user", "daemon-reload"])
    code, _out = runner(["systemctl", "--user", "enable", "--now", UNIT_NAME])
    if code != 0:
        raise ServiceError("systemd couldn't start Atlas. The unit file was written; "
                           "try `atlas service uninstall`, then install again.")
    _write_manifest(settings, platform_name="linux", files=[target], executable=executable)
    lines = [
        f"Wrote {target}",
        "Atlas will now start when you log in, and keep running in the background.",
        f"Open the cockpit at {cockpit_address(settings)} — the first time, it asks for the "
        "login token; get the login link any time with `atlas web --print-login`.",
        f"Log: {log_path(settings)}",
    ]
    warning = _external_drive_warning(executable)
    if warning:
        lines.insert(1, warning)
    return lines


def _status_linux(settings, *, runner: Runner, home: Path) -> tuple[bool, str]:
    installed = unit_path(home).exists()
    if not installed:
        return False, "not running"
    code, out = runner(["systemctl", "--user", "is-active", UNIT_NAME])
    running = code == 0 and out.strip() == "active"
    return True, "running" if running else "not running"


# --- Windows: a Task Scheduler task at logon ---------------------------------------


def task_xml_path(settings) -> Path:
    return Path(settings.state_dir) / "atlas-service-task.xml"


def build_task_xml(settings, *, executable: str, username: str) -> str:
    from xml.sax.saxutils import escape as xml_escape

    user = xml_escape(username)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        "  <RegistrationInfo>\n"
        "    <Description>Atlas: starts at login and keeps running in the background.</Description>\n"
        "  </RegistrationInfo>\n"
        "  <Triggers>\n"
        "    <LogonTrigger>\n"
        "      <Enabled>true</Enabled>\n"
        f"      <UserId>{user}</UserId>\n"
        "    </LogonTrigger>\n"
        "  </Triggers>\n"
        "  <Principals>\n"
        '    <Principal id="Author">\n'
        f"      <UserId>{user}</UserId>\n"
        "      <LogonType>InteractiveToken</LogonType>\n"
        "      <RunLevel>LeastPrivilege</RunLevel>\n"
        "    </Principal>\n"
        "  </Principals>\n"
        "  <Settings>\n"
        "    <RestartOnFailure>\n"
        "      <Interval>PT5M</Interval>\n"
        "      <Count>3</Count>\n"
        "    </RestartOnFailure>\n"
        "  </Settings>\n"
        '  <Actions Context="Author">\n'
        "    <Exec>\n"
        f"      <Command>{xml_escape(executable)}</Command>\n"
        "      <Arguments>-m atlas service run</Arguments>\n"
        f"      <WorkingDirectory>{xml_escape(str(settings.workspace))}</WorkingDirectory>\n"
        "    </Exec>\n"
        "  </Actions>\n"
        "</Task>\n"
    )


def _install_windows(settings, *, runner: Runner, home: Path, executable: str,
                     username: str | None) -> list[str]:
    import getpass

    target = task_xml_path(settings)
    # End the old task first: /Create /F replaces the entry but a running
    # task would keep the old program, so a repeat install must restart it.
    runner(["schtasks", "/End", "/TN", TASK_NAME])
    _atomic_write(target, build_task_xml(
        settings, executable=executable, username=username or getpass.getuser()).encode("utf-8"))
    code, _out = runner(["schtasks", "/Create", "/XML", str(target), "/TN", TASK_NAME, "/F"])
    if code != 0:
        raise ServiceError("Windows couldn't set up Atlas to start at login. "
                           "Try `atlas service uninstall`, then install again.")
    code, _out = runner(["schtasks", "/Run", "/TN", TASK_NAME])
    if code != 0:
        raise ServiceError("Windows set up Atlas to start at login but couldn't start it now. "
                           "Try `atlas service uninstall`, then install again.")
    _write_manifest(settings, platform_name="win32", files=[target], executable=executable)
    return [
        f"Wrote {target} and registered the task",
        "Atlas will now start when you log in, and keep running in the background.",
        f"Open the cockpit at {cockpit_address(settings)} — the first time, it asks for the "
        "login token; get the login link any time with `atlas web --print-login`.",
        f"Log: {log_path(settings)}",
    ]


def _status_windows(settings, *, runner: Runner, home: Path) -> tuple[bool, str]:
    installed = task_xml_path(settings).exists()
    if not installed:
        return False, "not running"
    code, out = runner(["schtasks", "/Query", "/TN", TASK_NAME])
    running = False
    if code == 0:
        import re

        for line in out.splitlines():
            match = re.search(r"(?i)\bstatus\b\s*[:=]\s*(.+)", line)
            if match:
                # The field's whole value, compared exactly: "Not Running"
                # contains "Running" but is not running.
                value = match.group(1).strip().split("  ")[0].strip().rstrip(",")
                running = value.lower() == "running"
    return True, "running" if running else "not running"
