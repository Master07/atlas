"""`atlas service install|uninstall|status` (phase 4c).

One per-user service entry per platform: a launchd agent on macOS, a systemd
user unit on Linux, a Task Scheduler task on Windows. Never root, never a
daemon. Everything the service manager is asked to do goes through the
injectable runner from `service.common`; install records what it wrote in a
small manifest in the state folder, written last, and uninstall removes
only what the manifest records, only inside the expected folders.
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
)

_PLIST_NAME = f"{LABEL}.plist"


# --- helpers -------------------------------------------------------------------


def _when(ts: float | None) -> str:
    return time.strftime("%d %b %Y, %H:%M", time.localtime(ts)) if ts else "unknown"


def _check_allowed(settings, euid: int) -> None:
    """Rules 1 and 2, before anything is written or any manager is called."""
    if os.name != "nt" and hasattr(os, "geteuid") and euid == 0:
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


def _allowed_roots(home: Path, settings) -> list[Path]:
    return [
        home / "Library" / "LaunchAgents",
        home / ".config" / "systemd" / "user",
        Path(settings.state_dir),
    ]


def _within(path: Path, roots: list[Path]) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    for root in roots:
        try:
            base = root.resolve()
        except OSError:
            base = root
        if resolved == base or base in resolved.parents:
            return True
    return False


def _remove_recorded(settings, manifest: dict | None, fallback: list[Path],
                     home: Path) -> list[str]:
    """Remove each recorded file (only inside the expected folders), then
    the manifest itself. Returns the lines to show the user."""
    lines: list[str] = []
    files = []
    if manifest is not None:
        raw = manifest.get("files")
        if isinstance(raw, list):
            files = [Path(f) for f in raw if isinstance(f, str)]
    if not files:
        files = [p for p in fallback if p.exists()]
    roots = _allowed_roots(home, settings)
    for path in files:
        if not _within(path, roots):
            lines.append(f"Kept {path}: it is outside the folders Atlas installs into.")
            continue
        try:
            path.unlink()
            lines.append(f"Removed {path}")
        except FileNotFoundError:
            pass  # already gone: fine
        except OSError:
            lines.append(f"Couldn't remove {path}; remove it yourself if you want it gone.")
    try:
        manifest_path(settings).unlink()
        lines.append(f"Removed {manifest_path(settings)}")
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
    running = code == 0
    detail = ""
    if running:
        pid = None
        for line in out.splitlines():
            stripped = line.strip()
            if stripped.startswith("pid ="):
                try:
                    pid = int(stripped.split("=", 1)[1].strip())
                except ValueError:
                    pid = None
        detail = f" (process {pid})" if pid else ""
    return installed, f"running{detail}" if running else "not running"


# --- the three commands, every platform -------------------------------------------


def install_service(settings, *, runner: Runner | None = None, home: Path | None = None,
                    platform_name: str | None = None, executable: str | None = None,
                    euid: int | None = None, uid: int | None = None,
                    which=None) -> list[str]:
    """Install the per-user service entry. Returns the lines to show."""
    run = runner or default_runner
    home = Path(home) if home is not None else Path.home()
    name = platform_name or effective_platform()
    executable = executable or sys.executable
    _check_allowed(settings, current_euid() if euid is None else euid)
    Path(settings.state_dir).mkdir(parents=True, exist_ok=True)
    if name == "darwin":
        return _install_macos(settings, runner=run, home=home, executable=executable,
                              uid=current_uid() if uid is None else uid,
                              which=which or shutil.which)
    if name == "linux":
        return _install_linux(settings, runner=run, home=home, executable=executable)
    if name == "win32":
        return _install_windows(settings, runner=run, home=home, executable=executable)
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
    return lines or ["Atlas is not set to start at login; nothing to remove."]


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


# --- Linux and Windows (section 4 fills these in) ---------------------------------


def _install_linux(settings, *, runner: Runner, home: Path, executable: str) -> list[str]:
    raise ServiceError("Starting Atlas at login isn't available on Linux yet.")


def _install_windows(settings, *, runner: Runner, home: Path, executable: str) -> list[str]:
    raise ServiceError("Starting Atlas at login isn't available on Windows yet.")


def _status_linux(settings, *, runner: Runner, home: Path) -> tuple[bool, str]:
    return False, "not running"


def _status_windows(settings, *, runner: Runner, home: Path) -> tuple[bool, str]:
    return False, "not running"
