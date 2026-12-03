"""Shared pieces for `atlas service …` (phase 4c).

This module's one job is what every system shares: names and places, the
checks before anything is written, the one-Atlas lock, the file writing
and the record of what install wrote, and the service-manager runner.
The per-system files live in `macos`, `linux` and `windows`; the three
public commands live in `manage`. Helpers here are shared inside the
package (the package's stated interface is in `__init__`); no other
module reaches for a name that starts with an underscore.

Every call to launchctl, systemctl or schtasks goes through one runner —
`run(argv) -> (exit code, stdout)` — so tests use a fake and never touch
the real service manager. This file is just over 300 lines on purpose:
the record of what install wrote, and the check that uninstall follows
it exactly, stay together in one auditable place.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator

from .._filelock import try_exclusive_lock

LABEL = "dev.atlas.agent"          # the launchd label
UNIT_NAME = "atlas.service"        # the systemd user unit
TASK_NAME = "Atlas"                # the Task Scheduler task
MANIFEST_NAME = "service-manifest.json"
LOG_NAME = "service.log"
LOCK_NAME = "service.lock"
OWNER_NAME = "service-owner"

ALREADY_RUNNING = "Atlas is already running in the background. See `atlas service status`."
LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")


class ServiceError(ValueError):
    """A plain-English reason a service command was refused."""


# --- locations ---------------------------------------------------------------


def manifest_path(settings) -> Path:
    return Path(settings.state_dir) / MANIFEST_NAME


def log_path(settings) -> Path:
    return Path(settings.state_dir) / LOG_NAME


def lock_path(settings) -> Path:
    return Path(settings.state_dir) / LOCK_NAME


def cockpit_address(settings) -> str:
    host = settings.web.host
    shown = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"http://{shown}:{settings.web.port}"


def format_when(ts: float | None) -> str:
    """A moment for a status line, in plain words."""
    return time.strftime("%d %b %Y, %H:%M", time.localtime(ts)) if ts else "unknown"


def path_value(executable: str) -> str:
    """The search path a login file may carry: the program's own folder
    plus the usual system folders, and nothing from the caller's shell."""
    parts = [os.path.dirname(executable), "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
    out: list[str] = []
    for part in parts:
        if part and part not in out:
            out.append(part)
    return ":".join(out)


def external_drive_warning(executable: str) -> str | None:
    """The plain warning when Atlas lives on a drive that may be away."""
    if executable.startswith("/Volumes/"):
        return ("Note: Atlas lives on an external drive, so it won't start at login while "
                "that drive isn't connected.")
    return None


# --- checks before anything is written ---------------------------------------


def is_loopback(host: str) -> bool:
    return host.strip().lower() in LOOPBACK_HOSTS


def loopback_problem(settings) -> str | None:
    """The refusal when the cockpit isn't loopback-only, else None."""
    host = settings.web.host
    if is_loopback(host):
        return None
    return (
        f"Atlas won't start with web.host set to \"{host}\": while Atlas runs in the "
        "background the cockpit must stay on this computer. Set web.host to 127.0.0.1, "
        "::1 or localhost in config.toml."
    )


def check_allowed(settings, euid: int, platform_name: str | None = None) -> None:
    """The never-root and loopback-only checks, before anything is written
    or any manager is called. Root is a POSIX idea, so the refusal follows
    the platform being installed for (a simulated install for Windows has
    no root to refuse), not the OS this process happens to run on."""
    posix = platform_name != "win32" if platform_name is not None else os.name != "nt"
    if posix and euid == 0:
        raise ServiceError(
            "Don't run this as root (with sudo): Atlas starts at your login, as yourself. "
            "Run `atlas service install` again as yourself.")
    problem = loopback_problem(settings)
    if problem is not None:
        raise ServiceError(problem)


def refuse_control_characters(value: str, what: str) -> None:
    """Refuse a newline or control character in a value another program
    reads: there it would be read as new lines or new fields."""
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ServiceError(
            f"Atlas can't write the start-at-login file: the {what} has a newline or "
            "control character in it. Move Atlas or the workspace to a path without one.")


# --- one Atlas at a time (rule 9) ------------------------------------------------


def service_lock_held(settings) -> bool:
    """True while any Atlas process holds the instance lock."""
    try:
        with try_exclusive_lock(lock_path(settings)):
            return False
    except OSError:
        return True


def owner_path(settings) -> Path:
    """The small record of who holds the lock: the managed service or a
    hand-started command. Written only while the lock is held."""
    return Path(settings.state_dir) / OWNER_NAME


def lock_owner(settings) -> str | None:
    """The role holding the lock (`service` or `hand`), or None. A stale
    record left by a killed process names nobody: each new holder writes
    its own role as soon as it takes the lock, before install can look."""
    try:
        text = owner_path(settings).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return text or None


def _write_lock_owner(settings, role: str) -> None:
    try:
        owner_path(settings).write_text(role + "\n", encoding="utf-8")
    except OSError:
        pass  # the lock itself is the guard; the record only advises install


def _clear_lock_owner(settings, role: str) -> None:
    if lock_owner(settings) != role:
        return
    try:
        owner_path(settings).unlink()
    except OSError:
        pass


@contextmanager
def hold_service_lock(settings, role: str = "hand") -> Iterator[None]:
    """Hold the instance lock for a whole run, or raise the already-running
    refusal. ``role`` records who holds it while it is held — `service`
    for the background process install manages, `hand` for a command the
    user started — so a repeat install can tell the two apart. The lock
    and its record are both released on every way out of the block."""
    try:
        with try_exclusive_lock(lock_path(settings)):
            _write_lock_owner(settings, role)
            try:
                yield
            finally:
                _clear_lock_owner(settings, role)
    except ServiceError:
        raise
    except OSError:
        raise ServiceError(ALREADY_RUNNING) from None


# --- writing files and the record of what was written ----------------------------


def atomic_write(path: Path, data: bytes, mode: int = 0o644, check=None) -> Path:
    """Write `data` to a temp file in the same folder, then rename it over
    `path`. When `check` is given it runs on the temp file before the
    rename, and anything it raises leaves `path` exactly as it was.
    File modes are set only where the system has them."""
    import tempfile

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".writing", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        if os.name != "nt":
            os.chmod(tmp, mode)
        if check is not None:
            check(tmp)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return Path(tmp)


def write_manifest(settings, *, platform_name: str, files: list[Path],
                   executable: str, now_fn=None) -> None:
    """Record what install wrote, last. Holds no secret: the system, the
    files, the program, the log, and when (`now_fn` is the clock seam)."""
    record = {
        "version": 1,
        "platform": platform_name,
        "label": LABEL,
        "files": [str(p) for p in files],
        "log": str(log_path(settings)),
        "python": executable,
        "installed_at": (now_fn or time.time)(),
    }
    atomic_write(manifest_path(settings),
                 json.dumps(record, indent=1).encode("utf-8"))


def read_manifest(settings) -> dict | None:
    """The install record, or None when there is none. A record that isn't
    readable JSON is refused, never followed."""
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


def validate_manifest_files(settings, manifest: dict) -> list[Path]:
    """The recorded files, or a refusal. Checked before the service is
    stopped, so a record that isn't readable stops and removes nothing."""
    raw = manifest.get("files")
    if not isinstance(raw, list) or not raw or any(
            not isinstance(entry, str) for entry in raw):
        raise ServiceError(
            "The service record isn't readable, so nothing was removed. "
            f"It is at {manifest_path(settings)}.")
    return [Path(entry) for entry in raw]


def remove_recorded_files(settings, manifest: dict | None, fallback: list[Path],
                          expected: list[Path]) -> list[str]:
    """Remove each recorded file — only an exact file install writes,
    never a link or through a linked folder — then the record itself.
    Every entry is decided before anything is removed. Returns the lines
    to show the user."""
    if manifest is not None:
        files = validate_manifest_files(settings, manifest)
    else:
        files = [p for p in fallback if p.exists()]
    allowed = set()
    for candidate in expected:
        try:
            allowed.add(candidate.resolve())
        except OSError:
            allowed.add(candidate)
    decisions: list[tuple[Path, str | None]] = []
    for path in files:
        if path.is_symlink():
            decisions.append((path, f"Kept {path}: it is a link, so Atlas won't remove it."))
            continue
        if path.parent.name in ("LaunchAgents", "user") and path.parent.is_symlink():
            decisions.append((path, f"Kept {path}: its folder is a link, so Atlas won't remove it."))
            continue
        try:
            resolved = path.resolve()
        except OSError:
            resolved = path
        if resolved not in allowed:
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


# --- the service-manager runner ---------------------------------------------------


Runner = Callable[[list[str]], "tuple[int, str]"]


def default_runner(argv: list[str]) -> tuple[int, str]:
    """The real runner: one service-manager call, output captured.

    A manager that is missing, fails to start, or hangs past the timeout
    is a failed call ``(1, "")``, never an exception: callers turn a failed
    call into a plain-English refusal.
    """
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,  # noqa: S603 - fixed argv from the manage code
                              encoding="utf-8", errors="replace", timeout=60)
    except (OSError, subprocess.SubprocessError):
        return 1, ""
    return proc.returncode, proc.stdout or ""


def current_uid() -> int:
    """This user's id, or 0 where the system has none (Windows)."""
    return os.getuid() if hasattr(os, "getuid") else 0


def current_euid() -> int:
    """This user's effective id, or -1 where the system has none, so a
    root check (`== 0`) simply never fires there."""
    return os.geteuid() if hasattr(os, "geteuid") else -1
