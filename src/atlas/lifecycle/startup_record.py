"""Startup-entry snapshotting around shell commands (L2b).

Before and after ``shell_run`` executes, Atlas snapshots startup locations for this platform
(LaunchAgents, systemd user units, autostart, Startup folder, shell rc files, and ``.git/hooks``
inside workspace / allowed roots). Any file added or modified during the command is appended to
``state/startup-record.jsonl`` so Step 7 ("prove nothing is left") can detect and flag it.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any, Callable

from .._filelock import exclusive_lock
from ..platform.base import effective_platform

STARTUP_RECORD_FILENAME = "startup-record.jsonl"


def startup_record_path(settings) -> Path:
    return Path(settings.state_dir) / STARTUP_RECORD_FILENAME


def startup_locations(
    settings,
    *,
    home: Path | None = None,
    platform_name: str | None = None,
) -> tuple[list[Path], list[Path]]:
    """Return ``(startup_dirs, startup_files)`` to monitor on this platform."""
    h = Path(home) if home is not None else Path.home()
    plat = platform_name or effective_platform()

    dirs: list[Path] = []
    files: list[Path] = []

    if plat == "darwin":
        dirs.extend([
            h / "Library" / "LaunchAgents",
        ])
        files.extend([
            h / ".zshrc",
            h / ".zprofile",
            h / ".zshenv",
            h / ".bashrc",
            h / ".bash_profile",
            h / ".profile",
        ])
    elif plat == "linux":
        dirs.extend([
            h / ".config" / "systemd" / "user",
            h / ".config" / "autostart",
        ])
        files.extend([
            h / ".bashrc",
            h / ".zshrc",
            h / ".profile",
        ])
    elif plat == "win32":
        appdata = Path(os.environ.get("APPDATA", str(h / "AppData" / "Roaming")))
        dirs.extend([
            appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
        ])
        files.extend([
            h / "Documents" / "PowerShell" / "Microsoft.PowerShell_profile.ps1",
            h / "Documents" / "WindowsPowerShell" / "Microsoft.PowerShell_profile.ps1",
        ])

    # Git hooks inside workspace and every allowed root
    for root in settings.allowed_roots():
        hooks_dir = Path(root) / ".git" / "hooks"
        if hooks_dir.is_dir():
            dirs.append(hooks_dir)

    return dirs, files


def _file_fingerprint(path: Path) -> str:
    try:
        st = os.lstat(path)
        if os.path.islink(path):
            return f"link:{os.readlink(path)}"
        if not os.path.isfile(path) or st.st_size > 2 * 1024 * 1024:
            return f"stat:{st.st_size}:{st.st_mtime_ns}"
        h = hashlib.sha256(path.read_bytes()).hexdigest()
        return f"sha256:{h}"
    except OSError:
        return ""


def default_scheduler_reader() -> dict[str, str]:
    """Read current POSIX crontab and queued ``at`` job command bodies, flagging real query errors."""
    out: dict[str, str] = {"crontab": "", "atq": ""}
    if os.name == "nt":
        return out
    for key, argv in (("crontab", ["crontab", "-l"]), ("atq", ["atq"])):
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                out[key] = proc.stdout or ""
            else:
                err_low = (proc.stderr or "").lower()
                # Benign "no crontab for <user>" is simply empty; other errors are surfaced.
                if key == "crontab" and "no crontab" in err_low:
                    continue
                if err_low.strip():
                    out[f"{key}_error"] = proc.stderr.strip()
        except FileNotFoundError:
            pass
        except (OSError, subprocess.SubprocessError) as exc:
            out[f"{key}_error"] = str(exc)

    # `atq` lists job IDs/timestamps, not command bodies: inspect each queued job via `at -c <id>`.
    atq_lines = [ln.strip() for ln in (out.get("atq") or "").splitlines() if ln.strip()]
    if atq_lines:
        bodies: list[str] = [out["atq"]]
        at_errors: list[str] = []
        for ln in atq_lines:
            job_id = ln.split()[0]
            if not job_id.isdigit():
                continue
            try:
                cat = subprocess.run(
                    ["at", "-c", job_id],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5,
                    check=False,
                )
                if cat.returncode == 0:
                    bodies.append(f"--- at job {job_id} ---\n{cat.stdout or ''}")
                else:
                    at_errors.append(f"at -c {job_id}: {(cat.stderr or f'exit {cat.returncode}').strip()}")
            except (OSError, subprocess.SubprocessError) as exc:
                at_errors.append(f"at -c {job_id}: {exc}")
        out["atq"] = "\n".join(bodies)
        if at_errors and not out.get("atq_error"):
            out["atq_error"] = "; ".join(at_errors)
    return out


def snapshot_startup_entries(
    settings,
    *,
    home: Path | None = None,
    platform_name: str | None = None,
    scheduler_reader: Callable[[], dict[str, str]] | None = None,
) -> dict[str, str]:
    """Snapshot all monitored startup files and scheduler entries into ``{key: fingerprint}``."""
    dirs, files = startup_locations(settings, home=home, platform_name=platform_name)
    snap: dict[str, str] = {}

    for d in dirs:
        if not d.is_dir():
            continue
        try:
            for entry in d.iterdir():
                if entry.name.endswith(".sample"):
                    continue
                key = str(entry.parent.resolve(strict=False) / entry.name)
                fp = _file_fingerprint(entry)
                if fp:
                    snap[key] = fp
        except OSError:
            continue

    for f in files:
        if os.path.lexists(f):
            key = str(f.parent.resolve(strict=False) / f.name)
            fp = _file_fingerprint(f)
            if fp:
                snap[key] = fp

    reader = scheduler_reader or default_scheduler_reader
    try:
        sched = reader() or {}
    except Exception:  # noqa: BLE001
        sched = {}
    for sname, body in sched.items():
        if isinstance(body, str) and body.strip():
            snap[f"scheduler:{sname}"] = "sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest()

    return snap


def diff_and_record_startup_entries(
    settings,
    before: dict[str, str],
    after: dict[str, str],
    *,
    command_label: str = "shell_run",
) -> list[dict[str, Any]]:
    """Record any startup entries added or changed between ``before`` and ``after``."""
    added: list[dict[str, Any]] = []
    now = time.time()
    for path, fp in sorted(after.items()):
        if path not in before:
            added.append({"ts": now, "kind": "added", "path": path, "fingerprint": fp, "source": command_label})
        elif before[path] != fp:
            added.append({
                "ts": now,
                "kind": "modified",
                "path": path,
                "fingerprint": fp,
                "before_fingerprint": before[path],
                "source": command_label,
            })

    if added and settings is not None:
        try:
            state_dir = Path(settings.state_dir)
            state_dir.mkdir(parents=True, exist_ok=True)
            rec = startup_record_path(settings)
            with exclusive_lock(state_dir / ".startup-record.lock"):
                with rec.open("a", encoding="utf-8") as fh:
                    for row in added:
                        fh.write(json.dumps(row, sort_keys=True) + "\n")
                if os.name != "nt":
                    try:
                        os.chmod(rec, 0o600)
                    except OSError:
                        pass
        except OSError:
            pass
    return added


def read_startup_records(settings) -> list[dict[str, Any]]:
    p = startup_record_path(settings)
    if not p.exists():
        return []
    out: list[dict[str, Any]] = []
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
                if isinstance(row, dict) and "path" in row:
                    out.append(row)
            except ValueError:
                continue
    except OSError:
        return []
    return out
