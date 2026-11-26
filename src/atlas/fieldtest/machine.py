"""Machine fingerprint for fieldtest results.

The hostname is hashed (sha256, first 8 hex chars), never stored raw.
"""

from __future__ import annotations

import hashlib
import os
import platform as pyplatform
import shutil
import socket
import subprocess
import sys
from pathlib import Path


def is_admin() -> bool:
    """True when running as root (POSIX) or Administrator (Windows)."""
    if os.name == "nt":
        try:
            import ctypes  # noqa: PLC0415 - lazy so non-Windows never loads it
        except ImportError:
            return False
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except OSError:
            return False
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return False
    try:
        return bool(geteuid() == 0)
    except OSError:
        return False


_SHELLS = ("bash", "dash", "zsh", "pwsh", "powershell", "cmd")


def _shell_version(shell: str, exe: str) -> str:
    """Best-effort version string for one found shell (first line, capped)."""
    if shell in ("bash", "dash", "zsh"):
        argv = [exe, "--version"]
    elif shell in ("pwsh", "powershell"):
        argv = [exe, "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"]
    else:  # cmd
        argv = [exe, "/c", "ver"]
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return "found"
    out = (proc.stdout or proc.stderr or "").strip().splitlines()
    if not out:
        return "found"
    return out[0][:200]


def find_shells() -> dict[str, str]:
    """Every known shell on PATH, mapped to its version string."""
    found: dict[str, str] = {}
    for shell in _SHELLS:
        exe = shutil.which(shell)
        if exe is None:
            continue
        found[shell] = _shell_version(shell, exe)
    return found


def atlas_commit() -> str | None:
    """The Atlas git commit, or None when unavailable (not a checkout)."""
    here = Path(__file__).resolve()
    for parent in (here.parent, *here.parents):
        if (parent / ".git").exists():
            try:
                proc = subprocess.run(
                    ["git", "rev-parse", "HEAD"],
                    cwd=str(parent),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5,
                )
            except (OSError, subprocess.SubprocessError):
                return None
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip()[:40]
            return None
    return None


def hostname_hash() -> str:
    """First 8 hex chars of sha256(hostname). Never the raw hostname."""
    try:
        name = socket.gethostname()
    except OSError:
        name = "unknown"
    return hashlib.sha256(name.encode("utf-8")).hexdigest()[:8]


def fingerprint(label: str | None = None) -> dict:
    """One JSON-safe machine fingerprint for a fieldtest run."""
    resolved = label or os.environ.get("ATLAS_FIELDTEST_LABEL") or "local"
    return {
        "label": resolved,
        "os": {
            "system": pyplatform.system(),
            "release": pyplatform.release(),
            "version": pyplatform.version(),
            "arch": pyplatform.machine(),
        },
        "python": sys.version.split()[0],
        "shells": find_shells(),
        "atlas_commit": atlas_commit(),
        "is_admin": is_admin(),
        "hostname_hash": hostname_hash(),
    }
