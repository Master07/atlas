from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Literal, Protocol, runtime_checkable

import psutil
from platformdirs import user_config_dir, user_data_dir, user_state_dir
from send2trash import send2trash

try:  # mss needs a display to *use*, but should import headlessly
    import mss
except Exception:  # noqa: BLE001 - screenshots become unavailable, nothing else breaks
    mss = None

ALL_PLATFORMS = frozenset({"darwin", "win32", "linux"})
PlatformName = Literal["darwin", "win32", "linux"]

APP_NAME = "atlas"


class PolicyError(ValueError):
    """A path (or argument) that is rejected outright by the policy layer."""


def _expand_short_name(s: str) -> str:
    """Resolve Windows 8.3 short names (PROGRA~1) to their long form."""
    try:
        import ctypes
        from ctypes import wintypes
    except Exception:  # noqa: BLE001 - not on Windows
        return s
    try:
        get_long = ctypes.windll.kernel32.GetLongPathNameW
        get_long.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
        get_long.restype = wintypes.DWORD
        buf = ctypes.create_unicode_buffer(32768)
        if get_long(s, buf, len(buf)):
            return buf.value
    except Exception:  # noqa: BLE001 - best effort
        pass
    return s


def normpath(p: str | Path) -> Path:
    """The single normaliser every policy check uses (DESIGN_V2 §1.3).

    Expands ~ and env vars, rejects Windows device/long-path prefixes and alternate
    data streams, resolves symlinks/junctions, and case-folds on Windows (and macOS,
    whose default APFS volume is case-insensitive).
    """
    s = os.path.expandvars(os.path.expanduser(str(p)))
    if os.name == "nt":
        if s.startswith(("\\\\?\\", "\\\\.\\")):
            raise PolicyError("device/long-path prefix")
        if re.search(r"^[A-Za-z]:.*:", s):
            raise PolicyError("alternate data stream")
        s = _expand_short_name(s)
    path = Path(s).resolve(strict=False)
    if os.name == "nt":
        return Path(os.path.normcase(str(path)))  # lowercases + backslashes
    if sys.platform == "darwin":
        return Path(str(path).lower())  # APFS default volume is case-insensitive
    return path


# Hard-deny shell patterns shared by every platform. (compiled pattern, label)
COMMON_DANGEROUS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsudo\b"), "sudo (privilege escalation)"),
    (re.compile(r"\bdd\s+if="), "raw disk write (dd)"),
    (re.compile(r"\bmkfs(\.\w+)?\b"), "filesystem format"),
    (re.compile(r":\(\)\s*\{"), "fork bomb"),
    (re.compile(r">\s*/dev/(disk|rdisk|sd)"), "raw device write"),
    (
        re.compile(
            r"\|\s*(?:[\w./-]*/)?(?:env\s+)?"
            r"(?:sh|bash|zsh|dash|ksh|python[0-9.]*|perl|ruby|node|php)\b",
            re.IGNORECASE,
        ),
        "pipe-to-shell/interpreter",
    ),
    (
        re.compile(r"\b(shutdown|reboot|halt|diskutil\s+erase)\b"),
        "destructive system command",
    ),
)

# Paths no platform should ever touch (DESIGN_V2 §1.6).
COMMON_DENY: tuple[str, ...] = (
    "~/.ssh",
    "~/.aws",
    "~/.gnupg",
    "~/.kube",
    "~/.docker",
    "~/.netrc",
    "~/.git-credentials",
    "~/.npmrc",
    "~/.pypirc",
    "~/.config/gh",
    "~/.openclaw",  # holds plaintext bot/gateway/API credentials
)


@runtime_checkable
class Platform(Protocol):
    name: PlatformName

    def config_dir(self) -> Path: ...
    def state_dir(self) -> Path: ...
    def data_dir(self) -> Path: ...
    def default_deny_paths(self) -> list[Path]: ...
    def shell_argv(self, command: str) -> list[str]: ...
    def dangerous_shell_patterns(self) -> list[tuple[re.Pattern[str], str]]: ...
    def trash(self, path: Path) -> str: ...
    def screenshot(self, path: Path, app: str | None = None) -> str: ...
    def list_apps(self) -> list[str]: ...


class BasePlatform:
    """Shared, cross-platform implementation; concrete platforms override the odd bit."""

    name: PlatformName = "linux"

    def config_dir(self) -> Path:
        return Path(user_config_dir(APP_NAME))

    def state_dir(self) -> Path:
        return Path(user_state_dir(APP_NAME))

    def data_dir(self) -> Path:
        return Path(user_data_dir(APP_NAME))

    def default_deny_paths(self) -> list[Path]:
        return [Path(p) for p in COMMON_DENY] + [self.config_dir(), self.state_dir()]

    def shell_argv(self, command: str) -> list[str]:
        return ["/bin/sh", "-c", command]

    def dangerous_shell_patterns(self) -> list[tuple[re.Pattern[str], str]]:
        return list(COMMON_DANGEROUS)

    def trash(self, path: Path) -> str:
        send2trash(str(path))
        return f"moved {path} to Trash"

    def screenshot(self, path: Path, app: str | None = None) -> str:
        if mss is None:
            raise RuntimeError("mss is not available — cannot capture the screen")
        out = Path(path).expanduser()
        out.parent.mkdir(parents=True, exist_ok=True)
        with mss.mss() as sct:
            sct.shot(mon=1, output=str(out))
        return f"saved screenshot to {out}"

    def list_apps(self) -> list[str]:
        names = {
            entry.info.get("name")
            for entry in psutil.process_iter(["name"])
            if entry.info.get("name")
        }
        return sorted(names)
