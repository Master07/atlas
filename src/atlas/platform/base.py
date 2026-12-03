from __future__ import annotations

import os
import re
import sys
import time
from contextvars import ContextVar
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from typing import Literal, Protocol, runtime_checkable

import psutil
from send2trash import send2trash

try:  # mss needs a display to *use*, but should import headlessly
    import mss
except Exception:  # noqa: BLE001 - screenshots become unavailable, nothing else breaks
    mss = None

ALL_PLATFORMS = frozenset({"darwin", "win32", "linux"})
PlatformName = Literal["darwin", "win32", "linux"]

APP_NAME = "atlas"


def _host_name() -> PlatformName:
    if sys.platform.startswith("darwin"):
        return "darwin"
    if sys.platform.startswith("win"):
        return "win32"
    return "linux"


def effective_platform() -> PlatformName:
    """The platform the policy layer should reason about (``ATLAS_PLATFORM`` override).

    Mirrors :func:`atlas.platform.current` exactly: no override uses the host, a known
    override selects it, and an unknown override falls back to ``linux`` — so ``normpath``
    semantics can never disagree with the deny pack / shell that is actually in use.
    """
    name = os.environ.get("ATLAS_PLATFORM", "").strip()
    if not name:
        return _host_name()
    if name in ALL_PLATFORMS:
        return name  # type: ignore[return-value]
    return "linux"


# --- Config / state locations -------------------------------------------------
# Candidates are computed from the *effective* platform (ATLAS_PLATFORM), never
# from host platformdirs: platformdirs dispatches on the host at import time, so
# consulting it under an override returns the wrong platform's paths. macOS and
# Linux primaries are the XDG-style paths Atlas has always used; an earlier (P1)
# build moved macOS config and state to ~/Library/Application Support/atlas, so
# that legacy directory still wins when the XDG one is absent. On Windows the
# primary is %LOCALAPPDATA%\atlas; the legacy candidates, in order, are
# %LOCALAPPDATA%\atlas\atlas (what base's platformdirs call returned),
# %APPDATA%\atlas (what DESIGN_V2 once named) and the XDG dirs (A2).

def _xdg_config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME")
    root = Path(base).expanduser() if base else Path.home() / ".config"
    return root / APP_NAME


def _xdg_state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME")
    root = Path(base).expanduser() if base else Path.home() / ".local" / "state"
    return root / APP_NAME


def _effective_home(name: PlatformName) -> Path:
    """The user's home for the *effective* platform: USERPROFILE on Windows, HOME
    elsewhere (so an ATLAS_PLATFORM override on another OS still resolves)."""
    var = "USERPROFILE" if name == "win32" else "HOME"
    value = os.environ.get(var)
    return Path(value).expanduser() if value else Path.home()


def _xdg_data_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME")
    root = Path(base).expanduser() if base else _effective_home("linux") / ".local" / "share"
    return root / APP_NAME


def _library_dir() -> Path:
    """The macOS Application Support dir (the pre-XDG legacy location).

    A historical constant: unlike platformdirs it deliberately ignores
    XDG_CONFIG_HOME/XDG_STATE_HOME, so the legacy candidate can never collapse
    onto the XDG primary.
    """
    return Path.home() / "Library" / "Application Support" / APP_NAME


def _windows_appdata_dir() -> Path:
    """What platformdirs returns on Windows (LOCALAPPDATA; roaming=False default).

    Off Windows, LOCALAPPDATA is usually unset and the conventional
    %USERPROFILE%\\AppData\\Local location under the home dir is used.
    """
    base = os.environ.get("LOCALAPPDATA")
    root = Path(base).expanduser() if base else Path.home() / "AppData" / "Local"
    return root / APP_NAME


def _windows_legacy_dirs() -> list[Path]:
    """Windows config/state dirs used before P1, most likely first (A2).

    - ``%LOCALAPPDATA%\\atlas\\atlas``: base called ``platformdirs.user_config_dir
      ("atlas")``, which also uses the appname as the author directory.
    - ``%APPDATA%\\atlas``: the location DESIGN_V2 §1.5 used to name.
    """
    roaming = os.environ.get("APPDATA")
    roaming_root = Path(roaming).expanduser() if roaming else Path.home() / "AppData" / "Roaming"
    return [_windows_appdata_dir() / APP_NAME, roaming_root / APP_NAME]



def _dir_has_config(path: Path) -> bool:
    """True when ``path`` holds Atlas config (``config.toml`` or ``.env``)."""
    try:
        return _normalizer_fs((path / "config.toml").is_file) or _normalizer_fs((path / ".env").is_file)
    except OSError:
        return False


def _dir_has_state(path: Path) -> bool:
    """True when ``path`` holds any state file."""
    try:
        return _normalizer_fs(path.is_dir) and any(
            _normalizer_fs(child.is_file)
            for child in _normalizer_fs(lambda: list(path.iterdir()))
        )
    except OSError:
        return False


_noticed_legacy: set[tuple[str, str]] = set()


def _note_legacy_dir(kind: str, path: Path) -> None:
    """One-line stderr notice when the legacy dir wins, once per (kind, path)."""
    key = (kind, str(path))
    if key not in _noticed_legacy:
        _noticed_legacy.add(key)
        print(f"atlas: using legacy {kind} dir {path}", file=sys.stderr)


def _prefer_with_content(primary: Path, legacy: Path | list[Path], kind: str) -> Path:
    """Pick the candidate that actually holds Atlas data (N8).

    ``legacy`` is one dir or an ordered list (first match wins). A dir containing
    config (``config.toml``/``.env``) or state (any file) wins over an empty one;
    otherwise the primary is used unless it is missing and a legacy dir exists.
    Prints a one-line stderr notice whenever a legacy dir is chosen.
    """
    legacies = [legacy] if isinstance(legacy, Path) else list(legacy)
    legacies = [p for p in legacies if p != primary]
    has = _dir_has_config if kind == "config" else _dir_has_state
    if has(primary):
        return primary
    for candidate in legacies:
        if has(candidate):
            _note_legacy_dir(kind, candidate)
            return candidate
    if _normalizer_fs(primary.exists):
        return primary
    for candidate in legacies:
        if _normalizer_fs(candidate.exists):
            _note_legacy_dir(kind, candidate)
            return candidate
    return primary


class PolicyError(ValueError):
    """A path (or argument) that is rejected outright by the policy layer."""


# Active only during decide(); the policy frame owns this dictionary.
_NORMALIZER_STATS: ContextVar[dict | None] = ContextVar("normalizer_stats", default=None)


def _normalizer_fs(fn, *args, **kwargs):
    """Count explicit filesystem operations, including failures, without double
    counting syscalls internal to Path.resolve (realpath/stat on POSIX).
    """
    stats = _NORMALIZER_STATS.get()
    if stats is None:
        return fn(*args, **kwargs)
    stats["fs"] += 1
    started = time.perf_counter()
    try:
        return fn(*args, **kwargs)
    finally:
        stats["fs_ms"] += (time.perf_counter() - started) * 1000.0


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
        if _normalizer_fs(get_long, s, buf, len(buf)):
            return buf.value
    except Exception:  # noqa: BLE001 - best effort
        pass
    return s


# True 8.3 short-name shape only (N7): 1-6 chars, `~digits`, optional short
# extension. Anything else containing `~` (long prefixes, long extensions,
# dots, no digits) is a legitimate long name and must not fail closed.
_SHORT_NAME = re.compile(r"^[^.~]{1,6}~\d+(\.[^.]{0,3})?$")


def _normpath_windows(s: str) -> PurePath:
    """Windows path normalisation using ntpath/PureWindowsPath (testable off Windows)."""
    import ntpath

    s = s.replace("/", "\\")  # so //?/ and //./ hit the same device-prefix check
    if s.startswith(("\\\\?\\", "\\\\.\\")):
        raise PolicyError("device/long-path prefix")

    drive, rest = ntpath.splitdrive(s)
    # Any ':' left after the drive is an alternate data stream (relative, drive or UNC).
    if ":" in rest:
        raise PolicyError("alternate data stream")

    host_is_windows = _host_name() == "win32"
    if host_is_windows:
        s = _expand_short_name(s)
        drive, rest = ntpath.splitdrive(s)

    cleaned: list[str] = []
    for component in rest.split("\\"):
        if component in {"", ".", ".."}:
            cleaned.append(component)
            continue
        stripped = component.rstrip(" .")  # Windows aliases MEMORY.md. / 'MEMORY.md '
        if _SHORT_NAME.match(stripped):
            # 8.3 name that could not be expanded above: fail closed.
            raise PolicyError("unexpanded 8.3 short name")
        cleaned.append(stripped)
    s = drive + "\\".join(cleaned)

    if host_is_windows:
        try:
            s = str(_normalizer_fs(Path(s).resolve, strict=False))  # resolves symlinks/junctions on a real host
        except OSError:
            pass
    return PureWindowsPath(ntpath.normcase(ntpath.normpath(s)))


def normpath(p: str | Path) -> PurePath:
    """The single normaliser every policy check uses (DESIGN_V2 §1.3).

    Expands ~ and env vars, rejects Windows device/long-path prefixes and alternate
    data streams, resolves symlinks/junctions, and case-folds on Windows (and macOS,
    whose default APFS volume is case-insensitive).

    Windows semantics are selected by the *effective* platform (``ATLAS_PLATFORM``),
    so the Windows rules can run and be tested on any host; filesystem resolution is
    only done when the effective platform matches the host.
    """
    s = os.path.expandvars(os.path.expanduser(str(p)))
    name = effective_platform()
    if name == "win32":
        return _normpath_windows(s)

    if name == _host_name():
        path = _normalizer_fs(Path(s).resolve, strict=False)
    else:
        path = Path(os.path.normpath(s))
    if name == "darwin":
        return PurePosixPath(str(path).lower())  # APFS default volume is case-insensitive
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
    def workspace_dir(self) -> Path: ...
    def config_state_dirs(self) -> list[Path]: ...
    def default_deny_paths(self) -> list[Path]: ...
    def shell_argv(self, command: str) -> list[str]: ...
    def dangerous_shell_patterns(self) -> list[tuple[re.Pattern[str], str]]: ...
    def normalize_command(self, command: str) -> str: ...
    def dangerous_shell_match(self, command: str) -> str | None: ...
    def trash(self, path: Path) -> str: ...
    def screenshot(self, path: Path, app: str | None = None) -> str: ...
    def image_text(self, path: Path) -> str | None: ...
    def list_apps(self) -> list[str]: ...
    def notify(self, title: str, body: str) -> bool: ...


class BasePlatform:
    """Shared, cross-platform implementation; concrete platforms override the odd bit."""

    name: PlatformName = "linux"

    def config_dir(self) -> Path:
        if self.name == "win32":
            return _prefer_with_content(
                _windows_appdata_dir(), [*_windows_legacy_dirs(), _xdg_config_dir()], "config"
            )
        if self.name == "darwin":
            return _prefer_with_content(_xdg_config_dir(), _library_dir(), "config")
        return _xdg_config_dir()

    def state_dir(self) -> Path:
        if self.name == "win32":
            return _prefer_with_content(
                _windows_appdata_dir(), [*_windows_legacy_dirs(), _xdg_state_dir()], "state"
            )
        if self.name == "darwin":
            return _prefer_with_content(_xdg_state_dir(), _library_dir(), "state")
        return _xdg_state_dir()

    def workspace_dir(self) -> Path:
        """The default workspace. Never inside a config/state dir (deny list).

        Windows and macOS: ``~/Atlas/workspace``. Linux: ``$XDG_DATA_HOME/atlas/
        workspace`` (default ``~/.local/share/atlas/workspace``). Computed from the
        effective platform and env vars, not host platformdirs; never created here.
        """
        if self.name == "linux":
            return _xdg_data_dir() / "workspace"
        return _effective_home(self.name) / "Atlas" / "workspace"

    def data_dir(self) -> Path:
        """Where ``platformdirs.user_data_dir("atlas")`` put the default workspace
        before it moved to :meth:`workspace_dir` (P1 option A).

        On Windows (``%LOCALAPPDATA%\\atlas\\atlas``) and macOS (``~/Library/
        Application Support/atlas``) that is inside the denied config/state dir,
        so it is only used to find an old workspace and point the user at the
        new one. On Linux it is the same place as the current default.
        """
        if self.name == "win32":
            return _windows_appdata_dir() / APP_NAME
        if self.name == "darwin":
            return _library_dir()
        return _xdg_data_dir()

    def config_state_dirs(self) -> list[Path]:
        """Every config/state directory Atlas may use, current and legacy."""
        candidates = [
            self.config_dir(),
            self.state_dir(),
            _xdg_config_dir(),
            _xdg_state_dir(),
        ]
        if self.name == "darwin":
            candidates.append(_library_dir())
        elif self.name == "win32":
            candidates.append(_windows_appdata_dir())
            candidates.extend(_windows_legacy_dirs())
        out: list[Path] = []
        for path in candidates:
            if path not in out:
                out.append(path)
        return out

    def default_deny_paths(self) -> list[Path]:
        return [Path(p) for p in COMMON_DENY] + self.config_state_dirs()

    def shell_argv(self, command: str) -> list[str]:
        return ["/bin/sh", "-c", command]

    def dangerous_shell_patterns(self) -> list[tuple[re.Pattern[str], str]]:
        return list(COMMON_DANGEROUS)

    def normalize_command(self, command: str) -> str:
        return command

    def dangerous_shell_match(self, command: str) -> str | None:
        """The label of the first hard-deny shell rule ``command`` hits, else None."""
        normalized = self.normalize_command(command)
        for pattern, label in self.dangerous_shell_patterns():
            if pattern.search(normalized):
                return label
        return None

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

    def image_text(self, path: Path) -> str | None:
        """The text in an image, read on this machine; None where Atlas can't read it."""
        return None

    def notify(self, title: str, body: str) -> bool:
        """Show one desktop notification (phase 4c); see platform.notify."""
        from .notify import notify

        return notify(title, body, platform_name=self.name)

    def list_apps(self) -> list[str]:
        names = {
            entry.info.get("name")
            for entry in psutil.process_iter(["name"])
            if entry.info.get("name")
        }
        return sorted(names)
