from __future__ import annotations

import ctypes
import functools
import os
import platform as _platform
import plistlib
import re
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from .base import BasePlatform

# Personal-data stores no macOS agent should ever touch (DESIGN_V2 §1.6).
MACOS_DENY: tuple[str, ...] = (
    "~/Library/Keychains",
    "~/Library/Cookies",
    "~/Library/Messages",
    "~/Library/Mail",
    "~/Library/Calendars",
    "~/Library/Application Support/AddressBook",
    "~/Library/Application Support/Google/Chrome",
    "~/Library/Application Support/Firefox",
    "~/Library/Application Support/Arc",
    "~/Library/Application Support/BraveSoftware",
    "~/Library/Safari",
)


class MacOSPlatform(BasePlatform):
    name = "darwin"

    def default_deny_paths(self) -> list[Path]:
        return super().default_deny_paths() + [Path(p) for p in MACOS_DENY]

    def shell_argv(self, command: str) -> list[str]:
        # Non-login `-c`: avoids sourcing ~/.zprofile noise into captured stdout.
        return ["/bin/zsh", "-c", command]

    def screenshot(self, path: Path, app: str | None = None) -> str:
        # peekaboo can target a single app window; mss (the shared default) cannot.
        if app:
            try:
                proc = subprocess.run(
                    ["peekaboo", "image", "--app", app, "--path", str(path)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=60,
                )
            except (FileNotFoundError, subprocess.TimeoutExpired):
                proc = None
            if proc is not None and proc.returncode == 0:
                return f"saved screenshot of {app} to {path}"
            # Say so: the caller asked for one window and gets the whole screen.
            return (
                f"{super().screenshot(path)}\n"
                f"It shows the whole screen: Atlas couldn't capture only the {app} window."
            )
        return super().screenshot(path)

    def image_text(self, path: Path) -> str | None:
        """The text macOS's own text recognition reads in an image, or None.

        Runs the Vision framework through AppleScript (``osascript``, part of every
        macOS since 10.15's Vision), on this Mac: nothing is uploaded, and there is no
        extra program or Python package to install. None means "couldn't read".
        """
        try:
            proc = _run_text_recognition(
                ["osascript", "-", str(path)],
                input=_TEXT_RECOGNITION_SCRIPT,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                # Fast mode: about 0.6 s for a full-screen image, 1.2 s cold (macOS 27).
                timeout=60,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode != 0:
            return None
        return proc.stdout.strip()


#: AppleScriptObjC, not JavaScript for Automation: the JavaScript bridge crashed
#: (segfault) in Vision on macOS 27. `handler` is reserved in AppleScript, hence
#: `requestHandler`. Lines come back in the order Vision reports them.
#: The fast recognition level, not the accurate one: on macOS 27 the accurate level
#: took 20-46 s to load its model and then often failed (CRImageReaderError 1, and a
#: neural-engine error from a compiled Swift probe). Fast mode reads screen text
#: reliably in under 1.5 s; it can misread a lone character (a 0 as an O).
_TEXT_RECOGNITION_SCRIPT = """\
use AppleScript version "2.4"
use framework "Foundation"
use framework "Vision"
use scripting additions

on run argv
	set theURL to current application's NSURL's fileURLWithPath:(item 1 of argv)
	set requestHandler to current application's VNImageRequestHandler's alloc()'s initWithURL:theURL options:(current application's NSDictionary's dictionary())
	set request to current application's VNRecognizeTextRequest's alloc()'s init()
	request's setRecognitionLevel:(current application's VNRequestTextRecognitionLevelFast)
	request's setUsesLanguageCorrection:true
	set {ok, theError} to requestHandler's performRequests:{request} |error|:(reference)
	if not ok then error (theError's localizedDescription() as text)
	set theLines to {}
	repeat with observation in (request's results() as list)
		set candidates to (observation's topCandidates:1)
		if (count of candidates) > 0 then set end of theLines to ((item 1 of (candidates as list))'s |string|() as text)
	end repeat
	set AppleScript's text item delimiters to linefeed
	return theLines as text
end run
"""


def _run_text_recognition(argv: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(argv, **kwargs)  # noqa: S603 - fixed argv, script on stdin


# --- The app Atlas runs under ------------------------------------------------
#
# macOS grants Accessibility, Automation and Screen Recording to an *app*, and
# checks the app it holds responsible for a process: normally the app at the top
# of the launch chain (Claude → Claude Helper → zsh → uv → python means Claude),
# not Terminal and not Atlas. Asking for the wrong app changes nothing.

@dataclass(frozen=True)
class HostApp:
    name: str  # what System Settings lists, e.g. "Claude"
    bundle: str  # the .app folder, e.g. "/Applications/Claude.app"


_APP = re.compile(r"\.app(?=/|$)")


def app_bundle(executable: str) -> str | None:
    """The outermost ``.app`` folder an executable lives in, or None.

    A helper inside another app (``Claude.app/…/Claude Helper.app``) belongs to that
    app. A bundle inside a framework (Python.framework's ``Python.app``) is part of a
    program, not an app the user starts, so it doesn't count.
    """
    match = _APP.search(executable)
    if match is None:
        return None
    bundle = executable[: match.end()]
    if ".framework/" in bundle:
        return None
    return bundle


def bundle_name(bundle: str) -> str:
    """The name System Settings shows for an app: its display name, else the folder name."""
    try:
        with open(Path(bundle) / "Contents" / "Info.plist", "rb") as handle:
            info = plistlib.load(handle)
    except (OSError, plistlib.InvalidFileException, ValueError):
        info = {}
    for key in ("CFBundleDisplayName", "CFBundleName"):
        value = info.get(key) if isinstance(info, dict) else None
        if isinstance(value, str) and value.strip():
            return value.strip()
    return Path(bundle).stem


def find_host_app(
    pid: int,
    processes: Mapping[int, tuple[int, str]],
    responsible: int | None = None,
    read_name: Callable[[str], str] = bundle_name,
) -> HostApp | None:
    """The app macOS checks for ``pid``'s permissions, from a process table.

    ``processes`` maps pid to (parent pid, executable path). When macOS reported the
    process it holds responsible, that answer wins; otherwise walk up the parents to
    the first one inside an app.
    """
    if responsible is not None and responsible in processes:
        bundle = app_bundle(processes[responsible][1])
        return HostApp(read_name(bundle), bundle) if bundle else None
    seen: set[int] = set()
    current = pid
    while current in processes and current not in seen and current > 0:
        seen.add(current)
        parent, executable = processes[current]
        bundle = app_bundle(executable)
        if bundle:
            return HostApp(read_name(bundle), bundle)
        current = parent
    return None


def _process_table() -> dict[int, tuple[int, str]]:
    proc = subprocess.run(
        ["ps", "-axo", "pid=,ppid=,comm="],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10,
    )
    table: dict[int, tuple[int, str]] = {}
    for line in proc.stdout.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
            table[int(parts[0])] = (int(parts[1]), parts[2])
    return table


def _responsible_pid(pid: int) -> int | None:
    """The process macOS holds responsible for ``pid`` (the one its privacy checks use).

    An undocumented but long-standing libSystem call; when it's missing, the caller
    walks the parent chain instead.
    """
    try:
        lookup = ctypes.CDLL(None).responsibility_get_pid_responsible_for_pid
    except (AttributeError, OSError):
        return None
    lookup.restype = ctypes.c_int
    lookup.argtypes = [ctypes.c_int]
    result = lookup(pid)
    return result if result > 0 else None


@functools.lru_cache(maxsize=1)
def host_app() -> HostApp | None:
    """The app Atlas runs under on this Mac (cached: it can't change while Atlas runs)."""
    if sys.platform != "darwin":
        return None
    try:
        pid = os.getpid()
        return find_host_app(pid, _process_table(), _responsible_pid(pid))
    except Exception:  # noqa: BLE001 - unknown is a valid answer, never a crash
        return None


def host_phrase(host: HostApp | None) -> str:
    return host.name if host else "the app Atlas was started from"


#: With no app found, Atlas may be a background service (the Telegram bot under
#: launchd): then macOS checks the Atlas program itself, not any app.
_NO_APP = (
    "Atlas couldn't tell which app that is. If it runs as a background service, "
    "macOS checks the Atlas program itself instead."
)


def _framework_flag(path: str, symbol: str) -> bool | None:
    if sys.platform != "darwin":
        return None
    try:
        function = getattr(ctypes.CDLL(path), symbol)
    except (AttributeError, OSError):
        return None
    function.restype = ctypes.c_bool
    function.argtypes = []
    return bool(function())


def accessibility_allowed() -> bool | None:
    """Whether macOS lets the app Atlas runs under control this Mac (no prompt shown)."""
    return _framework_flag(
        "/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices",
        "AXIsProcessTrusted",
    )


def screen_recording_allowed() -> bool | None:
    """Whether macOS lets the app Atlas runs under record the screen (no prompt shown)."""
    return _framework_flag(
        "/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics",
        "CGPreflightScreenCaptureAccess",
    )


# --- Privacy & Security settings ---------------------------------------------

#: Section → (anchor in the Privacy & Security pane, label shown in System Settings).
#: Anchors as listed in /System/Library/ExtensionKit/Extensions/SecurityPrivacyExtension.appex.
PRIVACY_SECTIONS: dict[str, tuple[str, str]] = {
    "accessibility": ("Privacy_Accessibility", "Accessibility"),
    "automation": ("Privacy_Automation", "Automation"),
    "screen_recording": ("Privacy_ScreenCapture", "Screen Recording"),
    "full_disk_access": ("Privacy_AllFiles", "Full Disk Access"),
}

#: What each permission lets an app do, in the user's terms.
_SECTION_POWER = {
    "accessibility": "control this Mac (type, click and use other apps)",
    "automation": "send commands to other apps",
    "screen_recording": "see everything on your screen",
    "full_disk_access": "read all your files, including mail and messages",
}


def macos_version() -> tuple[int, ...]:
    release = _platform.mac_ver()[0]
    try:
        return tuple(int(part) for part in release.split(".") if part)
    except ValueError:
        return ()


def privacy_section_label(section: str, version: tuple[int, ...] | None = None) -> str:
    _anchor, label = PRIVACY_SECTIONS[section]
    if section == "screen_recording" and (version or macos_version()) >= (15,):
        return "Screen & System Audio Recording"
    return label


def privacy_settings_url(section: str, version: tuple[int, ...] | None = None) -> str:
    """The System Settings link for one Privacy & Security section on this macOS.

    macOS 13 and later moved the pane to an extension; the old preference-pane id
    opened the wrong page there (iCloud, on macOS 27).
    """
    if section not in PRIVACY_SECTIONS:
        raise ValueError(f"unknown privacy section: {section}")
    anchor, _label = PRIVACY_SECTIONS[section]
    pane = (
        "com.apple.settings.PrivacySecurity.extension"
        if (version or macos_version()) >= (13,)
        else "com.apple.preference.security"
    )
    return f"x-apple.systempreferences:{pane}?{anchor}"


def _open(argv: list[str]) -> int:
    return subprocess.run(argv, capture_output=True, timeout=30).returncode  # noqa: S603


def grant_warning(section: str, host: HostApp | None) -> str:
    """What allowing ``host`` really means, and that it lasts: Atlas's own words."""
    label = privacy_section_label(section)
    who = (
        f"{host.name} lets everything started from {host.name}" if host
        else "that app or program lets everything started from it"
    )
    return (
        f"Allowing {who} {_SECTION_POWER[section]}, "
        "not just Atlas. It stays on until you switch it off on the same page "
        f"(System Settings → Privacy & Security → {label}): there's no “this session only” "
        "option."
    )


def open_privacy_settings(section: str) -> str:
    """Open System Settings at one Privacy & Security section and explain the choice."""
    if section not in PRIVACY_SECTIONS:
        return "ERROR unknown section: choose accessibility, automation, screen_recording or full_disk_access"
    version = macos_version()
    label = privacy_section_label(section, version)
    where = f"System Settings → Privacy & Security → {label}"
    try:
        code = _open(["open", privacy_settings_url(section, version)])
    except (OSError, subprocess.SubprocessError):
        code = 1
    if code != 0:
        return f"ERROR couldn't open {where}. The user can open it from the Apple menu."
    host = host_app()
    if host:
        how = (
            f"To allow it, switch on {host.name} in that list. If it isn't listed, click +, "
            f"then choose {host.bundle}."
        )
    else:
        how = f"To allow it, switch on the app Atlas was started from in that list. {_NO_APP}"
    again = (
        f"quit {host.name} and open it again" if host
        else "restart Atlas, and the app it was started from"
    )
    return (
        f"Opened {where}.\n{how}\n{grant_warning(section, host)}\n"
        f"If it still doesn't work after switching it on, {again}."
    )


# --- Plain-English notes for blocked commands ---------------------------------

_BLOCKED = (
    ("accessibility", re.compile(
        r"not allowed to send keystrokes|not allowed assistive access|\(-1719\)|\(-25211\)",
        re.IGNORECASE,
    )),
    ("automation", re.compile(r"not authori[sz]ed to send apple events|\(-1743\)", re.IGNORECASE)),
)


def permission_hint(error_text: str, host: HostApp | None) -> str | None:
    """A note naming the app macOS checked, when ``error_text`` is a privacy block."""
    section = next((name for name, pattern in _BLOCKED if pattern.search(error_text)), None)
    if section is None:
        return None
    label = privacy_section_label(section)
    if host is None:
        whose = f"the app Atlas was started from. {_NO_APP}"
        everything = "that app or program"
    else:
        not_others = "not Atlas itself" if host.name == "Terminal" else "not Terminal, and not Atlas itself"
        whose = f"{host.name}, the app Atlas runs under ({not_others})."
        everything = host.name
    return (
        f"Atlas note: macOS blocked this. It needs {label} permission for {whose} "
        f"Allowing it lets everything started from {everything} {_SECTION_POWER[section]}, "
        "and it stays on until it's switched off in "
        f"System Settings → Privacy & Security → {label}. Explain this and let the user "
        "decide; Atlas can open that page for them."
    )
