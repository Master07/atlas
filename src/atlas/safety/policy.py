from __future__ import annotations

import os
import re
import shlex
from pathlib import Path
from typing import Literal
from urllib.parse import unquote, urlparse

from ..config import Settings
from ..tools.base import Tool
from .scope import in_scope, load_scope

Decision = Literal["allow", "ask", "deny"]

# (pattern, human label) — hard-deny shell commands regardless of mode.
_DANGEROUS_COMMANDS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bsudo\b"), "sudo (privilege escalation)"),
    (re.compile(r"\bdd\s+if="), "raw disk write (dd)"),
    (re.compile(r"\bmkfs(\.\w+)?\b"), "filesystem format"),
    (re.compile(r":\(\)\s*\{"), "fork bomb"),
    (re.compile(r">\s*/dev/(disk|rdisk|sd)"), "raw device write"),
    # Any downloader piped into a shell/interpreter, including absolute paths and `env`.
    (
        re.compile(
            r"\|\s*(?:[\w./-]*/)?(?:env\s+)?"
            r"(?:sh|bash|zsh|dash|ksh|python[0-9.]*|perl|ruby|node|php)\b",
            re.IGNORECASE,
        ),
        "pipe-to-shell/interpreter",
    ),
    (re.compile(r"\b(shutdown|reboot|halt|diskutil\s+erase)\b"), "destructive system command"),
]

# Command substitution / process substitution — disallowed when shell_allowlist is set.
_CMD_SUBST = re.compile(r"\$\(|`|<\(|>\(")

_PATH_ARG_KEYS: dict[str, tuple[str, ...]] = {
    "fs_list": ("path",),
    "fs_read": ("path",),
    "fs_search": ("root",),
    "fs_write": ("path",),
    "fs_mkdir": ("path",),
    "fs_delete": ("path",),
    "fs_move": ("src", "dst"),
    "browser_screenshot": ("path",),
    "peekaboo_screenshot": ("path",),
    "voice_transcribe": ("path",),
}


def _norm(path: str | Path) -> Path:
    return Path(os.path.expanduser(str(path))).resolve()


def _is_within(path: Path, roots: list[Path]) -> bool:
    resolved = _norm(path)
    for root in roots:
        try:
            resolved.relative_to(root)
            return True
        except ValueError:
            continue
    return False


def _folder_mode(path: Path, folders: dict) -> str | None:
    """Longest matching folder wins."""
    best: str | None = None
    best_len = -1
    for folder, mode in folders.items():
        root = _norm(folder)
        if _is_within(path, [root]) and len(str(root)) > best_len:
            best = mode
            best_len = len(str(root))
    return best


def _url_local_path(url: str) -> Path | None:
    """Local path behind a `file:` URL, so browsing can't bypass the path rules."""
    parsed = urlparse(url)
    if parsed.scheme == "file":
        return Path(unquote(parsed.path))
    return None


def _targets(tool_name: str, args: dict) -> list[Path]:
    paths: list[Path] = []
    keys = _PATH_ARG_KEYS.get(tool_name)
    if keys:
        paths += [_norm(args.get(key, ".")) for key in keys]
    url = args.get("url")
    if isinstance(url, str):
        local = _url_local_path(url)
        if local is not None:
            paths.append(_norm(local))
    return paths


# External binary each tool runs (for `app_allowlist`).
_APP_BINARIES: dict[str, str] = {
    "imessage_chats": "imsg",
    "imessage_history": "imsg",
    "imessage_send": "imsg",
    "reminder_list": "remindctl",
    "reminder_add": "remindctl",
    "things_search": "things",
    "things_add": "things",
    "sonos_status": "sonos",
    "sonos_volume": "sonos",
    "peekaboo_list_apps": "peekaboo",
    "peekaboo_screenshot": "peekaboo",
    "security_subfinder": "subfinder",
    "security_httpx": "httpx",
    "security_katana": "katana",
    "security_gau": "gau",
    "security_nuclei": "nuclei",
    "security_ffuf": "ffuf",
    "voice_transcribe": "whisper",
}


def _app_binary(tool_name: str, args: dict) -> str | None:
    if tool_name == "voice_speak":
        return "sag" if str(args.get("backend", "say")) == "sag" else "say"
    return _APP_BINARIES.get(tool_name)


def _shell_programs(command: str) -> list[str]:
    """First program of every `;`/`|`/`&` segment, env assignments skipped."""
    programs: list[str] = []
    for segment in re.split(r"[|&;]+", command):
        try:
            tokens = shlex.split(segment)
        except ValueError:
            tokens = segment.split()
        for token in tokens:
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", token):
                continue
            programs.append(os.path.basename(token))
            break
    return programs


def _dangerous_rm(command: str) -> str | None:
    """Detect rm with recursive/force flags, including `-R` and long flags."""
    label = "recursive/force delete (rm -rf)"
    for segment in re.split(r"[|&;]+", command):
        try:
            tokens = shlex.split(segment)
        except ValueError:
            tokens = segment.split()
        if not tokens or os.path.basename(tokens[0]) != "rm":
            continue
        for token in tokens[1:]:
            if token in {"--recursive", "--force"}:
                return label
            if token.startswith("-") and not token.startswith("--"):
                flags = token.lower()
                if "r" in flags or "f" in flags:
                    return label
    return None


def _shell_path_targets(command: str) -> list[Path]:
    """Best-effort path-like tokens in a shell command, for deny-path checks."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    out: list[Path] = []
    for token in tokens:
        if token.startswith(("~", "/", "./", "../")) or "/" in token:
            out.append(Path(os.path.expanduser(token)))
    return out


def decide(tool: Tool, args: dict, settings: Settings) -> tuple[Decision, str]:
    mode = settings.policy.mode
    targets = _targets(tool.name, args)

    # The deny list always wins, for reads and writes alike.
    deny_roots = [_norm(p) for p in settings.policy.deny_paths]
    for target in targets:
        if _is_within(target, deny_roots):
            return "deny", f"path is on the deny list: {target}"

    folder_modes = settings.policy.paths
    if folder_modes:
        for target in targets:
            if _folder_mode(target, folder_modes) == "deny":
                return "deny", f"folder policy denies: {target}"

    if (tool.name.startswith("browser_") or tool.name.startswith("web_")) and not settings.policy.allow_browser:
        return "deny", "network tools are disabled by policy"

    if settings.policy.browser_allowlist and tool.name in {"browser_open", "web_fetch"}:
        url = str(args.get("url", ""))
        if url and not url.lower().startswith("file:") and not in_scope(url, settings.policy.browser_allowlist):
            return "deny", f"URL not in browser_allowlist: {url}"

    if settings.policy.app_allowlist:
        binary = _app_binary(tool.name, args)
        if binary is not None:
            allowed = {os.path.basename(p) for p in settings.policy.app_allowlist}
            if os.path.basename(binary) not in allowed:
                return "deny", f"program not in app_allowlist: {binary}"

    if tool.name.startswith("security_"):
        if not settings.policy.security_enabled:
            return "deny", "security tools are disabled (policy.security_enabled)"
        target = args.get("target") or args.get("domain") or args.get("url")
        if not target:
            return "deny", "security tool needs a target"
        entries = load_scope(settings.workspace)
        if not entries:
            return "deny", "no authorized targets in scope file (workspace/scope.txt)"
        if not in_scope(str(target), entries):
            return "deny", f"target not in scope: {target}"

    if mode == "readonly" and tool.risk != "safe":
        return "deny", "policy mode is read-only"

    if tool.name == "shell_run":
        command = str(args.get("command", ""))
        for pattern, label in _DANGEROUS_COMMANDS:
            if pattern.search(command):
                return "deny", f"blocked dangerous command: {label}"
        rm = _dangerous_rm(command)
        if rm:
            return "deny", f"blocked dangerous command: {rm}"
        if settings.policy.shell_allowlist and _CMD_SUBST.search(command):
            return "deny", "command substitution not allowed with shell_allowlist"
        # Deny-list must win even for paths used inside a shell command.
        for target in _shell_path_targets(command):
            if _is_within(target, deny_roots):
                return "deny", f"path is on the deny list: {target}"
            if folder_modes and _folder_mode(target, folder_modes) == "deny":
                return "deny", f"folder policy denies: {target}"
        if settings.policy.shell_allowlist:
            allowed = {os.path.basename(p) for p in settings.policy.shell_allowlist}
            programs = _shell_programs(command)
            if not programs or any(p not in allowed for p in programs):
                return "deny", f"command not in shell allowlist: {programs}"

    roots = settings.allowed_roots()
    for target in targets:
        if not _is_within(target, roots):
            return "deny", f"path outside allowed roots: {target}"

    if (
        mode == "full-auto"
        and tool.name == "shell_run"
        and not settings.policy.shell_allowlist
    ):
        return "deny", "full-auto refuses unconstrained shell; set shell_allowlist"

    if folder_modes and targets and tool.risk == "confirm":
        modes = [_folder_mode(target, folder_modes) for target in targets]
        if all(mode == "auto" for mode in modes):
            return "allow", "folder policy auto-approves"
        if "ask" in modes:
            return "ask", "folder policy requires confirmation"

    if mode == "full-auto" or tool.name in settings.policy.auto_approve:
        return "allow", "auto-approved"

    if tool.risk == "confirm":
        return "ask", "requires confirmation"
    return "allow", "safe read-only tool"
