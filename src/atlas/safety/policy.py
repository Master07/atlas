from __future__ import annotations

import os
import re
import shlex
from pathlib import Path
from typing import Literal
from urllib.parse import unquote, urlparse

from ..config import Settings
from ..platform import PolicyError, current, normpath
from ..tools.base import Tool
from .scope import SCOPE_FILENAME, in_scope, load_scope, scope_file

Decision = Literal["allow", "ask", "deny"]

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
    "screen_capture": ("path",),
    "peekaboo_screenshot": ("path",),
    "voice_transcribe": ("path",),
}

# fs tools that can mutate a path (reads are allowed on protected files).
_MUTATING_FS_TOOLS = {"fs_write", "fs_mkdir", "fs_move", "fs_delete"}


def _norm(path: str | Path) -> Path:
    return normpath(path)


def _is_within(path: Path, roots: list[Path]) -> bool:
    """Compare normalised path parts, not raw strings (handles case/UNC/junctions)."""
    try:
        resolved = normpath(path)
    except PolicyError:
        return False
    for root in roots:
        try:
            normal_root = normpath(root)
        except PolicyError:
            continue
        if resolved == normal_root or normal_root in resolved.parents:
            return True
    return False


def _safe_norm(path: str | Path) -> Path | None:
    try:
        return normpath(path)
    except PolicyError:
        return None


def _protected_paths(settings: Settings) -> list[Path]:
    """Workspace control files that fs_*/shell may read but never write (R1)."""
    workspace = Path(settings.workspace)
    state = Path(settings.state_dir)
    return [
        workspace / "IDENTITY.md",
        workspace / "SOUL.md",
        workspace / "USER.md",
        workspace / "MEMORY.md",
        workspace / "skills",
        state / SCOPE_FILENAME,
        state / "approvals.log",
        state / "security-log.jsonl",
    ]


def _folder_mode(path: Path, folders: dict) -> str | None:
    """Longest matching folder wins."""
    best: str | None = None
    best_len = -1
    for folder, mode in folders.items():
        root = _safe_norm(folder)
        if root is None:
            continue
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
        for key in keys:
            path = _safe_norm(args.get(key, "."))
            if path is None:
                raise PolicyError(f"invalid path in {key}")
            paths.append(path)
    url = args.get("url")
    if isinstance(url, str):
        local = _url_local_path(url)
        if local is not None:
            path = _safe_norm(local)
            if path is None:
                raise PolicyError("invalid file: URL")
            paths.append(path)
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
    "security_subfinder": "subfinder",
    "security_httpx": "httpx",
    "security_katana": "katana",
    "security_gau": "gau",
    "security_nuclei": "nuclei",
    "security_ffuf": "ffuf",
    "voice_transcribe": "whisper",
}

_PROGRAM_SUFFIX = re.compile(r"\.(exe|cmd|bat|ps1|com)$", re.IGNORECASE)


def _app_binary(tool_name: str, args: dict) -> str | None:
    if tool_name == "voice_speak":
        return "sag" if str(args.get("backend", "say")) == "sag" else "say"
    return _APP_BINARIES.get(tool_name)


def _program_name(token: str) -> str:
    """Basename with .exe/.cmd/.bat/.ps1 stripped, case-insensitive (DESIGN_V2 §1.4)."""
    name = os.path.basename(token.replace("\\", "/"))
    return _PROGRAM_SUFFIX.sub("", name).lower()


def _shell_programs(command: str) -> list[str]:
    """First program of every `;`/`|`/`&` segment, env assignments skipped."""
    programs: list[str] = []
    for segment in re.split(r"[|&;]+", command):
        try:
            tokens = shlex.split(segment)
        except ValueError:
            tokens = segment.split()
        for token in tokens:
            if not token:
                continue
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", token):
                continue
            programs.append(_program_name(token))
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


def _looks_like_path(token: str) -> bool:
    if not token:
        return False
    if token.startswith(("~", "/", "./", "../", ".\\", "..\\", "\\\\")):
        return True
    if "/" in token or "\\" in token:
        return True
    return bool(re.match(r"^[A-Za-z]:[\\/]", token))  # C:\ or C:/


def _shell_path_targets(command: str) -> list[Path]:
    """Best-effort path-like tokens in a shell command, for deny/protected checks."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    out: list[Path] = []
    for token in tokens:
        if not _looks_like_path(token):
            continue
        path = _safe_norm(token)
        if path is not None:
            out.append(path)
    return out


def decide(tool: Tool, args: dict, settings: Settings) -> tuple[Decision, str]:
    mode = settings.policy.mode
    platform = current()
    try:
        targets = _targets(tool.name, args)
    except PolicyError as exc:
        return "deny", f"invalid path: {exc}"

    deny_roots = [p for p in (_safe_norm(dp) for dp in settings.policy.deny_paths) if p]
    protected = _protected_paths(settings)

    # The deny list always wins, for reads and writes alike.
    for target in targets:
        if _is_within(target, deny_roots):
            return "deny", f"path is on the deny list: {target}"

    # Workspace control files (persona, MEMORY.md, skills/, scope, logs) are never writable.
    if tool.name in _MUTATING_FS_TOOLS:
        for target in targets:
            if _is_within(target, protected):
                return "deny", f"protected file (not writable): {target}"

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
            allowed = {_program_name(p) for p in settings.policy.app_allowlist}
            if _program_name(binary) not in allowed:
                return "deny", f"program not in app_allowlist: {binary}"

    if tool.name.startswith("security_"):
        if not settings.policy.security_enabled:
            return "deny", "security tools are disabled (policy.security_enabled)"
        target = args.get("target") or args.get("domain") or args.get("url")
        if not target:
            return "deny", "security tool needs a target"
        entries = load_scope(settings)
        if not entries:
            return "deny", f"no authorized targets in scope file ({scope_file(settings)})"
        if not in_scope(str(target), entries):
            return "deny", f"target not in scope: {target}"

    if mode == "readonly" and tool.risk != "safe":
        return "deny", "policy mode is read-only"

    if tool.name == "shell_run":
        command = str(args.get("command", ""))
        for pattern, label in platform.dangerous_shell_patterns():
            if pattern.search(command):
                return "deny", f"blocked dangerous command: {label}"
        rm = _dangerous_rm(command)
        if rm:
            return "deny", f"blocked dangerous command: {rm}"
        if settings.policy.shell_allowlist and _CMD_SUBST.search(command):
            return "deny", "command substitution not allowed with shell_allowlist"
        # Deny-list / protected must win even for paths used inside a shell command.
        for target in _shell_path_targets(command):
            if _is_within(target, deny_roots):
                return "deny", f"path is on the deny list: {target}"
            if _is_within(target, protected):
                return "deny", f"protected file (not writable): {target}"
            if folder_modes and _folder_mode(target, folder_modes) == "deny":
                return "deny", f"folder policy denies: {target}"
        if settings.policy.shell_allowlist:
            allowed = {_program_name(p) for p in settings.policy.shell_allowlist}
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
