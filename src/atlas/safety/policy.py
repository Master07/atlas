from __future__ import annotations

import glob
import os
import re
from pathlib import Path
from typing import Literal
from urllib.parse import unquote, urlparse

from ..approvals import ALWAYS_ASK_TOOLS
from ..config import Settings
from ..job_approvals import JOB_APPROVALS_FILENAME
from ..platform import PolicyError, current, normpath
from ..skills.store import STATE_FILENAME as SKILLS_STATE_FILENAME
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

# Tools that write to a model-chosen path. Any target of these is checked against the
# protected workspace-control files; reads (fs_read/fs_list/fs_search/voice_transcribe
# input) are allowed. Keep this in sync with _PATH_ARG_KEYS.
_WRITES_PATH = frozenset(
    {
        "fs_write",
        "fs_mkdir",
        "fs_move",  # src and dst
        "fs_delete",
        "screen_capture",
        "peekaboo_screenshot",
        "browser_screenshot",
    }
)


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


def deny_path_containing(path: str | Path, settings: Settings) -> Path | None:
    """The first effective deny path that contains ``path``, else None."""
    for denied in settings.policy.effective_deny_paths():
        if _is_within(Path(path), [denied]):
            return denied
    return None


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
        workspace / SCOPE_FILENAME,  # legacy location, still honoured; must not be writable
        state / SCOPE_FILENAME,
        state / "approvals.log",
        state / "security-log.jsonl",
        state / "jobs.log",
        state / "heartbeat.log",
        # The skill toggle state and the job-approval queue: writable only by
        # the store/queue themselves, never through fs_* or shell_run — even
        # when state_dir sits inside the workspace.
        state / SKILLS_STATE_FILENAME,
        state / JOB_APPROVALS_FILENAME,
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


_SHELL_OPERATORS = "|;&<>"
# Wrapper programs that run another program; skipped when finding the real target (F18).
_WRAPPERS = frozenset({"command", "env", "builtin", "exec", "nohup", "time"})
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_WINDOWS_ABS = re.compile(r"^[A-Za-z]:[\\/]|^\\\\")


def _tokenize(command: str) -> list[str]:
    """Split a shell command into tokens, keeping Windows backslashes.

    - Quotes are stripped; quoted content stays one token.
    - ``\\`` escapes the next character (kept literally so ``C:\\Windows`` survives).
    - Operators (``;`` ``|`` ``&&`` ``&`` ``<`` ``>``) become their own tokens, and a
      glued redirect (``>x``, ``>>x``, ``2>x``) is split into operator + path.
    """
    tokens: list[str] = []
    buf: list[str] = []

    def flush() -> None:
        if buf:
            tokens.append("".join(buf))
            buf.clear()

    i, n = 0, len(command)
    while i < n:
        ch = command[i]
        if ch in "'\"":
            quote = ch
            i += 1
            while i < n:
                c = command[i]
                if c == "\\" and quote == '"' and i + 1 < n:
                    buf.append(c)
                    buf.append(command[i + 1])
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    break
                buf.append(c)
                i += 1
            continue
        if ch == "\\":
            buf.append(ch)
            if i + 1 < n:
                buf.append(command[i + 1])
                i += 2
            else:
                i += 1
            continue
        if ch.isspace():
            flush()
            i += 1
            continue
        if ch in "<>":
            # `2>` / `1>>`: a purely numeric buffer before a redirect is a file descriptor.
            if buf and "".join(buf).isdigit():
                buf.clear()
            flush()
            op = ch
            i += 1
            if i < n and command[i] == ch:  # >> or <<
                op += command[i]
                i += 1
            if i < n and ch == ">" and command[i] == "|":  # >|
                op += command[i]
                i += 1
            if i < n and command[i] == "&":  # fd duplication: >&1, <&0, >&-
                op += "&"
                i += 1
                start = i
                while i < n and (command[i].isdigit() or command[i] == "-"):
                    i += 1
                op += command[start:i]
            tokens.append(op)
            continue
        if ch == "&":
            flush()
            if i + 1 < n and command[i + 1] == ">":  # &> / &>> redirect both streams
                op = "&>"
                i += 2
                if i < n and command[i] == ">":
                    op += ">"
                    i += 1
            elif i + 1 < n and command[i + 1] == "&":
                op = "&&"
                i += 2
            else:
                op = "&"
                i += 1
            tokens.append(op)
            continue
        if ch in "|;":
            flush()
            op = ch
            i += 1
            if op == "|" and i < n and command[i] == "|":
                op = "||"
                i += 1
            tokens.append(op)
            continue
        buf.append(ch)
        i += 1
    flush()
    return tokens


def _is_operator(token: str) -> bool:
    return bool(token) and all(c in _SHELL_OPERATORS for c in token)


def _is_separator(token: str) -> bool:
    return token in {"|", "||", ";", "&", "&&"}


_REDIRECT_TOKENS = re.compile(r"^(?:&>>|&>|>>|>&|>\||<<|<&|<|>)")
_DUP_REDIRECT = re.compile(r"&(?:[0-9]+|-)$")


def _is_redirect(token: str) -> bool:
    return bool(_REDIRECT_TOKENS.match(token))


def _redirect_is_dup(token: str) -> bool:
    """True for fd-duplication redirects (`>&1`, `<&0`, `>&-`) that take no file target."""
    return bool(_DUP_REDIRECT.search(token))


def _segments(tokens: list[str]) -> list[list[str]]:
    """Split tokens into command segments at ``;`` ``|`` ``&&`` ``&`` boundaries."""
    segments: list[list[str]] = []
    current: list[str] = []
    for token in tokens:
        if _is_separator(token):
            if current:
                segments.append(current)
                current = []
            continue
        current.append(token)
    if current:
        segments.append(current)
    return segments


def _program_index(tokens: list[str]) -> int | None:
    """Index of the program each segment runs, skipping fd redirect targets and wrappers."""
    i, n = 0, len(tokens)
    while i < n:
        token = tokens[i]
        if _is_redirect(token):
            # fd-duplication (`>&1`, `<&0`) has no file target; other redirects do.
            i += 1 if _redirect_is_dup(token) else 2
            continue
        if _is_operator(token) or not token:
            i += 1
            continue
        if _ENV_ASSIGN.match(token):
            i += 1
            continue
        name = _program_name(token)
        if name in _WRAPPERS:
            i += 1
            # `env -i FOO=bar`, `time -p`, `command -v`: skip the wrapper's own options
            while i < n and tokens[i].startswith("-"):
                i += 1
            continue
        return i
    return None


def _shell_programs(command: str) -> list[str]:
    """First real program of every command segment, wrappers/env assignments skipped."""
    programs: list[str] = []
    for segment in _segments(_tokenize(command)):
        idx = _program_index(segment)
        if idx is not None:
            programs.append(_program_name(segment[idx]))
    return programs


def _dangerous_rm(command: str) -> str | None:
    """Detect rm with recursive flags: short flags containing r/R, or --recursive.

    Plain `rm -f` / `rm --force` is routine cleanup and goes back to confirm (N2).
    """
    label = "recursive delete (rm -rf)"
    for segment in _segments(_tokenize(command)):
        idx = _program_index(segment)
        if idx is None or _program_name(segment[idx]) != "rm":
            continue
        for token in segment[idx + 1 :]:
            if token == "--recursive":
                return label
            if token.startswith("-") and not token.startswith("--"):
                if "r" in token.lower():
                    return label
    return None


def _is_absolute_token(token: str) -> bool:
    return os.path.isabs(token) or bool(_WINDOWS_ABS.match(token))


def _expand_glob(token: str, cwd: Path) -> list[str]:
    """Expand a glob token against the filesystem (F5); keep it literal when nothing matches."""
    if not any(c in token for c in "*?["):
        return [token]
    expanded = os.path.expanduser(os.path.expandvars(token))
    pattern = expanded if _is_absolute_token(expanded) else str(cwd / expanded)
    try:
        matches = glob.glob(pattern)
    except OSError:
        matches = []
    return matches or [token]


def _resolve_token(token: str, cwd: Path) -> Path | None:
    expanded = os.path.expanduser(os.path.expandvars(token))
    if not _is_absolute_token(expanded):
        expanded = str(cwd / expanded)
    return _safe_norm(expanded)


def _effective_cwd(args: dict, settings: Settings) -> Path:
    """The cwd a `shell_run` executes in: the explicit `cwd` arg, else the workspace.

    Resolved like :meth:`Settings.allowed_roots` so the gate below compares
    like with like even when the effective platform differs from the host.
    """
    cwd_arg = args.get("cwd")
    if cwd_arg:
        run_cwd = Path(os.path.expanduser(str(cwd_arg)))
        if not run_cwd.is_absolute():
            run_cwd = Path.cwd() / run_cwd
        return run_cwd.resolve()
    return Path(settings.workspace).resolve()


def _shell_path_targets(command: str, cwd: str | Path | None = None) -> list[Path]:
    """Path-ish tokens in a shell command, resolved against the run cwd.

    Bare names count (so ``echo x > MEMORY.md`` is caught when ``cwd`` is the workspace),
    flags/operators/env assignments are skipped, and globs are expanded first.
    """
    base = Path(cwd) if cwd else Path.cwd()
    out: list[Path] = []
    for token in _tokenize(command):
        if not token or _is_operator(token) or _is_redirect(token) or token.startswith("-"):
            continue
        if _ENV_ASSIGN.match(token):
            continue
        for candidate in _expand_glob(token, base):
            path = _resolve_token(candidate, base)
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

    deny_roots = [p for p in (_safe_norm(dp) for dp in settings.policy.effective_deny_paths()) if p]
    protected = _protected_paths(settings)

    # The deny list always wins, for reads and writes alike.
    for target in targets:
        if _is_within(target, deny_roots):
            return "deny", f"path is on the deny list: {target}"

    # Workspace control files (persona, MEMORY.md, skills/, scope, logs) are never writable.
    if tool.name in _WRITES_PATH:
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

    roots = settings.allowed_roots()

    if tool.name == "shell_run":
        command = str(args.get("command", ""))
        label = platform.dangerous_shell_match(command)
        if label:
            return "deny", f"blocked dangerous command: {label}"
        rm = _dangerous_rm(command)
        if rm:
            return "deny", f"blocked dangerous command: {rm}"
        if settings.policy.shell_allowlist and _CMD_SUBST.search(command):
            return "deny", "command substitution not allowed with shell_allowlist"

        # Gate the effective working directory before it can relocate relative
        # tokens — the `cwd` arg when given, else the workspace (N9).
        run_cwd = _effective_cwd(args, settings)
        resolved_cwd = _safe_norm(str(run_cwd))
        if resolved_cwd is None:
            return "deny", "invalid path: cwd"
        if _is_within(resolved_cwd, deny_roots):
            return "deny", f"path is on the deny list: {resolved_cwd}"
        if not _is_within(resolved_cwd, roots):
            return "deny", f"path outside allowed roots: {resolved_cwd}"

        # Deny-list / protected must win even for paths used inside a shell command.
        # Reads stay conservative: protected files are denied in the shell, use fs_read.
        for target in _shell_path_targets(command, run_cwd):
            if _is_within(target, deny_roots):
                return "deny", f"path is on the deny list: {target}"
            if _is_within(target, protected):
                return "deny", f"protected file: {target} (use fs_read to read it)"
            if folder_modes and _folder_mode(target, folder_modes) == "deny":
                return "deny", f"folder policy denies: {target}"
        if settings.policy.shell_allowlist:
            allowed = {_program_name(p) for p in settings.policy.shell_allowlist}
            programs = _shell_programs(command)
            if not programs or any(p not in allowed for p in programs):
                return "deny", f"command not in shell allowlist: {programs}"

    for target in targets:
        if not _is_within(target, roots):
            return "deny", f"path outside allowed roots: {target}"

    if (
        mode == "full-auto"
        and tool.name == "shell_run"
        and not settings.policy.shell_allowlist
    ):
        return "deny", "full-auto refuses unconstrained shell; set shell_allowlist"

    # Teaching or forgetting a skill always needs a human decision: never
    # auto-approved (folder auto, full-auto, auto_approve), never session-
    # granted (see approvals._grantable), denied outright in readonly mode.
    if tool.name in ALWAYS_ASK_TOOLS:
        if mode == "readonly":
            return "deny", "policy mode is read-only"
        return "ask", "skill changes always need confirmation"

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
