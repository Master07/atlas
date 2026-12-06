from __future__ import annotations

import glob
import os
import re
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from urllib.parse import unquote, urlparse

from ..approvals import ALWAYS_ASK_TOOLS
from ..config import Settings
from ..job_approvals import JOB_APPROVALS_FILENAME
from ..platform import PolicyError, current, effective_platform, normpath
from ..platform.base import _NORMALIZER_STATS, _normalizer_fs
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
    "security_ffuf": ("wordlist",),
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


def _is_within_normed(path: Path, roots: list[Path]) -> bool:
    """Like :func:`_is_within`, but every argument is already normalised (B5).

    Compares part tuples instead of walking ``path.parents``: the parents walk
    builds a fresh Path per ancestor per root, which dominates ``decide()``
    time on long commands. A longer-parts prefix is exactly ancestor-or-self.
    """
    parts = path.parts
    for root in roots:
        rp = root.parts
        if len(rp) <= len(parts) and parts[: len(rp)] == rp:
            return True
    return False


def deny_path_containing(path: str | Path, settings: Settings) -> Path | None:
    """The first effective deny path that contains ``path``, else None."""
    for denied in settings.deny_roots():
        if _is_within(Path(path), [denied]):
            return denied
    return None


#: Per-``decide()`` memo cache stack (B5). ``decide()`` pushes a fresh dict on
#: entry and pops it on exit, so every ``_safe_norm`` call in one decision —
#: roots, tokens, nested scripts — computes each distinct path once. Outside
#: ``decide()`` the stack is empty and ``_safe_norm`` behaves exactly as before.
@dataclass
class _DecideFrame:
    memo: dict[str, Path | None] = field(default_factory=dict)
    stats: dict = field(default_factory=lambda: {"norm": 0, "hits": 0, "fs": 0, "fs_ms": 0.0})


_DECIDE_CACHE_STACK: ContextVar[tuple[_DecideFrame, ...]] = ContextVar(
    "atlas_decide_cache_stack", default=(),
)


def decide_stats() -> dict:
    """Snapshot of the active decision only; zero outside decide()."""
    stack = _DECIDE_CACHE_STACK.get()
    return dict(stack[-1].stats) if stack else {
        "norm": 0, "hits": 0, "fs": 0, "fs_ms": 0.0,
    }


def _decide_cache() -> dict[str, Path | None] | None:
    stack = _DECIDE_CACHE_STACK.get()
    return stack[-1].memo if stack else None


def _safe_norm(path: str | Path) -> Path | None:
    memo = _decide_cache()
    if memo is None:
        try:
            return normpath(path)
        except (PolicyError, OSError, RuntimeError):
            # A symlink loop makes resolve() raise RuntimeError; treat it like an
            # unresolvable path so callers fail closed instead of crashing (H6).
            return None
    stats = _DECIDE_CACHE_STACK.get()[-1].stats
    stats["norm"] += 1
    key = str(path)
    if key in memo:
        stats["hits"] += 1
        return memo[key]
    try:
        result: Path | None = normpath(path)
    except (PolicyError, OSError, RuntimeError):
        result = None
    memo[key] = result
    return result


def _resolved_dir(path: str | Path) -> Path:
    """Resolve a base dir like Settings.allowed_roots does (R3).

    The allowed roots are resolved by ``Settings.allowed_roots`` while the
    protected files were not, so on a host whose temp dir is reached through a
    symlink (``/var`` → ``/private/var``) and under simulated win32 rules
    (which do not resolve) the two sides disagree and a protected write reads
    as a clean one. Resolving here keeps both sides in the same form.
    """
    try:
        return _normalizer_fs(Path(path).resolve, strict=False)
    except (OSError, RuntimeError):
        return Path(path)


def _protected_paths(settings: Settings) -> list[Path]:
    """Workspace control files that fs_*/shell may read but never write (R1)."""
    workspace = _resolved_dir(settings.workspace)
    state = _resolved_dir(settings.state_dir)
    return [
        workspace / "IDENTITY.md",
        workspace / "SOUL.md",
        workspace / "USER.md",
        workspace / "MEMORY.md",
        # The staged memory proposal: only the approval path may apply it,
        # otherwise the model could write one and get it approved.
        workspace / "MEMORY.proposed.md",
        # Daily memory notes dir: readable when enabled via fs_read, never writable by fs_*/shell.
        workspace / "memory",
        # The heartbeat's standing instructions: scheduled runs read and follow it.
        workspace / "HEARTBEAT.md",
        workspace / "skills",
        workspace / SCOPE_FILENAME,  # legacy location, still honoured; must not be writable
        state / SCOPE_FILENAME,
        state / "approvals.db",
        state / "approvals.db-wal",
        state / "approvals.db-shm",
        state / "approvals.db-journal",
        state / "approvals.log",
        state / "audit.jsonl",
        state / "audit.jsonl.1",
        state / "security-log.jsonl",
        state / "jobs.log",
        state / "heartbeat.log",
        # The skill toggle state and the job-approval queue: writable only by
        # the store/queue themselves, never through fs_* or shell_run — even
        # when state_dir sits inside the workspace.
        state / SKILLS_STATE_FILENAME,
        state / JOB_APPROVALS_FILENAME,
        # Whether Atlas is suspended (lifecycle L1): only a person resumes it, never a tool.
        state / "suspension.json",
        state / "tasks.db",  # background tasks (P5a): only the user's Start and the task runner change them
        state / "lifecycle-blocked.json",  # the blocked-actions count (L1 trigger B)
        # Lines the person said never to suggest again. Only they can change it.
        state / "memory-never.json",
        # Offboarding & lifecycle tracking records (L2a/L2b): never writable by tools.
        state / "install.json",
        state / "file-record.jsonl",
        state / "key-names.json",
        state / "startup-record.jsonl",
        state / "offboarding-pointer.json",
    ]


def protected_paths(settings: Settings) -> list[Path]:
    """Workspace control files that tools may read but never write.

    The public name for :func:`_protected_paths`, for screens and descriptions
    that list the files without reaching into a private name.
    """
    return _protected_paths(settings)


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
# Keywords after which the next word starts a new command. Used only so a
# `case` used as an ordinary argument (`echo case`) is not mistaken for a
# `case` statement.
_COMMAND_INTRODUCERS = frozenset(
    {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "(", "time", "coproc"}
)


_ANSI_C_ESCAPES = {
    "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f",
    "n": "\n", "r": "\r", "t": "\t", "v": "\v",
    "\\": "\\", "'": "'", '"': '"', "?": "?",
}


def _decode_ansi_c(body: str) -> str:
    """Decode a ``$'…'`` body the way bash does (R8).

    Handles the C escapes, ``\\xHH``, ``\\NNN`` octal, ``\\uHHHH``,
    ``\\UHHHHHHHH`` and ``\\cX``. An unknown escape keeps its backslash, so
    ``$'\\q'`` stays ``\\q``; nothing here can hide a protected name from the
    caller, because a ``$'…'`` token is also never "simple".
    """
    out: list[str] = []
    i, n = 0, len(body)
    hexdigits = "0123456789abcdefABCDEF"
    while i < n:
        ch = body[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        i += 1
        if i >= n:
            out.append("\\")
            break
        esc = body[i]
        i += 1
        if esc in _ANSI_C_ESCAPES:
            out.append(_ANSI_C_ESCAPES[esc])
            continue
        if esc == "x":
            j = i
            while j < n and j < i + 2 and body[j] in hexdigits:
                j += 1
            if j > i:
                out.append(chr(int(body[i:j], 16)))
            else:
                out.append("\\x")
            i = j
            continue
        if esc in "01234567":
            j = i - 1
            while j < n and j < i + 2 and body[j] in "01234567":
                j += 1
            out.append(chr(int(body[i - 1:j], 8)))
            i = j
            continue
        if esc in "uU":
            width = 4 if esc == "u" else 8
            j = i
            while j < n and j < i + width and body[j] in hexdigits:
                j += 1
            if j > i:
                try:
                    out.append(chr(int(body[i:j], 16)))
                except ValueError:
                    out.append("?")
            i = j
            continue
        if esc == "c":
            if i < n:
                out.append(chr(ord(body[i]) & 0x1F))
                i += 1
            continue
        out.append("\\")
        out.append(esc)
    return "".join(out)


def _tokenize(command: str, *, stdin_bodies: list[str] | None = None) -> list[str]:
    """Split a shell command into tokens, keeping Windows backslashes.

    - Quotes are stripped; quoted content stays one token.
    - ``\\`` escapes the next character (kept literally so ``C:\\Windows`` survives).
    - Operators (``;`` ``|`` ``&&`` ``&`` ``<`` ``>``) become their own tokens, and a
      glued redirect (``>x``, ``>>x``, ``2>x``) is split into operator + path.
    - An unquoted newline ends the command like ``;``; ``\r`` is always a
      literal word character, even before ``\n`` (H3, exactly like sh: bash
      and dash try ``cd 'notes\r'``, they never strip it). A
      backslash-newline is a line continuation (no separator). Heredoc bodies
      (``<<DELIM`` … ``DELIM``) are skipped: they are stdin data, not commands.
    """
    tokens: list[str] = []
    buf: list[str] = []
    after_heredoc = False  # the previous token was `<<`: next word is its delimiter
    heredoc_strip = False  # `<<-`: ignore leading tabs when matching the delimiter
    heredocs: list[tuple[str, bool]] = []  # recorded (delimiter, strip-tabs) pairs
    arith_depth = 0  # inside `$(( … ))`: `<`/`>` there are operators, not heredocs
    case_depth = 0  # inside a `case … esac`
    case_expect_in = False  # saw `case`, waiting for its `in`
    case_pattern = False  # inside a case pattern (after `in`/`;;`, until `)`)
    command_start = True  # the next word is a command word (not an argument)

    def flush() -> None:
        nonlocal after_heredoc, heredoc_strip, case_depth, case_expect_in
        nonlocal case_pattern, command_start
        if buf:
            word = "".join(buf)
            tokens.append(word)
            buf.clear()
            if word == "case" and command_start:
                case_depth += 1
                case_expect_in = True
            elif word == "esac":
                case_depth = max(0, case_depth - 1)
                case_expect_in = False
                case_pattern = False
            elif case_expect_in and word == "in":
                case_expect_in = False
                case_pattern = True
            command_start = word in _COMMAND_INTRODUCERS
            if after_heredoc:
                if word == "-" and not heredoc_strip:
                    heredoc_strip = True  # `<<- DELIM`: the delimiter still follows
                else:
                    delim, strip = word, heredoc_strip
                    if word.startswith("-") and len(word) > 1 and not heredoc_strip:
                        strip, delim = True, word[1:]  # `<<-DELIM`
                    heredocs.append((delim, strip))
                    after_heredoc, heredoc_strip = False, False

    def skip_heredocs(pos: int) -> int:
        """Skip heredoc bodies starting at ``pos``; ``pos`` when unclosed."""
        while heredocs:
            delim, strip = heredocs[0]
            j = pos
            found: int | None = None
            while True:
                nl = command.find("\n", j)
                line = command[j:] if nl == -1 else command[j:nl]
                end = n if nl == -1 else nl + 1
                if line.endswith("\r"):
                    line = line[:-1]
                if strip:
                    line = line.lstrip("\t")
                if line == delim:
                    found = end
                    break
                if nl == -1:
                    break
                j = end
            if found is None:
                return pos  # unclosed: keep the rest so nothing is missed
            if stdin_bodies is not None:
                body = command[pos:j]
                stdin_bodies.append("\n".join(line.lstrip("\t") for line in body.split("\n")) if strip else body)
            heredocs.pop(0)
            pos = found
        return pos

    i, n = 0, len(command)
    while i < n:
        ch = command[i]
        if arith_depth:
            # Inside `$(( … ))`: consume literally so `<<`/`<` are shifts and
            # comparisons, never a phantom heredoc (H1).
            buf.append(ch)
            if ch == "(":
                arith_depth += 1
            elif ch == ")":
                arith_depth -= 1
            i += 1
            continue
        if ch == "'" and buf and buf[-1] == "$":
            # ANSI-C quoting `$'…'`: decode the body so `$'\x4d'EMORY.md`
            # resolves to `MEMORY.md` and cannot slip past protected matching
            # (R8). The `$` is dropped; the decoded text joins the word.
            buf.pop()
            i += 1
            body: list[str] = []
            while i < n:
                c = command[i]
                if c == "\\" and i + 1 < n:
                    body.append(c)
                    body.append(command[i + 1])
                    i += 2
                    continue
                if c == "'":
                    i += 1
                    break
                body.append(c)
                i += 1
            buf.append(_decode_ansi_c("".join(body)))
            continue
        if ch in "'\"":
            quote = ch
            i += 1
            while i < n:
                c = command[i]
                if c == "\\" and quote == '"' and i + 1 < n:
                    nxt = command[i + 1]
                    if nxt == "\n":  # line continuation inside "..."
                        i += 2
                        continue
                    if nxt == "\r" and i + 2 < n and command[i + 2] == "\n":
                        i += 3
                        continue
                    buf.append(c)
                    buf.append(nxt)
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    break
                buf.append(c)
                i += 1
            continue
        if ch == "\\":
            if i + 1 < n and command[i + 1] == "\n":
                i += 2  # line continuation: join the lines, no separator
                continue
            if (
                i + 2 < n
                and command[i + 1] == "\r"
                and command[i + 2] == "\n"
            ):
                i += 3
                continue
            buf.append(ch)
            if i + 1 < n:
                buf.append(command[i + 1])
                i += 2
            else:
                i += 1
            continue
        if ch == "$" and command.startswith("$((", i):
            buf.append("$((")
            i += 3
            arith_depth = 1
            continue
        if ch == "#" and not buf:
            # A `#` at the start of an unquoted word comments out the rest of
            # the line; `<<` inside it is text, not a heredoc (H1).
            nl = command.find("\n", i)
            i = n if nl == -1 else nl
            continue
        if ch == "\n":
            flush()
            after_heredoc, heredoc_strip = False, False
            command_start = True
            tokens.append(";")
            i += 1
            i = skip_heredocs(i)
            continue
        if ch == "\r":
            # `\r` is always a literal character inside the word, even before
            # `\n`: bash and dash try `cd 'notes\r'`, they never strip it, so
            # only `\n` ends the command (H3). Dropping the `\r` modelled `cd
            # notes` as succeeding while the real shell stayed put — the
            # oracle caught the gap (B1).
            buf.append(ch)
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
            # In a case pattern `<<` is literal text, but still emit the
            # operator so a later redirect target is never swallowed; just do
            # not start a heredoc there (H1).
            if op == "<<" and not (case_pattern and case_depth):
                after_heredoc, heredoc_strip = True, False
            else:
                after_heredoc, heredoc_strip = False, False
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
            after_heredoc, heredoc_strip = False, False
            if not op.startswith("&>"):
                command_start = True  # `&&` / background boundary
            continue
        if ch in "|;":
            flush()
            op = ch
            i += 1
            if op == "|" and i < n and command[i] == "|":
                op = "||"
                i += 1
            if ch == ";" and i < n and command[i] == ";" and case_depth:
                case_pattern = True  # `;;` starts the next case pattern
            tokens.append(op)
            after_heredoc, heredoc_strip = False, False
            command_start = True
            continue
        buf.append(ch)
        if ch == ")" and case_pattern:
            case_pattern = False  # the pattern's closing paren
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


def _segments_with_separators(
    tokens: list[str],
) -> list[tuple[list[str], str | None, str | None]]:
    """Split tokens into ``(segment, separator-before, separator-after)`` triples.

    Empty segments (from leading or doubled separators) are dropped like in
    :func:`_segments`, but a ``|`` or ``&`` next to a surviving segment is still
    reported, so the cwd scan can tell subshell parts (pipeline parts, ``&``
    jobs) from sequential ones. When separators run together, the closest one
    wins on each side.
    """
    triples: list[tuple[list[str], str | None, str | None]] = []
    current: list[str] = []
    before: str | None = None
    for token in tokens:
        if _is_separator(token):
            if current:
                triples.append((current, before, token))
                current = []
            before = token
            continue
        current.append(token)
    if current:
        triples.append((current, before, None))
    return triples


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


def _is_cwd_independent(token: str) -> bool:
    """True when a token resolves without knowing the shell cwd.

    Absolute paths, `~`-anchored paths (but not the cwd-tracking `~+`/`~-`),
    and `$HOME`/`${HOME}`-anchored paths all resolve exactly even while the
    running cwd is unknown, so they are checked against the deny list and the
    protected paths instead of going to the unknown branch.
    """
    if _is_absolute_token(token):
        return True
    if token.startswith("~") and not token.startswith(("~+", "~-")):
        return True
    if token in ("$HOME", "${HOME}"):
        return True
    return token.startswith(("$HOME/", "$HOME\\", "${HOME}/", "${HOME}\\"))


# `$PWD`/`${PWD}` track the shell's cwd; `$OLDPWD`/`${OLDPWD}` track the
# directory before the last `cd`. The trailing guard keeps `$PWDX`/`$OLDPWD2`
# (different variables) from matching.
_RUNNING_CWD_VAR = re.compile(r"\$(?:PWD(?![A-Za-z0-9_])|\{PWD\})")
_PREV_CWD_VAR = re.compile(r"\$(?:OLDPWD(?![A-Za-z0-9_])|\{OLDPWD\})")


def _substitute_cwd_refs(
    token: str, running: str | Path, prev: str | Path | None
) -> str | None:
    """Expand `~+`/`~-` and `$PWD`/`$OLDPWD` against the modelled shell cwd.

    `~+` and `$PWD`/`${PWD}` become the running cwd; `~-` and
    `$OLDPWD`/`${OLDPWD}` become the previous running cwd. Returns None when
    the token needs the previous cwd and it is unknown, so the caller treats
    the token as unknown. Never consults the policy process's own
    environment: its PWD is not the shell's.
    """
    if token.startswith("~+"):
        rest = token[2:]
        if rest == "" or rest.startswith("/"):
            token = str(running) + rest
    elif token.startswith("~-"):
        rest = token[2:]
        if rest == "" or rest.startswith("/"):
            if prev is None:
                return None
            token = str(prev) + rest
    if _RUNNING_CWD_VAR.search(token):
        token = _RUNNING_CWD_VAR.sub(lambda _m: str(running), token)
    if _PREV_CWD_VAR.search(token):
        if prev is None:
            return None
        token = _PREV_CWD_VAR.sub(lambda _m: str(prev), token)
    return token


_CWD_BRACE_REF = re.compile(r"\$\{([^}]*)\}")
_CWD_TILDE_REF = re.compile(r"~[+\-]?\d+")


#: Characters bash/dash treat as a word boundary for tilde expansion: whitespace
#: and the shell metacharacters that start a new word.
_WORD_BREAK = re.compile(r"[\s|&;()<>]")


def _tilde_expands(text: str, i: int) -> bool:
    """True when the unquoted ``~`` at ``text[i]`` may expand in our shells.

    bash and dash expand a tilde prefix only at the start of a word, or in an
    assignment value — right after the ``=`` and after each ``:`` in that value.
    Anywhere else ``~`` is a literal character, so ``HEAD~1``, ``v1.0~1`` and
    ``MEMOR~1.MD`` are ordinary words (P2c.1).
    """
    # macOS runs zsh -c without -f: ~/.zshenv can enable magic_equal_subst,
    # which expands tilde after ANY '='. Apply that conservative rule everywhere.
    if i > 0 and text[i - 1] == "=":
        return True
    start = i
    while start > 0 and not _WORD_BREAK.match(text[start - 1]):
        start -= 1
    if start == i:
        return True
    # magic_equal_subst also expands after colons in any word containing '='.
    return text[i - 1] == ":" and "=" in text[start:i]


def _cwd_ref_unresolvable(token: str) -> bool:
    """True for cwd references the scan cannot resolve exactly (H4).

    `${PWD}` and `${OLDPWD}` expand against the modelled cwd, but any other
    brace form mentioning PWD/OLDPWD (`${PWD:-x}`, `${PWD%/*}`, `${PWD#*/}`,
    `${OLDPWD:-x}`, …) cannot be resolved, and `~+N`/`~-N` index the directory
    stack. All of those may point anywhere, so they are treated as unknown
    rather than resolved as relative paths. A `~` is only a cwd reference
    where the shell would expand it (P2c.1), so `main~3` is a plain word.
    """
    for match in _CWD_BRACE_REF.finditer(token):
        if match.group(0) in ("${PWD}", "${OLDPWD}"):
            continue
        if re.search(r"(?<![A-Za-z0-9_])(?:PWD|OLDPWD)(?![A-Za-z0-9_])", match.group(1)):
            return True
    return any(
        _tilde_expands(token, match.start())
        for match in _CWD_TILDE_REF.finditer(token)
    )


#: Brace-expansion bound (B2): a word expanding to more results is unknown.
_BRACE_BOUND = 64


class _BraceBound(Exception):
    """A brace expansion exceeded :data:`_BRACE_BOUND` results."""


_RANGE_INT = re.compile(r"-?\d+")


def _brace_range(content: str) -> list[str] | None:
    """Values for ``x..y[..step]``, or None when ``content`` is not a range (B2).

    Numeric ranges keep zero-padding (modern bash/zsh); when padding is
    present the plain form is emitted too, so bash 3.2 (which strips it) is
    covered as well. Mixed ranges (``{a..3}``), a zero step and a step whose
    sign contradicts the direction are literal, like in bash.
    """
    parts = content.split("..")
    if len(parts) not in (2, 3):
        return None
    step: int | None = None
    if len(parts) == 3:
        if not _RANGE_INT.fullmatch(parts[2]):
            return None
        step = int(parts[2])
        if step == 0:
            return None
    lo_s, hi_s = parts[0], parts[1]
    if _RANGE_INT.fullmatch(lo_s or "x") and _RANGE_INT.fullmatch(hi_s or "x"):
        lo, hi = int(lo_s), int(hi_s)
        if step is None:
            incr = 1 if hi >= lo else -1
        elif (hi >= lo) != (step > 0):
            return None
        else:
            incr = step
        stop = hi + (1 if incr > 0 else -1)
        if len(range(lo, stop, incr)) > _BRACE_BOUND:
            raise _BraceBound
        width = 0
        for raw in (lo_s, hi_s):
            digits = raw[1:] if raw.startswith("-") else raw
            if len(digits) > 1 and digits.startswith("0"):
                width = max(width, len(digits))
        out: list[str] = []
        for value in range(lo, stop, incr):
            text = str(value)
            if width:
                sign = "-" if text.startswith("-") else ""
                text = sign + text[len(sign) :].rjust(width, "0")
                out.append(text)
                if str(value) != text:
                    out.append(str(value))
            else:
                out.append(text)
        return out
    if len(lo_s) == 1 and len(hi_s) == 1 and lo_s.isdigit() == hi_s.isdigit():
        lo_c, hi_c = ord(lo_s), ord(hi_s)
        if step is None:
            incr = 1 if hi_c >= lo_c else -1
        elif (hi_c >= lo_c) != (step > 0):
            return None
        else:
            incr = step
        stop = hi_c + (1 if incr > 0 else -1)
        if len(range(lo_c, stop, incr)) > _BRACE_BOUND:
            raise _BraceBound
        return [chr(c) for c in range(lo_c, stop, incr)]
    return None


def _split_top_level(content: str) -> list[str]:
    """Split ``content`` on commas outside any nested braces (B2)."""
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    for k, ch in enumerate(content):
        if ch == "{" and not (k and content[k - 1] == "\\"):
            depth += 1
        elif ch == "}" and not (k and content[k - 1] == "\\"):
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            parts.append("".join(current))
            current = []
            continue
        current.append(ch)
    parts.append("".join(current))
    return parts


def _find_brace_group(word: str) -> tuple[int, int, list[str]] | None:
    """``(start, end, alternatives)`` for the first expandable group (B2).

    The leftmost ``{`` that is neither ``$``- nor ``\\``-preceded opens a
    group when it has a matching ``}`` and the top-level content holds a
    comma or a valid ``..`` range; anything else (``{}``, ``{a}``,
    ``${…}``, ``\\{…``) is literal.
    """
    i, n = 0, len(word)
    while i < n:
        if word[i] != "{" or (i and word[i - 1] in "$\\"):
            i += 1
            continue
        depth = 0
        j = i
        while j < n:
            if word[j] == "{" and not (j and word[j - 1] == "\\"):
                depth += 1
            elif word[j] == "}" and not (j and word[j - 1] == "\\"):
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if j >= n or depth != 0:
            i += 1  # unbalanced: literal, keep scanning
            continue
        content = word[i + 1 : j]
        pieces = _split_top_level(content)
        if len(pieces) > 1:
            return (i, j, pieces)
        values = _brace_range(content)
        if values is not None:
            return (i, j, values)
        i += 1  # not a group: literal, keep scanning
    return None


def _expand_braces_into(word: str, out: list[str]) -> None:
    """Append the brace expansions of ``word`` to ``out`` (B2)."""
    group = _find_brace_group(word)
    if group is None:
        if len(out) >= _BRACE_BOUND:
            raise _BraceBound
        out.append(word)
        return
    start, end, alternatives = group
    prefix, suffix = word[:start], word[end + 1 :]
    for alt in alternatives:
        _expand_braces_into(prefix + alt + suffix, out)


def _expand_braces(word: str) -> list[str] | None:
    """Brace-expand one word (``{a,b}``, ``{1..3}``); None over 64 results (B2).

    Modern bash/zsh semantics; ``{}``, ``{a}`` and ``$``- or
    ``\\``-preceded braces stay literal.
    """
    if "{" not in word:
        return [word]
    out: list[str] = []
    try:
        _expand_braces_into(word, out)
    except _BraceBound:
        return None
    return out


def _unescape_word(word: str) -> str:
    """Remove POSIX backslash escapes (``\\X`` → ``X``); a trailing ``\\`` stays (B2)."""
    if "\\" not in word:
        return word
    out: list[str] = []
    i, n = 0, len(word)
    while i < n:
        if word[i] == "\\" and i + 1 < n:
            i += 1
            out.append(word[i])
        else:
            out.append(word[i])
        i += 1
    return "".join(out)


def _expand_glob(
    token: str, cwd: str | Path, prev: str | Path | None = None
) -> list[str]:
    """Expand a glob token against the filesystem (F5); keep it literal when nothing matches."""
    substituted = _substitute_cwd_refs(token, cwd, prev)
    if substituted is None:
        # Needs an unknown previous cwd; the scan loop routes the original
        # token to unknown_tokens before calling here.
        return [token]
    if not any(c in substituted for c in "*?["):
        return [substituted]
    expanded = os.path.expanduser(os.path.expandvars(substituted))
    pattern = expanded if _is_absolute_token(expanded) else str(Path(cwd) / expanded)
    try:
        matches = _normalizer_fs(glob.glob, pattern)
    except OSError:
        matches = []
    return matches or [substituted]


_HOME_VAR = re.compile(r"\$(?:HOME(?![A-Za-z0-9_])|\{HOME\})")
_LEFTOVER_VAR = re.compile(r"\$(?:[A-Za-z_{]|env:)", re.IGNORECASE)


def _resolve_token(
    token: str, cwd: str | Path, prev: str | Path | None = None
) -> Path | None:
    substituted = _substitute_cwd_refs(token, cwd, prev)
    if substituted is None:
        return None
    # `$HOME`/`${HOME}` is the user's home in every shell (PowerShell too),
    # even when the HOME env var is unset (normal on Windows): expand it like
    # `~` instead of leaving it to expandvars.
    substituted = _HOME_VAR.sub(lambda _m: os.path.expanduser("~"), substituted)
    expanded = os.path.expanduser(os.path.expandvars(substituted))
    if _LEFTOVER_VAR.search(expanded):
        # A variable we cannot expand (unset, `$env:X`, …) may point anywhere:
        # fail closed (unknown → ask at most, deny on a protected name) rather
        # than resolving the literal text as a relative path.
        return None
    if not _is_absolute_token(expanded):
        skipped = _skip_leaf(expanded, cwd)
        if skipped is not None:
            return skipped
        expanded = str(Path(cwd) / expanded)
    return _safe_norm(expanded)


def _skip_leaf(expanded: str, cwd: str | Path) -> Path | None:
    """Join a non-path token onto the already-normalised cwd (B5).

    A relative word with no separator and no dot that names nothing in the cwd
    cannot be a symlink, so resolving it would just re-resolve the cwd: return
    ``norm(cwd)/leaf`` instead of hitting the filesystem again. The leaf is
    still reported (so a missing ``skills`` still matches the protected dir) —
    only the redundant ``resolve()`` is skipped. POSIX only: win32 words keep
    the full normaliser (stream/8.3 checks). Outside ``decide()`` there is no
    memo cache, so always take the full path.
    """
    if _decide_cache() is None or effective_platform() == "win32":
        return None
    if not expanded or "/" in expanded or "\\" in expanded or "." in expanded:
        return None
    parent = _safe_norm(cwd)
    if parent is None:
        return None
    try:
        exists = _normalizer_fs((Path(cwd) / expanded).exists)
    except OSError:
        return None
    if exists:
        return None
    leaf = expanded.lower() if effective_platform() == "darwin" else expanded
    joined: Path = parent / leaf  # type: ignore[operator]
    return joined


def _effective_cwd(args: dict, settings: Settings) -> Path:
    """The cwd a `shell_run` executes in: the explicit `cwd` arg, else the workspace.

    Resolved like :meth:`Settings.allowed_roots` so the gate below compares
    like with like even when the effective platform differs from the host.
    """
    cwd_arg = args.get("cwd")
    if cwd_arg:
        run_cwd = Path(os.path.expanduser(str(cwd_arg)))
        if not run_cwd.is_absolute():
            run_cwd = Path(settings.workspace) / run_cwd
        return _normalizer_fs(run_cwd.resolve)
    return _normalizer_fs(Path(settings.workspace).resolve)


# Programs that move the shell's working directory. `cd` is universal; `pushd`
# and `popd` are bash/cmd builtins and `chdir` is cmd's spelling of `cd`.
# Under win32 rules PowerShell's Set-Location (alias sl), Push-Location and
# Pop-Location count too (matched case-insensitively via _program_name).
_SHELL_CWD_MOVERS = frozenset({"cd", "chdir", "pushd", "popd"})
_WIN32_CWD_MOVERS = frozenset({"set-location", "sl", "push-location", "pop-location"})
# popd/Pop-Location depend on the directory stack, which the scan does not
# model, so they always leave the running cwd unknown (fail closed).
_CWD_STACK_POPS = frozenset({"popd", "pop-location"})


def _cd_target(
    segment: list[str], prog_idx: int, win32: bool
) -> tuple[str | None, bool, bool]:
    """The cwd-mover's ``(target, physical, bad_flag)``.

    `target` is the target directory token, or None when there is none.
    `physical` is True when POSIX `-P`/`--physical` (last `-L`/`-P` wins)
    asks the shell to resolve symlinks. `bad_flag` is True when a POSIX flag
    outside `-L`/`-P`/`--logical`/`--physical` was seen, which leaves the cwd
    unknown. Redirections are skipped and `--` ends flag parsing, so
    `cd -- -odd` keeps `-odd` as its target. Under win32 rules every flag is
    skipped as before (no physical mode, no bad flags).
    """
    verbatim = False
    physical = False
    bad_flag = False
    i, n = prog_idx + 1, len(segment)
    while i < n:
        token = segment[i]
        if _is_redirect(token):
            i += 1 if _redirect_is_dup(token) else 2
            continue
        if _is_operator(token) or not token:
            i += 1
            continue
        if verbatim:
            return token, physical, bad_flag
        if token == "--":
            verbatim = True
            i += 1
            continue
        if token.startswith("-") and token != "-":
            if win32:
                i += 1
                continue
            if token in ("--physical", "--logical"):
                physical = token == "--physical"
            elif len(token) > 1 and all(c in "LP" for c in token[1:]):
                physical = token[-1] == "P"
            else:
                bad_flag = True
            i += 1
            continue
        if win32 and token.lower() == "/d":
            i += 1
            continue
        return token, physical, bad_flag
    return None, physical, bad_flag


def _cd_target_unresolvable(target: str, win32: bool) -> bool:
    """True when a cwd-mover target cannot be resolved statically (N3).

    Variables, command substitution, backticks, `-`, and globs all depend on
    run-time state; under win32 rules `%…%` expands too.
    """
    if target == "-" or "$" in target or "`" in target:
        return True
    if any(c in target for c in "*?["):
        return True
    return win32 and "%" in target


def _scan_segment_tokens(
    segment: list[str],
    running: str | Path,
    prev: str | Path | None,
    unknown: bool,
    targets: list[Path],
    unknown_tokens: list[str],
    win32: bool = False,
    cwd_unknown: set[str] | None = None,
) -> None:
    """Resolve one segment's path tokens against ``running`` (or mark unknown).

    ``cwd_unknown`` records which unknown tokens are unknown only because the
    running cwd is (a mover with an unresolvable target), so ``decide()`` can
    word the reason correctly (R9). Tokens that cannot be resolved at all are
    in ``unknown_tokens`` only.
    """
    prog_idx = _program_index(segment)
    is_dd = prog_idx is not None and _program_name(segment[prog_idx]) == "dd"
    for token in segment:
        if is_dd and token.startswith("of=") and len(token) > 3:
            # `dd of=X` writes X even though the token has no spaces (B1):
            # resolve the value as the write target instead of the whole word.
            token = token[3:]
            if not token:
                continue
        if (
            not token
            or _is_operator(token)
            or _is_redirect(token)
            or token.startswith("-")
            or _ENV_ASSIGN.match(token)
        ):
            continue
        expanded = _expand_braces(token)
        if expanded is None:
            # Over the 64-result bound: fail closed (B2).
            unknown_tokens.append(token)
            continue
        for word in expanded:
            if _cwd_ref_unresolvable(word):
                # `${PWD…}`/`${OLDPWD…}` forms the substitution cannot resolve
                # exactly, and `~±N` directory-stack indices, may point anywhere:
                # fail closed instead of resolving them as relative paths (H4).
                unknown_tokens.append(word)
                continue
            if unknown and not _is_cwd_independent(word):
                unknown_tokens.append(word)
                if cwd_unknown is not None:
                    cwd_unknown.add(word)
                continue
            if _substitute_cwd_refs(word, running, prev) is None:
                # Needs the previous cwd (`~-`/`$OLDPWD`) and it is unknown.
                unknown_tokens.append(word)
                if cwd_unknown is not None:
                    cwd_unknown.add(word)
                continue
            for candidate in _expand_glob(word, running, prev):
                path = _resolve_token(candidate, running, prev)
                if path is not None:
                    targets.append(path)
                else:
                    # Unresolvable (e.g. a symlink loop): fail closed (H6).
                    unknown_tokens.append(candidate)
                if not win32:
                    plain = _unescape_word(candidate)
                    if plain != candidate:
                        # `M\EMORY.md` opens MEMORY.md in sh, so the unescaped
                        # form is checked too (B2). POSIX shells only: on
                        # win32 a backslash is a separator, not an escape.
                        unescaped = _resolve_token(plain, running, prev)
                        if unescaped is not None:
                            targets.append(unescaped)
                        else:
                            unknown_tokens.append(plain)


def _is_mover_word(token: str, win32: bool, movers: frozenset[str]) -> bool:
    """True when ``token`` names a cwd-moving builtin (not a path or flag)."""
    if (
        not token
        or _is_operator(token)
        or _is_redirect(token)
        or token.startswith("-")
        or _ENV_ASSIGN.match(token)
    ):
        return False
    if "/" in token or "\\" in token:
        return False
    program = _program_name(token) if win32 else os.path.basename(token)
    return program in movers


def _apply_mover(
    segment: list[str], running: str | Path, win32: bool, movers: frozenset[str]
) -> tuple[str | Path, bool, bool]:
    """Apply one segment's cwd mover: ``(running, became_unknown, mover_seen)``.

    ``mover_seen`` is True when the segment runs a cwd-moving builtin in this
    shell (a path like `./cd` is a subprocess, not a mover). ``running`` only
    changes on a successful move to an existing directory.
    """
    idx = _program_index(segment)
    if idx is None:
        return running, False, False
    # A mover inside a compound command (`if`, `while`, `{ }`, `!`, `case`, …)
    # runs conditionally or in a group the scan does not model, so the
    # resulting cwd is unknown (fail closed). Only a keyword in command
    # position counts: `echo if cd` is just an `echo`.
    if segment[idx] in _SIMPLE_KEYWORDS and any(
        _is_mover_word(t, win32, movers) for t in segment[idx + 1 :]
    ):
        return running, True, True
    if "/" in segment[idx] or "\\" in segment[idx]:
        return running, False, False  # `./cd` is a subprocess: cwd unchanged
    if win32:
        program = _program_name(segment[idx])
    else:
        # POSIX shells are case-sensitive: `CD` is not the `cd` builtin
        # (and `cd.exe` would be a subprocess, which cannot move the cwd).
        program = os.path.basename(segment[idx])
    if program not in movers:
        return running, False, False
    if any(_program_name(t) in _WRAPPERS for t in segment[:idx]):
        # `command cd` moves but `env cd` does not; fail closed instead of
        # guessing which wrapper runs.
        return running, True, True
    if program in _CWD_STACK_POPS:
        return running, True, True
    target, physical, bad_flag = _cd_target(segment, idx, win32)
    if bad_flag or target is None or _cd_target_unresolvable(target, win32):
        return running, True, True
    if not win32 and _unescape_word(target) != target:
        # `cd M\Y` and `cd "M\Y"` resolve differently and quote context is
        # gone post-tokenize; fail closed (B2).
        return running, True, True
    expanded = _expand_braces(target)
    if expanded is None or len(expanded) > 1:
        # Over the bound, or several words where the shell takes one
        # argument (`cd a b` fails); fail closed (B2).
        return running, True, True
    target = expanded[0]
    if _WINDOWS_ABS.match(target):
        return target, False, True  # drive/UNC: lexical (unprobeable off Windows)
    probe = Path(os.path.expanduser(target))
    if not probe.is_absolute():
        probe = Path(running) / target
    try:
        exists = _normalizer_fs(probe.is_dir)
    except OSError:
        return running, True, True
    if not exists:
        return running, True, True
    if physical:
        # `cd -P` resolves symlinks: `cd -P notes/link/..` lands in the
        # workspace, not in notes. (POSIX only; win32 stays lexical.)
        try:
            return _normalizer_fs(probe.resolve), False, True
        except (OSError, RuntimeError):
            # RuntimeError is a symlink loop; leave the cwd unknown (H6).
            return running, True, True
    # Collapsed lexically (no symlink resolution): POSIX `cd` is logical
    # by default, so `cd link && cd ..` lands back in the parent even
    # when `link` points elsewhere; file tokens still resolve physically.
    return Path(os.path.normpath(probe)), False, True


#: A per-segment token scanner: ``(segment, running, prev, unknown, targets,
#: unknown_tokens, win32, cwd_unknown) -> None``. :func:`_process_clause` runs
#: one over every clause; the path scan and the B4 write scan each pass theirs.
_SegmentScanner = Callable[
    [
        list[str], "str | Path", "str | Path | None", bool, list[Path],
        list[str], bool, "set[str] | None",
    ],
    None,
]


def _process_clause(
    clause: list[tuple[list[str], str | None, str | None]],
    running: str | Path,
    prev: str | Path | None,
    unknown: bool,
    background: bool,
    targets: list[Path],
    unknown_tokens: list[str],
    win32: bool,
    movers: frozenset[str],
    scan: _SegmentScanner = _scan_segment_tokens,
    cwd_unknown: set[str] | None = None,
) -> tuple[str | Path, str | Path | None, bool]:
    """Scan one clause (segments joined by ``|``/``&&``/``||``).

    Sequential parts propagate the running cwd (and the previous cwd, for
    `~-`/`$OLDPWD`); each pipeline group instead resolves its parts against a
    snapshot taken when the group starts, and a mover anywhere inside the
    group leaves the cwd unknown afterwards — the last part runs in the
    parent under zsh but in a subshell under bash/dash, so the parent cwd is
    unmodellable. A background (``&``) clause runs wholly in a subshell:
    movers inside it propagate within the clause (so an in-job write still
    resolves) but the parent cwd is restored afterwards, or marked unknown
    when a mover ran inside.
    """
    local = running
    local_prev = prev
    local_unknown = unknown
    subshell_mover = False
    k, n = 0, len(clause)
    while k < n:
        segment, before, after = clause[k]
        if before == "|" or after == "|":
            end = k
            while end + 1 < n and clause[end][2] == "|":
                end += 1
            snapshot, snapshot_prev = local, local_prev
            for p in range(k, end + 1):
                part = clause[p][0]
                scan(
                    part, snapshot, snapshot_prev, local_unknown, targets,
                    unknown_tokens, win32, cwd_unknown,
                )
                if local_unknown:
                    continue
                _, _, seen = _apply_mover(part, snapshot, win32, movers)
                subshell_mover = subshell_mover or seen
            if subshell_mover and not local_unknown:
                local_unknown = True
                local_prev = None
            k = end + 1
            continue
        scan(
            segment, local, local_prev, local_unknown, targets, unknown_tokens,
            win32, cwd_unknown,
        )
        if not local_unknown:
            new_running, failed, seen = _apply_mover(segment, local, win32, movers)
            if background:
                subshell_mover = subshell_mover or seen
            if failed:
                local_unknown = True
                local_prev = None
            elif seen:
                local_prev, local = local, new_running
        k += 1
    if background:
        if unknown or subshell_mover:
            return running, None, True
        return running, prev, False
    return local, local_prev, local_unknown


#: Redirect operators that open a file for writing (B4): `>`, `>>`, `>|`
#: (noclobber override), `&>`/`&>>` (both streams) and `>&file` (both
#: streams, glued). `>&N`/`>&-` duplicate a file descriptor instead of
#: naming a file; the tokenizer emits those as one token (`>&1`), so exact
#: matching excludes them.
_WRITE_REDIRECTS = frozenset({">", ">>", ">|", "&>", "&>>", ">&"})


def _is_write_redirect(token: str) -> bool:
    """True for redirect operators that open a file for writing (B4)."""
    return token in _WRITE_REDIRECTS


#: System output sinks: writing there never touches the filesystem (B4).
_NULL_PATHS = frozenset({"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"})
#: Windows device names, matched by basename, case-insensitively (B4).
_NULL_BASENAMES = frozenset({"nul", "con"})


def _is_null_write_target(token: str, win32: bool) -> bool:
    """True when a raw write-target word names a null device (B4).

    The ``/dev/*`` sinks match exactly; ``$null`` is PowerShell's sink
    (case-insensitive). ``NUL``/``CON`` match by basename, case-insensitively,
    with an optional trailing colon — but only under win32 rules, where they
    are devices: on POSIX ``nul`` is an ordinary filename, so exempting it
    there would let an outside-roots write through. Checked on the raw word,
    before resolution: the resolved form of ``/dev/stdout`` is a ``/dev/fd``
    entry, not the sink itself.
    """
    if token in _NULL_PATHS:
        return True
    if token.lower() == "$null":
        return True
    if not win32:
        return False
    base = token.replace("\\", "/").rsplit("/", 1)[-1]
    if base.endswith(":"):
        base = base[:-1]
    return base.lower() in _NULL_BASENAMES


def _is_null_path(path: Path) -> bool:
    """True when a resolved write target is a system sink (B4).

    Catches writes through a symlink to ``/dev/null``: the raw word is an
    ordinary name, but the resolved path is the sink.
    """
    return str(path) in _NULL_PATHS


#: Short flags that take a value, per program (B4, case-sensitive). Anything
#: else starting with `-` is a switch (or a cluster of switches) and takes
#: nothing. Note `rsync -t` is `--times` (a switch), not a target directory.
_SHORT_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "cp": frozenset({"t"}),
    "mv": frozenset({"t"}),
    "install": frozenset({"t", "m", "o", "g"}),
    "ln": frozenset({"t"}),
    "rsync": frozenset({"e", "T"}),
    "touch": frozenset({"r", "t", "d"}),
    "mkdir": frozenset({"m"}),
    "truncate": frozenset({"r", "s"}),
    "sed": frozenset({"e", "f"}),
    # B4 writers added in R2.
    "sort": frozenset({"o", "T"}),
    "curl": frozenset({"o"}),
    "wget": frozenset({"O", "P", "o", "a"}),
    "tar": frozenset({"f", "C"}),
    "unzip": frozenset({"d"}),
    "patch": frozenset({"o", "d"}),
    # `-C DIR` selects the repo; `-c name=value` takes a value too and must
    # not be mistaken for the subcommand.
    "git": frozenset({"C", "c"}),
}

#: Long flags that take a value, per program (B4, `--flag value` or `--flag=value`).
_LONG_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "cp": frozenset({"target-directory"}),
    "mv": frozenset({"target-directory"}),
    "install": frozenset({"target-directory", "mode", "owner", "group"}),
    "ln": frozenset({"target-directory"}),
    "rsync": frozenset({"rsh", "temp-dir", "log-file"}),
    "touch": frozenset({"reference", "date"}),
    "mkdir": frozenset({"mode"}),
    "truncate": frozenset({"reference", "size"}),
    "sed": frozenset({"expression", "file"}),
    # B4 writers added in R2.
    "sort": frozenset({"output", "temporary-directory"}),
    "curl": frozenset({"output", "output-dir"}),
    "wget": frozenset({
        "output-document", "directory-prefix", "output-file", "append-output",
    }),
    "tar": frozenset({"file", "directory"}),
    "unzip": frozenset({"directory"}),
    "patch": frozenset({"output", "directory"}),
    "git": frozenset({"git-dir", "work-tree"}),
}


def _split_operands(
    args: list[str], program: str
) -> tuple[list[str], dict[str, str], set[str]]:
    """Split program args into ``(positionals, values, flags)`` (B4).

    ``values`` maps each value-flag to its value (short flags by letter,
    long flags by name); ``flags`` holds every short letter and long name
    seen, for markers like ``sed -i`` and ``install -d``. Handles ``--``
    (the rest is positional), glued values (``-tDIR``, ``--mode=755``) and
    short clusters (``-rf``). A lone ``-`` is a stdin/stdout marker, not a
    path. Inside ``sed`` a cluster stops at ``i``: ``-iSUFFIX`` is in-place
    with a backup suffix, not ``-e`` with a script.
    """
    short_values = _SHORT_VALUE_FLAGS.get(program, frozenset())
    long_values = _LONG_VALUE_FLAGS.get(program, frozenset())
    positionals: list[str] = []
    values: dict[str, str] = {}
    flags: set[str] = set()
    verbatim = False
    i, n = 0, len(args)
    while i < n:
        token = args[i]
        i += 1
        if verbatim:
            positionals.append(token)
            continue
        if token == "--":
            verbatim = True
            continue
        if token == "-" or not token:
            continue
        if token.startswith("--"):
            name, eq, val = token[2:].partition("=")
            flags.add(name)
            if eq:
                if name in long_values:
                    values[name] = val
            elif name in long_values and i < n:
                values[name] = args[i]
                i += 1
            continue
        if token.startswith("-") and len(token) > 1:
            j = 1
            while j < len(token):
                ch = token[j]
                flags.add(ch)
                if program == "sed" and ch == "i":
                    break  # -i[SUFFIX]: the rest is the backup suffix
                if ch in short_values:
                    if j + 1 < len(token):
                        values[ch] = token[j + 1 :]
                    elif i < n:
                        values[ch] = args[i]
                        i += 1
                    break
                j += 1
            continue
        positionals.append(token)
    return positionals, values, flags


#: PowerShell flags whose value is a path (B4, case-insensitive).
#: `-Path`/`-LiteralPath` are sources for Copy/Move (reads) and write
#: targets for the rest.
_PS_PATH_FLAGS = frozenset({"path", "literalpath", "filepath", "destination"})
#: PowerShell flags whose value is data, never a path (B4). An unknown flag
#: never consumes the next token (fail closed: it stays positional), so a
#: switch like `-Force` can never swallow a path.
_PS_VALUE_FLAGS = frozenset(
    {
        "value",
        "itemtype",
        "type",
        "name",
        "encoding",
        "delimiter",
        "separator",
        "width",
        "inputobject",
        "filter",
        "include",
        "exclude",
    }
)


def _split_ps_operands(args: list[str]) -> tuple[list[str], dict[str, str]]:
    """Split cmdlet args into ``(positionals, values)`` (B4).

    Flag names are case-insensitive; `-Flag:value` and `-Flag value` both
    bind. Only path flags and known value-flags consume a following token.
    """
    positionals: list[str] = []
    values: dict[str, str] = {}
    i, n = 0, len(args)
    verbatim = False
    while i < n:
        token = args[i]
        i += 1
        if verbatim:
            positionals.append(token)
            continue
        if token == "--":
            verbatim = True
            continue
        if token == "-":
            continue
        if token.startswith("-") and len(token) > 1 and not token.startswith("--"):
            name, colon, glued = token[1:].partition(":")
            name = name.lower()
            if colon:
                values[name] = glued
            elif name in _PS_PATH_FLAGS or name in _PS_VALUE_FLAGS:
                if i < n:
                    values[name] = args[i]
                    i += 1
            # else: a switch (or an unknown flag) — takes nothing.
            continue
        positionals.append(token)
    return positionals, values


#: Programs whose last operand is the write destination (B4). `-t DIR` /
#: `--target-directory` overrides it for cp/mv/install/ln.
_LAST_OPERAND_WRITERS = frozenset({"cp", "mv", "install", "ln", "rsync", "split"})
#: Programs where every operand is a write target (B4). `chmod`/`chown`/
#: `chgrp` mutate metadata in place; `gzip` rewrites its operands; `zip`'s
#: first operand is the archive.
_ALL_OPERAND_WRITERS = frozenset(
    {"touch", "mkdir", "rm", "rmdir", "truncate", "tee", "chmod", "chown",
     "chgrp", "gzip"}
)
#: Programs whose *first* positional is a write target (B4).
_FIRST_OPERAND_WRITERS = frozenset({"zip"})
#: Programs whose write target is carried by a short/long flag value (B4).
_SORT_WRITERS = frozenset({"sort"})
_CURL_WRITERS = frozenset({"curl"})
_WGET_WRITERS = frozenset({"wget"})
_TAR_WRITERS = frozenset({"tar"})
_UNZIP_WRITERS = frozenset({"unzip"})
_PATCH_WRITERS = frozenset({"patch"})
_GIT_WRITERS = frozenset({"git"})
#: `git` subcommands that write into the repo selected by `-C`/`--git-dir`/
#: `--work-tree`. A read subcommand (`status`, `log`, …) stays a read (R2).
_GIT_WRITE_SUBCOMMANDS = frozenset(
    {
        "init", "clone", "add", "commit", "checkout", "switch", "restore",
        "reset", "rm", "mv", "clean", "apply", "am", "rebase", "merge",
        "pull", "fetch", "push", "stash", "tag", "branch", "config", "gc",
        "prune", "pack-refs", "update-ref", "worktree", "submodule",
        "filter-branch", "commit-tree", "notes", "cherry-pick", "revert",
        "repack",
    }
)
#: PowerShell cmdlets that write to a path (B4, matched case-insensitively).
_PS_WRITERS = frozenset(
    {
        "out-file",
        "set-content",
        "add-content",
        "new-item",
        "remove-item",
        "copy-item",
        "move-item",
    }
)
#: Programs whose write targets B4 models from the command line (R2). Anything
#: outside this set and :data:`_READ_ONLY_PROGRAMS` fails closed: an argument
#: that resolves outside the roots caps the command at ask.
_MODELED_WRITERS = (
    _LAST_OPERAND_WRITERS
    | _ALL_OPERAND_WRITERS
    | _FIRST_OPERAND_WRITERS
    | _SORT_WRITERS
    | _CURL_WRITERS
    | _WGET_WRITERS
    | _TAR_WRITERS
    | _UNZIP_WRITERS
    | _PATCH_WRITERS
    | _GIT_WRITERS
    | _PS_WRITERS
    | frozenset({
        "dd", "sed", "awk",
        # Interpreters whose inline scripts the nested scan models (R1).
        "sh", "bash", "zsh", "dash", "ksh", "pwsh", "powershell", "cmd",
    })
)
#: Programs known to only read their path arguments (R2). A command made only
#: of these may use paths outside the roots without asking; everything else
#: needs a human when it names an outside path.
_READ_ONLY_PROGRAMS = frozenset(
    {
        "cat", "ls", "head", "tail", "wc", "grep", "rg", "stat", "file",
        "diff", "cmp", "less", "more", "du", "find", "type", "echo", "printf",
        "true", "false", "pwd", "which", "where", "whoami", "id", "uname",
        "date", "basename", "dirname", "realpath", "readlink", "test", "[",
        "get-content", "get-childitem", "get-item", "select-string",
        "measure-object", "resolve-path", "split-path", "join-path",
        "test-path", "write-output", "write-host", "out-host",
    }
)


def _strip_redirects(tokens: list[str]) -> list[str]:
    """Drop redirect operators and their file targets (B4).

    Lets program-arg parsing see operands only: in ``cp a b > log`` the
    destination is ``b``, not the redirect target ``log``.
    """
    out: list[str] = []
    i, n = 0, len(tokens)
    while i < n:
        token = tokens[i]
        if _is_redirect(token):
            i += 1 if _redirect_is_dup(token) else 2
            continue
        out.append(token)
        i += 1
    return out


def _sed_write_words(args: list[str]) -> list[str]:
    """Files a ``sed -i`` edits in place (B4); ``[]`` without ``-i``."""
    positionals, values, flags = _split_operands(args, "sed")
    if "i" not in flags and "in-place" not in flags:
        return []
    if "e" in values or "expression" in values or "f" in values or "file" in values:
        return positionals  # -e/-f carry the script; every operand is a file
    return positionals[1:]  # else the first operand is the script


def _ps_write_words(program: str, args: list[str]) -> list[str]:
    """Destination words of a PowerShell writing cmdlet (B4)."""
    positionals, values = _split_ps_operands(args)
    paths = []
    for key in ("path", "filepath", "literalpath"):
        if values.get(key):
            paths.append(values[key])
    if program in ("copy-item", "move-item"):
        # -Path is the source (a read); only -Destination writes.
        if values.get("destination"):
            return [values["destination"]]
        if paths and positionals:
            return [positionals[0]]
        if len(positionals) >= 2:
            return [positionals[-1]]
        return []
    if program == "remove-item":
        return paths + positionals  # -Path takes an array; every operand writes
    if paths:
        return paths
    if positionals:
        return [positionals[0]]  # the rest is content (-Value), not a path
    return []


def _segment_write_words(segment: list[str]) -> list[str]:
    """Raw write-target words of one command segment (B4).

    Redirect targets plus the destination operands of file-writing programs
    (``tee``/``cp``/``mv``/``install``/``ln``/``rsync``,
    ``touch``/``mkdir``/``rm``/``rmdir``/``truncate``, ``sed -i`` files,
    ``dd of=``, and the PowerShell writers).
    """
    words: list[str] = []
    i, n = 0, len(segment)
    while i < n:
        if _is_write_redirect(segment[i]):
            if (
                i + 1 < n
                and segment[i + 1]
                and not _is_operator(segment[i + 1])
                and not _is_redirect(segment[i + 1])
            ):
                words.append(segment[i + 1])
            i += 2
            continue
        i += 1
    idx = _program_index(segment)
    if idx is None:
        return words
    program = _program_name(segment[idx])
    args = _strip_redirects(segment[idx + 1 :])
    if program == "dd":
        for token in args:
            if token.startswith("of=") and len(token) > 3:
                words.append(token[3:])
        return words
    if program in _PS_WRITERS:
        words.extend(_ps_write_words(program, args))
        return words
    if program == "sed":
        words.extend(_sed_write_words(args))
        return words
    if program == "find":
        # -fprint FILE / -fprintf FILE FMT / -fls FILE write a path (R2).
        k = 0
        while k < len(args):
            if args[k] in ("-fprint", "-fprint0", "-fprintf", "-fls") and k + 1 < len(args):
                words.append(args[k + 1])
                k += 2
                continue
            k += 1
        return words
    if program == "awk":
        # awk print redirections: `{print > "OUT/a"}`, `… >> f` (R2).
        for arg in args:
            for match in re.finditer(r">>?\s*[\"']?([^\s\"';]+)", arg):
                words.append(match.group(1))
        return words
    if program == "git":
        positionals, values, _ = _split_operands(args, "git")
        subcommand = next((p for p in positionals if p), "").lower()
        if subcommand in _GIT_WRITE_SUBCOMMANDS:
            for key in ("C", "git-dir", "work-tree"):
                if values.get(key):
                    words.append(values[key])
        return words
    if program in _SORT_WRITERS | _CURL_WRITERS | _WGET_WRITERS | _TAR_WRITERS | _UNZIP_WRITERS | _PATCH_WRITERS:
        _, values, _ = _split_operands(args, program)
        for key, value in values.items():
            if program == "sort" and key not in ("o", "output", "T", "temporary-directory"):
                continue
            if program == "curl" and key not in ("o", "output", "output-dir"):
                continue
            if program == "wget" and key not in (
                "O", "P", "o", "a",
                "output-document", "directory-prefix", "output-file", "append-output",
            ):
                continue
            if program == "tar" and key not in ("f", "C", "file", "directory"):
                continue
            if program == "unzip" and key not in ("d", "directory"):
                continue
            if program == "patch" and key not in ("o", "d", "output", "directory"):
                continue
            if program == "git" and key not in ("C", "git-dir", "work-tree"):
                continue
            words.append(value)
        return words
    if program in _FIRST_OPERAND_WRITERS:
        positionals, _, _ = _split_operands(args, program)
        if positionals:
            words.append(positionals[0])  # zip: first operand is the archive
        return words
    if program in _LAST_OPERAND_WRITERS:
        positionals, values, flags = _split_operands(args, program)
        target_dir = values.get("t") or values.get("target-directory")
        if target_dir:
            words.append(target_dir)
        elif program == "install" and ("d" in flags or "directory" in flags):
            words.extend(positionals)  # install -d creates every operand
        elif len(positionals) >= 2:
            words.append(positionals[-1])
        # A lone operand is a source, not a destination (`cp a`, `ln -s a`).
        return words
    if program in _ALL_OPERAND_WRITERS:
        positionals, _, _ = _split_operands(args, program)
        words.extend(positionals)
        return words
    return words


def _scan_write_tokens(
    segment: list[str],
    running: str | Path,
    prev: str | Path | None,
    unknown: bool,
    targets: list[Path],
    unknown_tokens: list[str],
    win32: bool = False,
    cwd_unknown: set[str] | None = None,
) -> None:
    """Resolve one segment's write-target words (B4; mirrors _scan_segment_tokens)."""
    for token in _segment_write_words(segment):
        if not token or _is_null_write_target(token, win32):
            continue
        expanded = _expand_braces(token)
        if expanded is None:
            # Over the 64-result bound: fail closed.
            unknown_tokens.append(token)
            continue
        for word in expanded:
            if _is_null_write_target(word, win32):
                continue
            if _cwd_ref_unresolvable(word):
                unknown_tokens.append(word)
                continue
            if unknown and not _is_cwd_independent(word):
                unknown_tokens.append(word)
                if cwd_unknown is not None:
                    cwd_unknown.add(word)
                continue
            if _substitute_cwd_refs(word, running, prev) is None:
                # Needs the previous cwd (`~-`/`$OLDPWD`) and it is unknown.
                unknown_tokens.append(word)
                if cwd_unknown is not None:
                    cwd_unknown.add(word)
                continue
            for candidate in _expand_glob(word, running, prev):
                if _is_null_write_target(candidate, win32):
                    continue
                path = _resolve_token(candidate, running, prev)
                if path is None:
                    unknown_tokens.append(candidate)
                    continue
                if not _is_null_path(path):
                    targets.append(path)
                if not win32:
                    plain = _unescape_word(candidate)
                    if plain != candidate and not _is_null_write_target(plain, win32):
                        unescaped = _resolve_token(plain, running, prev)
                        if unescaped is not None:
                            if not _is_null_path(unescaped):
                                targets.append(unescaped)
                        else:
                            unknown_tokens.append(plain)


def _scan_with(
    command: str, cwd: str | Path, scan: _SegmentScanner
) -> tuple[list[Path], list[str], set[str]]:
    """Walk every clause with running-cwd tracking, resolving via ``scan``.

    Shared by :func:`_scan_shell_paths` (every path token) and
    :func:`_scan_shell_writes` (B4 write targets only). See
    :func:`_scan_shell_paths` for the tracking semantics.
    """
    base = Path(cwd)
    win32 = effective_platform() == "win32"
    movers = _SHELL_CWD_MOVERS | (_WIN32_CWD_MOVERS if win32 else frozenset())
    running: str | Path = base
    prev: str | Path | None = None  # cwd before the last successful mover
    unknown = False
    targets: list[Path] = []
    unknown_tokens: list[str] = []
    cwd_unknown: set[str] = set()
    triples = _segments_with_separators(_tokenize(command))
    idx, total = 0, len(triples)
    while idx < total:
        # One clause: segments joined by `|`/`&&`/`||`; `;` and `&` end it.
        end = idx
        while end < total and triples[end][2] in ("|", "&&", "||"):
            end += 1
        # A dangling operator leaves `end == total`; guard the index (H2).
        background = end < total and triples[end][2] == "&"
        running, prev, unknown = _process_clause(
            triples[idx : end + 1],
            running,
            prev,
            unknown,
            background,
            targets,
            unknown_tokens,
            win32,
            movers,
            scan,
            cwd_unknown,
        )
        idx = end + 1
    return targets, unknown_tokens, cwd_unknown


def _scan_shell_paths(
    command: str, cwd: str | Path | None = None
) -> tuple[list[Path], list[str]]:
    """Path targets plus relative tokens seen while the cwd is unknown (N3).

    Tracks a running cwd across segments: a literal mover target (`cd`,
    `pushd`, …) updates it when it names an existing directory, and every
    later relative token resolves against it — so `cd notes && echo x >
    ../MEMORY.md` is caught. A mover with an unresolvable target (a variable,
    `$(…)`, a backtick, `-`, `popd`, a glob) — or a literal target that does
    not exist yet, which may still exist when the command runs (`mkdir -p sub
    && cd sub …`) — leaves every later relative token unknown: the caller
    caps those at ask and denies protected basenames. Tokens that do not
    depend on the cwd (absolute paths, `~`/`$HOME`-anchored ones) always
    resolve exactly, even while the cwd is unknown. Drive/UNC targets
    (`cd D:\\x`) cannot be probed from another platform, so they update the
    running cwd lexically.

    Pipeline parts and `&` jobs run in a subshell: a mover inside one never
    moves the parent cwd, and when a mover ran inside, the parent cwd is
    unknown afterwards (the last pipeline part runs in the parent under zsh
    but in a subshell under bash/dash). A clause with no mover restores the
    parent cwd unchanged. `~+`/`$PWD` expand to the running cwd and
    `~-`/`$OLDPWD` to the cwd before the last mover (unknown when there was
    none); the policy process's own PWD is never consulted.

    Best-effort like all shell scanning: it assumes an existing literal
    target still exists when the command runs (a failed mover followed by `;`
    runs the rest in the old cwd), and a mover hidden behind a wrapper
    (`env`/`command`/…) or a path (`./cd`) leaves the cwd unknown instead of
    guessing which shell it runs in.
    """
    targets, unknown, _ = _scan_with(
        command, Path(cwd) if cwd else Path.cwd(), _scan_segment_tokens
    )
    return targets, unknown


def _scan_shell_paths_ctx(
    command: str, cwd: str | Path | None = None
) -> tuple[list[Path], list[str], set[str]]:
    """Like :func:`_scan_shell_paths`, plus the tokens unknown only via the cwd (R9)."""
    return _scan_with(
        command, Path(cwd) if cwd else Path.cwd(), _scan_segment_tokens
    )


def _scan_shell_writes(
    command: str, cwd: str | Path
) -> tuple[list[Path], list[str]]:
    """Write targets plus relative targets seen while the cwd is unknown (B4).

    Same running-cwd tracking as :func:`_scan_shell_paths`, but only the
    words the command writes to: redirect targets, the destination operands
    of file-writing programs, and PowerShell destinations. Null devices are
    dropped, never reported.
    """
    targets, unknown, _ = _scan_with(command, cwd, _scan_write_tokens)
    return targets, unknown


def _scan_shell_writes_ctx(
    command: str, cwd: str | Path
) -> tuple[list[Path], list[str], set[str]]:
    """Like :func:`_scan_shell_writes`, plus the cwd-only unknown tokens (R9)."""
    return _scan_with(command, cwd, _scan_write_tokens)


def _shell_path_targets(command: str, cwd: str | Path | None = None) -> list[Path]:
    """Path-ish tokens in a shell command, resolved against the running cwd.

    Bare names count (so ``echo x > MEMORY.md`` is caught when ``cwd`` is the workspace),
    flags/operators/env assignments are skipped, and globs are expanded first.
    ``cd``/``pushd`` targets move the running cwd for later segments (see
    :func:`_scan_shell_paths`); tokens seen while it is unknown are dropped
    here — ``decide()`` handles them via the full scan.
    """
    return _scan_shell_paths(command, cwd)[0]


# S1: full-auto may only auto-approve shell commands the scanner can model
# completely. These are the constructs it cannot model; where any appears
# outside single quotes the command is "complex" and is capped at ask.
_SIMPLE_KEYWORDS = frozenset(
    {
        "if",
        "then",
        "else",
        "elif",
        "fi",
        "for",
        "while",
        "until",
        "do",
        "done",
        "case",
        "esac",
        "select",
        "function",
        "coproc",
        "time",
        "!",
        "{",
        "}",
        "(",
        ")",
        "[[",
    }
)


def _simple_char_reason(command: str, win32: bool) -> str | None:
    """First non-simple construct in ``command`` from a raw character scan.

    Only single quotes suppress expansion; double quotes still expand ``$``
    and backticks, so those constructs are reported there too. Under ``win32``
    the PowerShell/cmd spellings are used instead (backtick escapes, ``$(`` /
    ``@(`` subexpressions, ``{``/``}`` script blocks, here-strings, comments).
    """
    # zsh EQUALS is on by default. Check every platform, respecting literal
    # quotes/escapes, before platform-specific shell syntax checks.
    quote = None
    word_start = True
    escaped = False
    for pos, ch in enumerate(command):
        if escaped:
            escaped = False
            word_start = False
        elif ch == "\\" and quote != "'":
            escaped = True
            word_start = False
        elif quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            word_start = False
        elif ch == "=" and word_start:
            # A lone `=` (end of input, or followed by whitespace or a
            # separator) is literal in zsh, so `test a = b` stays simple.
            # Anything else expands, including `==` (zsh looks up a command
            # named `=`).
            nxt = command[pos + 1] if pos + 1 < len(command) else ""
            if nxt and not nxt.isspace() and nxt not in "|&;()<>":
                return "zsh equals expansion"
            word_start = False
        else:
            word_start = ch.isspace() or ch in "|&;()<>"
    i, n = 0, len(command)
    at_word_start = True
    while i < n:
        ch = command[i]
        if win32:
            if ch in "\n\r":
                return "newline"
            if ch == "`":
                return "backtick escape"
            if ch == "$" and i + 1 < n and command[i + 1] == "(":
                return "command substitution"
            if ch == "@" and i + 1 < n and command[i + 1] in "'\"":
                return "here-string"
            if ch == "@" and i + 1 < n and command[i + 1] == "(":
                return "array subexpression"
            if ch in "{}":
                return "script block"
            if ch == "#":
                return "comment"
            if ch == "<" and i + 1 < n and command[i + 1] == "#":
                return "comment"
            i += 1
            continue
        if ch == "'":
            j = command.find("'", i + 1)
            i = n if j == -1 else j + 1
            at_word_start = False
            continue
        if ch == '"':
            i += 1
            while i < n:
                d = command[i]
                if d == "\\":
                    if i + 1 < n and command[i + 1] in "\n\r":
                        return "line continuation"
                    i += 2
                    continue
                if d == '"':
                    i += 1
                    break
                if d in "\n\r":
                    return "newline"
                if d == "`":
                    return "backtick"
                if d == "$" and i + 1 < n and command[i + 1] in "{(":
                    return "parameter/command expansion"
                i += 1
            at_word_start = False
            continue
        if ch == "\\":
            if i + 1 < n and command[i + 1] in "\n\r":
                return "line continuation"
            i += 2
            at_word_start = False
            continue
        if ch in "\n\r":
            return "newline"
        if ch == "#" and at_word_start:
            return "comment"
        if ch == "`":
            return "backtick"
        if ch == "$" and i + 1 < n and command[i + 1] == "'":
            return "ANSI-C quoting"
        if ch == "$" and i + 1 < n and command[i + 1] in "{(":
            return "parameter/command expansion"
        if ch in "<>" and i + 1 < n and command[i + 1] == "(":
            return "process substitution"
        if ch == "<" and i + 1 < n and command[i + 1] == "<":
            return "heredoc/here-string"
        if ch == "~" and (
            (i > 0 and command[i - 1] in "=:")
            or (i + 1 < n and (command[i + 1] in "+-" or command[i + 1].isdigit()))
        ):
            # Only where the shell expands a tilde prefix (P2c.1): a word start,
            # or an assignment value after `=`/`:`. `HEAD~1` is a plain word.
            if at_word_start or _tilde_expands(command, i):
                return "tilde expansion"
        at_word_start = ch.isspace() or ch in "|&;()<>"
        i += 1
    return None


def _simple_token_reason(tokens: list[str], check_keywords: bool) -> str | None:
    """Keyword-in-command-position and dangling-separator checks on tokens."""
    expect_program = True
    had_word = False
    last_sep = False
    i, n = 0, len(tokens)
    while i < n:
        token = tokens[i]
        last_sep = False
        if _is_separator(token):
            if not had_word:
                return "separator with an empty command before it"
            had_word = False
            expect_program = True
            last_sep = True
            i += 1
            continue
        if _is_redirect(token):
            if (
                not _redirect_is_dup(token)
                and i + 1 < n
                and tokens[i + 1].startswith("\\")
            ):
                # A redirect target is a command word too (B2).
                return "command word starts with a backslash"
            i += 1 if _redirect_is_dup(token) else 2
            continue
        if token and _ENV_ASSIGN.match(token):
            i += 1
            continue
        if token.startswith("\\"):
            # `\echo`, `\;`: a backslash-first word hides its meaning from a
            # naive scan, so it is never simple (B2).
            return "command word starts with a backslash"
        if expect_program:
            if check_keywords and (
                token in _SIMPLE_KEYWORDS or token.startswith("(")
            ):
                # A glued subshell `(cd …)` is a grouping in command position
                # even though the token starts with `(`.
                return f"shell keyword in command position: {token}"
            expect_program = False
        had_word = True
        i += 1
    if last_sep:
        return "separator with no command after it"
    return None


_FIND_EXEC_FLAGS = frozenset({"-exec", "-execdir", "-delete", "-ok"})


def _complex_runner_reason(command: str) -> str | None:
    """First find/xargs construct that hides a program from the scan, or None.

    ``find … -exec/-execdir/-delete/-ok`` and ``xargs`` run programs the
    segment scan never sees as programs, so like nested inline programs they
    are never "simple" (B1). Plain ``find`` (search only) stays simple. This
    only ever tightens a verdict, so a false positive is safe.
    """
    for segment in _segments(_tokenize(command)):
        idx = _program_index(segment)
        if idx is None:
            continue
        program = _program_name(segment[idx])
        if program == "xargs":
            return "xargs runs another program"
        if program == "find" and any(t in _FIND_EXEC_FLAGS for t in segment[idx + 1 :]):
            return "find runs another program (-exec/-execdir/-delete/-ok)"
    return None


def _shell_is_simple(command: str, platform: str) -> str | None:
    """None when the scanner can model ``command`` completely, else a reason (S1)."""
    win32 = platform == "win32"
    reason = _simple_char_reason(command, win32)
    if reason is not None:
        return reason
    nested = _nested_inline_reason(command)
    if nested is not None:
        return nested
    runner = _complex_runner_reason(command)
    if runner is not None:
        return runner
    return _simple_token_reason(_tokenize(command), check_keywords=not win32)


#: Interpreters that run a program passed inline (``sh -c …``, ``python -c …``)
#: instead of a script file the scanner could reason about (R4).
_NESTED_INLINE_FLAGS: dict[str, frozenset[str]] = {
    "sh": frozenset({"-c"}),
    "bash": frozenset({"-c"}),
    "zsh": frozenset({"-c"}),
    "dash": frozenset({"-c"}),
    "ksh": frozenset({"-c"}),
    "pwsh": frozenset({"-c", "-command", "-encodedcommand"}),
    "powershell": frozenset({"-c", "-command", "-encodedcommand"}),
    "cmd": frozenset({"/c", "/k"}),
    "node": frozenset({"-e", "--eval"}),
    "perl": frozenset({"-e"}),
    "ruby": frozenset({"-e"}),
    "osascript": frozenset({"-e"}),
}
_PYTHON_INLINE = re.compile(r"python3(?:\.\d+)?$")


def _inline_flags(program: str) -> frozenset[str] | None:
    """The exact inline-program flags for ``program``, or None if it is not one."""
    if program in _NESTED_INLINE_FLAGS:
        return _NESTED_INLINE_FLAGS[program]
    if program == "python" or _PYTHON_INLINE.match(program):
        return frozenset({"-c"})
    return None


#: POSIX shells whose inline program is selected by any short-option cluster
#: containing ``c``: ``-c``, ``-lc``, ``-ec``, ``-cl`` (R1).
_POSIX_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_POSIX_LETTER_RUN = re.compile(r"[A-Za-z]*")
#: PowerShell/cmd parameter-prefix spellings (R1). PowerShell binds an
#: unambiguous prefix, so ``-Comm`` is ``-Command`` and ``-e``/``-ec`` are
#: ``-EncodedCommand``.
_PWSH_SCRIPT_PREFIXES = frozenset(
    {"c", "co", "com", "comm", "comma", "comman", "command"}
)
_PWSH_ENCODED_PREFIXES = frozenset(
    {
        "e", "ec", "en", "enc", "enco", "encod", "encode", "encoded",
        "encodedc", "encodedco", "encodedcom", "encodedcomm",
        "encodedcomma", "encodedcomman", "encodedcommand",
    }
)


def _inline_flag_info(program: str, token: str) -> tuple[str, str | None] | None:
    """``(kind, glued)`` when ``token`` selects an inline program for ``program``.

    ``kind`` is ``"script"`` or ``"encoded"``. ``glued`` is the inline program
    carried in the same word (``-cecho …``, ``-c'…'``) or None when the program
    is the next argument. Covers clustered/glued POSIX ``-c`` (R1), PowerShell
    ``-Command``/``-EncodedCommand`` and their unambiguous prefixes, and the
    exact flags of python/node/perl/ruby/osascript. ``cmd /c`` is handled by
    the caller because it takes the rest of the line.
    """
    low = token.lower()
    if program in _POSIX_SHELLS:
        if not token.startswith("-") or token.startswith("--") or len(token) == 1:
            return None
        body = token[1:]
        run = _POSIX_LETTER_RUN.match(body).group(0)
        if "c" not in run:
            return None
        if len(run) == len(body):
            # -c, -lc, -ec, -cl: the next argument is the inline program.
            return ("script", None)
        # A glued program: -cSCRIPT, -c'…', -lc"…". Everything after the `c`
        # option is the program (quotes already stripped by the tokenizer).
        return ("script", body[run.index("c") + 1:])
    if program in ("pwsh", "powershell"):
        if not low.startswith("-") or low.startswith("--") or len(token) == 1:
            return None
        name = low[1:]
        if ":" in name:
            base, _, glued = token[1:].partition(":")
            base_low = base.lower()
            if base_low in _PWSH_ENCODED_PREFIXES:
                return ("encoded", None)
            if base_low in _PWSH_SCRIPT_PREFIXES:
                return ("script", glued or None)
            return None
        if name in _PWSH_ENCODED_PREFIXES:
            return ("encoded", None)
        if name in _PWSH_SCRIPT_PREFIXES:
            return ("script", None)
        if name.startswith("encodedcommand"):
            return ("encoded", None)
        if name.startswith("command") and len(token) > len("-Command"):
            return ("script", token[len("-Command"):])
        if low.startswith("-c") and len(token) > 2:
            return ("script", token[2:])
        return None
    flags = _inline_flags(program)
    if flags is None:
        return None
    if low in flags:
        return ("script", None)
    for flag in flags:
        if low.startswith(flag) and len(token) > len(flag):
            return ("script", token[len(flag):])  # -cSCRIPT / -eSCRIPT
    return None


def _cmd_inline_flag(token: str) -> str | None:
    """The glued program for a ``cmd /c``/``/k`` token, else None (R1).

    ``cmd /c"echo x > f"`` is a valid invocation (the quotes glue the command
    to the switch), so ``/c`` and ``/k`` match with the program attached as
    well as on their own. A bare ``/c`` returns ``""`` (the program is the
    next token/rest of the line).
    """
    low = token.lower()
    if low in ("/c", "/k"):
        return ""
    if len(low) > 2 and low[:2] in ("/c", "/k"):
        # `/c"…"` after quote removal looks like `/c…`; anything after the
        # switch is the program. A false positive only makes the command ask.
        return token[2:]
    return None


def _is_inline_program(program: str) -> bool:
    """True when ``program`` is an interpreter that takes an inline program (R1)."""
    return (
        program in _POSIX_SHELLS
        or program in ("pwsh", "powershell", "cmd")
        or _inline_flags(program) is not None
    )


def _is_exact_inline_flag(program: str, token: str) -> bool:
    """True for an exact spelling of an inline flag, not a prefix/glued match.

    Used to pick the real flag when an option like PowerShell
    ``-ConfigurationName`` (which starts with ``-c``) appears before ``-c``.
    """
    low = token.lower()
    if program == "cmd":
        return low in ("/c", "/k")
    if program in _POSIX_SHELLS:
        return low == "-c"
    flags = _inline_flags(program)
    return flags is not None and low in flags


def _nested_inline_reason(command: str) -> str | None:
    """First nested interpreter given an inline program, or None.

    ``sh -c '…'`` (also ``-lc``/``-ec``/glued ``-c'…'``), ``python3 -c '…'``,
    ``node -e …``, PowerShell ``-Command``/``-EncodedCommand`` and ``cmd /c``
    hide a whole program inside a token the shell scanner never parses. They
    are never "simple", so full-auto caps them at ask instead of allowing
    them. Every token of a segment is inspected, so a wrapper (``env``,
    ``command``, ``exec``, ``sudo``, …) does not hide the interpreter. This
    only ever tightens a verdict, so a false positive is safe.
    """
    for segment in _segments(_tokenize(command)):
        for index, token in enumerate(segment):
            if _is_operator(token) or _is_redirect(token) or not token:
                continue
            program = _program_name(token)
            if not _is_inline_program(program):
                continue
            if program == "cmd":
                if any(
                    _cmd_inline_flag(later) is not None
                    for later in segment[index + 1 :]
                    if not (_is_operator(later) or _is_redirect(later))
                ):
                    return f"nested interpreter with an inline program: {token}"
                continue
            for later in segment[index + 1 :]:
                if _is_operator(later) or _is_redirect(later):
                    continue
                if _inline_flag_info(program, later) is not None:
                    return f"nested interpreter with an inline program: {token}"
    return None


#: Protected basenames matched inside nested inline scripts (B1). The R4
#: blunt raw-command rule is gone; this list now applies only to the script
#: string of ``sh -c``/``python -c``/… (where tokenization yields no clean
#: path, e.g. ``open('MEMORY.md','w')``). ``SKILL.md`` is included because a
#: nested script naming it almost always targets the skills tree.
_PROTECTED_SUBSTRINGS = (
    "MEMORY.md",
    "MEMORY.proposed.md",
    "IDENTITY.md",
    "SOUL.md",
    "USER.md",
    "SKILL.md",
    "scope.txt",
    "skills.json",
    "approvals.db",
    "approvals.db-wal",
    "approvals.db-shm",
    "approvals.db-journal",
    "job_approvals.json",
    "audit.jsonl",
    "suspension.json",
    "lifecycle-blocked.json",
    "install.json",
    "file-record.jsonl",
    "key-names.json",
    "startup-record.jsonl",
    "offboarding.json",
    "offboarding-pointer.json",
    "offboarded-ids.jsonl",
    "purge-ledger.jsonl",
)

#: Atlas lifecycle subcommands that a tool-run command may never invoke (L2a zero-trust).
_FORBIDDEN_ATLAS_SUBCOMMANDS = frozenset({"offboard", "resume", "emp", "records"})
_ATLAS_CLI_RE = re.compile(
    r"(?:^|[;&|\n\r(`'\"\s])"
    r"(?:(?:[^\s;&|'\"`]*[/\\])?atlas(?:\.exe)?|python[0-9.]*(?:\.exe)?\s+-m\s+atlas)"
    r"\s+(offboard|resume|emp|records)(?=$|[\s;&|)'\"`])",
    re.IGNORECASE,
)


def _forbidden_atlas_lifecycle_command(command: str) -> str | None:
    """Return a refusal label if ``command`` invokes a forbidden Atlas lifecycle CLI command."""
    match = _ATLAS_CLI_RE.search(command)
    if match:
        sub = match.group(1).lower()
        if sub in _FORBIDDEN_ATLAS_SUBCOMMANDS:
            return f"atlas {sub}"
    return None


def _protected_substring(command: str, fold_case: bool) -> str | None:
    """A protected basename appearing anywhere in ``command``, or None.

    Case-insensitive where the host filesystem folds case (darwin/win32);
    exact otherwise. ``skills/`` counts as the protected skills directory.
    Used only for nested inline scripts (B1), never for the outer command.
    """
    haystack = command.lower() if fold_case else command
    for name in _PROTECTED_SUBSTRINGS:
        needle = name.lower() if fold_case else name
        if needle in haystack:
            return name
    if "skills/" in haystack or "skills\\" in haystack:
        return "skills/"
    return None


_DRIVE_COLON = re.compile(r"^[A-Za-z]:")
_WIN83_COMPONENT = re.compile(r"^[^~]{1,6}~\d+")


def _strip_ntfs_stream(token: str) -> str:
    """Remove NTFS stream suffixes (``name:stream[:$TYPE]``) under win32 rules (B3).

    The drive colon (``C:\\…``) is not a stream, so stripping starts after the
    drive position. A stream suffix belongs to one name, so each remaining
    component is cut at its own first colon: a colon in an earlier component
    (``${PWD:-x}/../MEMORY.md``) must not amputate the rest of the token and
    hide a protected basename from the unknown-token check.
    """
    prefix = ""
    rest = token
    if _DRIVE_COLON.match(token):
        prefix, rest = token[:2], token[2:]
    if ":" not in rest:
        return token
    sep = "\\" if "\\" in rest else "/"
    return prefix + sep.join(part.split(":", 1)[0] for part in rest.split(sep))


def _short_stem(component: str) -> str | None:
    """The stem of an 8.3-shaped component (``MEMOR~1.MD`` → ``MEMOR``), else None (B3)."""
    match = _WIN83_COMPONENT.match(component)
    if match is None:
        return None
    return match.group(0).split("~", 1)[0]


def _win83_protected_hit(text: str, names: set[str]) -> str | None:
    """First 8.3-shaped component whose stem prefix-matches a protected name (B3).

    Case-insensitive. Only the short-name rule: exact components are for the
    resolved-path check, since a same-named file elsewhere is a different file.
    """
    lowered = {name.lower() for name in names}
    for part in text.replace("\\", "/").split("/"):
        part = part.rstrip(" .")  # win32 drops trailing dots/spaces per component
        stem = _short_stem(part)
        if stem is not None and any(
            name.startswith(stem.lower()) for name in lowered
        ):
            return part
    return None


def _matches_protected_name(
    token: str, names: set[str], fold_case: bool, unescape: bool = False,
    win32: bool = False,
) -> bool:
    """True when any path component of ``token`` names a protected file or dir.

    Used for tokens seen while the shell cwd is unknown: the token may point
    anywhere, so a protected basename anywhere in it denies (fail closed).
    With ``unescape`` (POSIX shells), backslash escapes are removed first,
    so ``M\\EMORY.md`` matches (B2). Under win32 rules (B3) an NTFS stream
    suffix is stripped first (``MEMORY.md:secret`` → ``MEMORY.md``), and an
    8.3-shaped component whose stem prefix-matches a protected name
    (``MEMOR~1.MD`` → ``MEMORY.md``) matches too.
    """
    if win32:
        token = _strip_ntfs_stream(token)
    if unescape:
        token = _unescape_word(token)
    parts = token.replace("\\", "/").split("/")
    if win32:
        # Windows drops trailing dots and spaces from every path component
        # (except under `\\?\`), so `MEMORY.md.` and `MEMORY.md ` name the
        # same file as `MEMORY.md` (R3).
        parts = [p.rstrip(" .") for p in parts]
    if fold_case:
        names = {n.lower() for n in names}
        parts = [p.lower() for p in parts]
    if any(p in names for p in parts):
        return True
    return win32 and _win83_protected_hit(token, names) is not None


def _dynamic_execution_scripts(command: str) -> list[tuple[str, str, bool]]:
    """Expose text consumed as shell code, and retain an unresolved envelope.

    Never execute expansions or read source files to discover code. An unresolved
    envelope is checked for protected names and caps auto-approval at ask. Literal
    eval arguments and stdin data also go through the ordinary nested path scan.
    Heredocs remain data for commands which do not execute their input.
    """
    bodies: list[str] = []
    segments = _segments(_tokenize(command, stdin_bodies=bodies))
    scripts: list[tuple[str, str, bool]] = []
    for segment in segments:
        idx = _program_index(segment)
        if idx is None:
            continue
        token = segment[idx]
        program = _program_name(token)
        args = segment[idx + 1:]
        is_source = program in {"source", "."}
        is_eval = program == "eval"
        # Shells without -c may execute stdin (-s, /dev/stdin, redirects or a
        # pipe). Script-file invocations also have unresolved executable text.
        is_shell = program in _POSIX_SHELLS and not any(
            _inline_flag_info(program, arg) is not None for arg in args
        )
        substitution_command = token.startswith(("$(", "`"))
        if not (is_source or is_eval or is_shell or substitution_command):
            continue
        scripts.append((token, command, True))
        if is_eval:
            scripts.append((token, " ".join(_strip_redirects(args)), False))
        if is_source or is_shell:
            scripts.extend((token, body, False) for body in bodies)
            # The tokenizer represents <<< as << followed by <. Its operand
            # is a string, not a filename or a heredoc delimiter.
            for pos in range(len(args) - 2):
                if args[pos:pos + 2] == ["<<", "<"]:
                    scripts.append((token, args[pos + 2], False))
            # A literal echo/printf producer is readable, including process
            # substitution. Keep unresolved producers in the envelope above.
            for producer in segments:
                for pos, word in enumerate(producer):
                    if word in {"echo", "(echo", "printf", "(printf"}:
                        payload = " ".join(producer[pos + 1:])
                        if word.startswith("(") and payload.endswith(")"):
                            payload = payload[:-1]
                        scripts.append((token, payload, False))
    return scripts


def _nested_inline_scripts(command: str) -> list[tuple[str, str, bool]]:
    """``(program, script, undecodable)`` for each nested inline program.

    ``cmd /c`` takes the rest of the line; every other interpreter takes the
    next argument after its flag. ``-EncodedCommand`` and a missing script
    argument cannot be decoded, so they are flagged undecodable (B1).
    """
    scripts = _dynamic_execution_scripts(command)
    for segment in _segments(_tokenize(command)):
        for index, token in enumerate(segment):
            if _is_operator(token) or _is_redirect(token) or not token:
                continue
            program = _program_name(token)
            if not _is_inline_program(program):
                continue
            if program == "cmd":
                for pos in range(index + 1, len(segment)):
                    flag = segment[pos]
                    if _is_operator(flag) or _is_redirect(flag):
                        continue
                    glued = _cmd_inline_flag(flag)
                    if glued is None:
                        continue
                    tail = " ".join(t for t in segment[pos + 1 :] if t)
                    rest = (glued + (" " + tail if tail else "")).strip()
                    scripts.append((token, rest, not rest))
                    break
                continue
            candidates = [
                (pos, info)
                for pos in range(index + 1, len(segment))
                if not (_is_operator(segment[pos]) or _is_redirect(segment[pos]))
                for info in (_inline_flag_info(program, segment[pos]),)
                if info is not None
            ]
            if not candidates:
                continue
            # Prefer an exact flag over a prefix/glued match, so
            # `pwsh -ConfigurationName x -c '…'` scans the real -c script.
            exact = [
                (pos, info) for pos, info in candidates
                if _is_exact_inline_flag(program, segment[pos])
            ]
            pos, (kind, glued) = (exact or candidates)[0]
            if kind == "encoded":
                scripts.append((token, "", True))
                continue
            if glued is not None:
                scripts.append((token, glued, not glued))
                continue
            script = ""
            k = pos + 1
            while k < len(segment):
                cand = segment[k]
                if _is_redirect(cand):
                    k += 1 if _redirect_is_dup(cand) else 2
                    continue
                if _is_operator(cand) or not cand:
                    k += 1
                    continue
                script = cand
                break
            scripts.append((token, script, not script))
    return scripts


def _nested_script_hits(
    command: str,
    cwd: str | Path,
    protected: list,
    deny_roots: list,
    fold_case: bool,
    unescape: bool = False,
    win32: bool = False,
) -> tuple[str | None, bool]:
    """``(hit_reason, unknown)`` from scanning nested inline scripts (B1).

    Each inline script is scanned as a nested shell command at the same cwd
    for protected and deny-list targets; a hit denies. Undecodable scripts
    are unknown (ask at most). The substring check catches one-liners such as
    ``open('MEMORY.md','w')`` where no clean path token exists. Under win32
    rules (B3) the scan also strips NTFS stream suffixes and matches 8.3
    short-name stems against the protected names.
    """
    unknown = False
    names = {p.name for p in protected}
    for program, script, undecodable in _nested_inline_scripts(command):
        # Unresolved execution still carries the command text: a protected
        # name in that envelope must deny before approval can run hidden code.
        sub = _protected_substring(script, fold_case)
        if sub is not None:
            return f"protected file in nested script ({program}): {sub}", False
        if undecodable or not script:
            unknown = True
            continue
        targets, unknown_tokens = _scan_shell_paths(script, cwd)
        for target in targets:
            if _is_within(target, deny_roots):
                return f"path is on the deny list (nested {program}): {target}", False
            if _is_within(target, protected):
                return f"protected file (nested {program}): {target}", False
            if win32:
                hit = _win83_protected_hit(str(target), names)
                if hit is not None:
                    return (
                        f"protected file (nested {program}, "
                        f"Windows short name): {hit}"
                    ), False
        if unknown_tokens:
            for token in unknown_tokens:
                if _matches_protected_name(
                    token, names, fold_case, unescape, win32=win32
                ):
                    return f"protected file (nested {program}, cwd unknown): {token}", False
            unknown = True
    return None, unknown


def _flag_value_outside(
    command: str, cwd: str | Path, roots_normed: list[Path]
) -> str | None:
    """A ``--flag=value`` outside the roots on an unmodelled program (R2).

    :func:`_scan_segment_tokens` skips flag words, so a glued ``--out=/path``
    value never reaches the fail-closed check. Only ever used to cap a command
    at ask, so an unresolved value that looks path-like is reported too.
    """
    for segment in _segments(_tokenize(command)):
        for token in segment:
            if _is_operator(token) or _is_redirect(token):
                continue
            if not token.startswith("-") or "=" not in token:
                continue
            value = token.split("=", 1)[1]
            if not value or value.startswith("-"):
                continue
            resolved = _resolve_token(value, cwd)
            if resolved is not None:
                if not _is_within_normed(resolved, roots_normed):
                    return token
            elif "$" in value or value.startswith("~"):
                return token  # may point anywhere
    return None


def _ln_target_outside(
    command: str, cwd: str | Path, roots_normed: list[Path]
) -> Path | None:
    """The first ``ln`` link target that resolves outside the roots, else None (R2).

    The *target* is the thing being linked to (``ln -s OUT link`` links to
    OUT), which a later write through the new link lands in. ``-t DIR`` makes
    every operand a link target; a lone operand is the target created in the
    cwd.
    """
    for segment in _segments(_tokenize(command)):
        idx = _program_index(segment)
        if idx is None or _program_name(segment[idx]) != "ln":
            continue
        args = _strip_redirects(segment[idx + 1 :])
        positionals, values, _ = _split_operands(args, "ln")
        target_dir = values.get("t") or values.get("target-directory")
        if target_dir or len(positionals) < 2:
            sources = positionals
        else:
            sources = positionals[:-1]
        for source in sources:
            resolved = _resolve_token(source, cwd)
            if resolved is not None and not _is_within_normed(resolved, roots_normed):
                return resolved
    return None


def decide(
    tool: Tool, args: dict, settings: Settings, *, stats: dict | None = None,
) -> tuple[Decision, str]:
    """Decide with an optional caller-owned snapshot of per-call counters."""
    frame = _DecideFrame()
    cache_token = _DECIDE_CACHE_STACK.set((*_DECIDE_CACHE_STACK.get(), frame))
    token = _NORMALIZER_STATS.set(frame.stats)
    try:
        return _decide_inner(tool, args, settings)
    finally:
        _NORMALIZER_STATS.reset(token)
        _DECIDE_CACHE_STACK.reset(cache_token)
        if stats is not None:
            stats.update(frame.stats)


def tool_allowed(name: str, settings: Settings) -> bool:
    """True unless ``settings.policy.tool_allowlist`` is set and omits ``name``."""
    allowlist = getattr(settings.policy, "tool_allowlist", None)
    return allowlist is None or name in allowlist


def _host_allowed(url: str, settings: Settings) -> bool:
    """Whether ``url``'s host is permitted by ``browser_allowlist`` and default-deny settings."""
    allow = [entry.strip().lower() for entry in settings.policy.browser_allowlist if entry and entry.strip()]
    if not allow:
        return not getattr(settings.policy, "host_allowlist_default_deny", False)
    return in_scope(url, allow)


def _decide_inner(tool: Tool, args: dict, settings: Settings) -> tuple[Decision, str]:
    if not tool_allowed(tool.name, settings):
        return "deny", f"tool not in tool_allowlist: {tool.name}"
    mode = settings.policy.mode
    platform = current()
    try:
        targets = _targets(tool.name, args)
    except PolicyError as exc:
        return "deny", f"invalid path: {exc}"

    # B5: the deny, protected and allowed roots are normalised once here, not
    # once per token; every check below compares already-normalised paths.
    deny_roots = [p for p in (_safe_norm(dp) for dp in settings.deny_roots()) if p]
    protected = _protected_paths(settings)
    protected_normed = [p for p in (_safe_norm(p) for p in protected) if p]

    # The deny list always wins, for reads and writes alike.
    for target in targets:
        if _is_within_normed(target, deny_roots):
            return "deny", f"path is on the deny list: {target}"

    # Workspace control files (persona, MEMORY.md, skills/, scope, logs) are never writable.
    if tool.name in _WRITES_PATH:
        for target in targets:
            if _is_within_normed(target, protected_normed):
                return "deny", f"protected file (not writable): {target}"

    folder_modes = settings.policy.paths
    if folder_modes:
        for target in targets:
            if _folder_mode(target, folder_modes) == "deny":
                return "deny", f"folder policy denies: {target}"

    if (tool.name.startswith("browser_") or tool.name.startswith("web_")) and not settings.policy.allow_browser:
        return "deny", "network tools are disabled by policy"

    # Atlas's own browser uses site grants (P4e); browser_allowlist limits web_fetch and web_search.
    if tool.name == "web_fetch":
        url = str(args.get("url", ""))
        if url and not url.lower().startswith("file:") and not _host_allowed(url, settings):
            return "deny", f"URL not in browser_allowlist: {url}"
    if tool.name == "web_search":
        if not _host_allowed("https://html.duckduckgo.com/html/", settings):
            return "deny", "web_search host (html.duckduckgo.com) not in browser_allowlist"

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

    if tool.name.startswith("browser_"):
        from ..browser.policy import browser_verdict
        verdict = browser_verdict(tool.name, args, settings)
        if verdict is not None:
            # Before full-auto and auto_approve below: acting on websites always asks.
            return verdict

    roots = settings.allowed_roots()
    roots_normed = [p for p in (_safe_norm(r) for r in roots) if p]
    shell_unknown = False
    shell_complex = ""

    if tool.name == "shell_run":
        command = str(args.get("command", ""))
        # S1: only fully-modelled commands may be auto-approved below.
        shell_complex = _shell_is_simple(command, platform.name) or ""
        label = platform.dangerous_shell_match(command)
        if label:
            return "deny", f"blocked dangerous command: {label}"
        lifecycle_cmd = _forbidden_atlas_lifecycle_command(command)
        if lifecycle_cmd:
            return "deny", f"blocked protected lifecycle command: {lifecycle_cmd}"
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
        if _is_within_normed(resolved_cwd, deny_roots):
            return "deny", f"path is on the deny list: {resolved_cwd}"
        if not _is_within_normed(resolved_cwd, roots_normed):
            return "deny", f"path outside allowed roots: {resolved_cwd}"

        # B1: nested inline scripts are scanned at the same cwd for
        # protected and deny-list targets; a hit denies. Undecodable scripts
        # (-EncodedCommand, missing arg) are unknown (ask at most). This
        # replaces the R4 blunt raw-substring rule: quoted mentions no longer
        # deny, but resolved reads/writes and nested targets still do.
        fold_case = platform.name in ("darwin", "win32")
        nested_hit, nested_unknown = _nested_script_hits(
            command, run_cwd, protected, deny_roots, fold_case,
            platform.name != "win32",
            win32=platform.name == "win32",
        )
        if nested_hit is not None:
            return "deny", nested_hit
        if nested_unknown:
            shell_unknown = True

        # Deny-list / protected must win even for paths used inside a shell command.
        # Reads stay conservative: protected files are denied in the shell, use fs_read.
        (
            shell_targets,
            shell_unknown_tokens,
            cwd_unknown_tokens,
        ) = _scan_shell_paths_ctx(command, run_cwd)
        protected_names = {p.name for p in protected}
        for target in shell_targets:
            if _is_within_normed(target, deny_roots):
                return "deny", f"path is on the deny list: {target}"
            if _is_within_normed(target, protected_normed):
                return "deny", f"protected file: {target} (use fs_read to read it)"
            if folder_modes and _folder_mode(target, folder_modes) == "deny":
                return "deny", f"folder policy denies: {target}"
            if platform.name == "win32":
                # 8.3 shapes the normaliser accepts as literal names
                # (`MEMOR~1.MDXX`): the stem may still alias a protected file.
                hit = _win83_protected_hit(str(target), protected_names)
                if hit is not None:
                    return "deny", f"protected file (Windows short name): {target}"
        unresolved_unknown = False
        cwd_unknown_any = False
        if shell_unknown_tokens:
            # The cwd is unknown after an unresolvable `cd`: a protected
            # basename anywhere in a token denies (fail closed); the rest cap
            # the verdict at ask below, never allow. Rejected paths (ADS,
            # unexpanded 8.3 names) land here too: unknown, never dropped.
            fold = platform.name in ("darwin", "win32")
            for token in shell_unknown_tokens:
                if _matches_protected_name(
                    token, protected_names, fold, platform.name != "win32",
                    win32=platform.name == "win32",
                ):
                    where = (
                        "cwd unknown after cd"
                        if token in cwd_unknown_tokens
                        else "unresolvable path token"
                    )
                    return "deny", f"protected file: {token} ({where})"
            shell_unknown = True
            for token in shell_unknown_tokens:
                if token in cwd_unknown_tokens:
                    cwd_unknown_any = True
                else:
                    unresolved_unknown = True
        # B4: shell write targets (redirects, tee/cp/mv/install/ln/rsync,
        # touch/mkdir/rm/rmdir/truncate, sed -i files, dd of=, sort -o, split,
        # curl/wget, tar, unzip, git -C, find -fprint, patch -o, chmod/gzip/zip
        # and awk redirects, and the PowerShell writers, including nested
        # inline scripts) must stay inside the allowed roots. Reads outside
        # behave as today, and a relative write while the cwd is unknown caps
        # at ask, like any other unknown token.
        (
            write_targets,
            write_unknown,
            write_cwd_unknown,
        ) = _scan_shell_writes_ctx(command, run_cwd)
        for _, nested_script, nested_undecodable in _nested_inline_scripts(command):
            if nested_undecodable or not nested_script:
                continue
            nested_targets, nested_write_unknown, nested_cwd_unknown = (
                _scan_shell_writes_ctx(nested_script, run_cwd)
            )
            write_targets.extend(nested_targets)
            write_unknown.extend(nested_write_unknown)
            write_cwd_unknown |= nested_cwd_unknown
        for target in write_targets:
            if not _is_within_normed(target, roots_normed):
                return "deny", f"path outside allowed roots: {target}"
        if write_unknown:
            shell_unknown = True
            for token in write_unknown:
                if token in write_cwd_unknown:
                    cwd_unknown_any = True
                else:
                    unresolved_unknown = True
        if settings.policy.shell_allowlist:
            allowed = {_program_name(p) for p in settings.policy.shell_allowlist}
            programs = _shell_programs(command)
            if not programs or any(p not in allowed for p in programs):
                return "deny", f"command not in shell allowlist: {programs}"
        # R2: a symlink whose link target (the thing it points at) is outside
        # the roots writes through to that path (`ln -s OUT l; cp x l/`), so
        # creating it is denied outright.
        ln_target = _ln_target_outside(command, run_cwd, roots_normed)
        if ln_target is not None:
            return "deny", f"path outside allowed roots (symlink target): {ln_target}"
        # R2 fail-closed: a program whose writes the scan does not model may
        # write any path argument, so an argument outside the roots caps the
        # command at ask. Programs known to only read stay allowed. This runs
        # after the allowlist so an unlisted program still denies.
        command_programs = _shell_programs(command)
        if any(
            p not in _READ_ONLY_PROGRAMS and p not in _MODELED_WRITERS
            for p in command_programs
        ):
            outside_arg = next(
                (
                    t for t in shell_targets
                    if not _is_within_normed(t, roots_normed)
                ),
                None,
            )
            if outside_arg is None:
                outside_arg = _flag_value_outside(command, run_cwd, roots_normed)
            if outside_arg is not None:
                return "ask", (
                    "path outside allowed roots on a program with "
                    f"unmodelled writes: {outside_arg}"
                )

    for target in targets:
        if not _is_within_normed(target, roots_normed):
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
    if tool.name in ALWAYS_ASK_TOOLS or tool.name.startswith("learned_"):
        if mode == "readonly":
            return "deny", "policy mode is read-only"
        if tool.name.startswith("learned_"):
            return "ask", "learned tools always need confirmation"
        return "ask", "skill changes always need confirmation"

    # N3: tokens seen while the shell cwd is unknown (`cd` with an
    # unresolvable target), or that cannot be resolved at all, can be ask at
    # most, never allow. The reason names the actual cause (R9).
    if tool.name == "shell_run" and shell_unknown:
        if shell_complex:
            return "ask", f"shell command too complex to auto-approve: {shell_complex}"
        if unresolved_unknown:
            return "ask", "unresolvable path token"
        if cwd_unknown_any:
            return "ask", "cwd unknown after cd with an unresolvable target"
        return "ask", "unresolvable path token"

    if folder_modes and targets and tool.risk == "confirm":
        modes = [_folder_mode(target, folder_modes) for target in targets]
        if all(mode == "auto" for mode in modes):
            if tool.name == "shell_run" and shell_complex:
                return "ask", (
                    "shell command too complex to auto-approve: " + shell_complex
                )
            return "allow", "folder policy auto-approves"
        if "ask" in modes:
            return "ask", "folder policy requires confirmation"

    if mode == "full-auto" or tool.name in settings.policy.auto_approve:
        if tool.name == "shell_run" and shell_complex:
            return "ask", f"shell command too complex to auto-approve: {shell_complex}"
        return "allow", "auto-approved"

    if tool.risk == "confirm":
        return "ask", "requires confirmation"
    return "allow", "safe read-only tool"
