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
from ..platform import PolicyError, current, effective_platform, normpath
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
    except (PolicyError, OSError, RuntimeError):
        # A symlink loop makes resolve() raise RuntimeError; treat it like an
        # unresolvable path so callers fail closed instead of crashing (H6).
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
        # The staged memory proposal: only the approval path may apply it,
        # otherwise the model could write one and get it approved.
        workspace / "MEMORY.proposed.md",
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
# Keywords after which the next word starts a new command. Used only so a
# `case` used as an ordinary argument (`echo case`) is not mistaken for a
# `case` statement.
_COMMAND_INTRODUCERS = frozenset(
    {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "(", "time", "coproc"}
)


def _tokenize(command: str) -> list[str]:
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
_CWD_TILDE_INDEX = re.compile(r"~[+-][0-9]")


def _cwd_ref_unresolvable(token: str) -> bool:
    """True for cwd references the scan cannot resolve exactly (H4).

    `${PWD}` and `${OLDPWD}` expand against the modelled cwd, but any other
    brace form mentioning PWD/OLDPWD (`${PWD:-x}`, `${PWD%/*}`, `${PWD#*/}`,
    `${OLDPWD:-x}`, …) cannot be resolved, and `~+N`/`~-N` index the directory
    stack. All of those may point anywhere, so they are treated as unknown
    rather than resolved as relative paths.
    """
    for match in _CWD_BRACE_REF.finditer(token):
        if match.group(0) in ("${PWD}", "${OLDPWD}"):
            continue
        if re.search(r"(?<![A-Za-z0-9_])(?:PWD|OLDPWD)(?![A-Za-z0-9_])", match.group(1)):
            return True
    return bool(_CWD_TILDE_INDEX.search(token))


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
        matches = glob.glob(pattern)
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
        expanded = str(Path(cwd) / expanded)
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
) -> None:
    """Resolve one segment's path tokens against ``running`` (or mark unknown)."""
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
        if _cwd_ref_unresolvable(token):
            # `${PWD…}`/`${OLDPWD…}` forms the substitution cannot resolve
            # exactly, and `~±N` directory-stack indices, may point anywhere:
            # fail closed instead of resolving them as relative paths (H4).
            unknown_tokens.append(token)
            continue
        if unknown and not _is_cwd_independent(token):
            unknown_tokens.append(token)
            continue
        if _substitute_cwd_refs(token, running, prev) is None:
            # Needs the previous cwd (`~-`/`$OLDPWD`) and it is unknown.
            unknown_tokens.append(token)
            continue
        for candidate in _expand_glob(token, running, prev):
            path = _resolve_token(candidate, running, prev)
            if path is not None:
                targets.append(path)
            else:
                # Unresolvable (e.g. a symlink loop): fail closed (H6).
                unknown_tokens.append(candidate)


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
    if _WINDOWS_ABS.match(target):
        return target, False, True  # drive/UNC: lexical (unprobeable off Windows)
    probe = Path(os.path.expanduser(target))
    if not probe.is_absolute():
        probe = Path(running) / target
    try:
        exists = probe.is_dir()
    except OSError:
        return running, True, True
    if not exists:
        return running, True, True
    if physical:
        # `cd -P` resolves symlinks: `cd -P notes/link/..` lands in the
        # workspace, not in notes. (POSIX only; win32 stays lexical.)
        try:
            return probe.resolve(), False, True
        except (OSError, RuntimeError):
            # RuntimeError is a symlink loop; leave the cwd unknown (H6).
            return running, True, True
    # Collapsed lexically (no symlink resolution): POSIX `cd` is logical
    # by default, so `cd link && cd ..` lands back in the parent even
    # when `link` points elsewhere; file tokens still resolve physically.
    return Path(os.path.normpath(probe)), False, True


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
                _scan_segment_tokens(
                    part, snapshot, snapshot_prev, local_unknown, targets, unknown_tokens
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
        _scan_segment_tokens(
            segment, local, local_prev, local_unknown, targets, unknown_tokens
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
    base = Path(cwd) if cwd else Path.cwd()
    win32 = effective_platform() == "win32"
    movers = _SHELL_CWD_MOVERS | (_WIN32_CWD_MOVERS if win32 else frozenset())
    running: str | Path = base
    prev: str | Path | None = None  # cwd before the last successful mover
    unknown = False
    targets: list[Path] = []
    unknown_tokens: list[str] = []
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
        )
        idx = end + 1
    return targets, unknown_tokens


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
        if ch == "$" and i + 1 < n and command[i + 1] in "{(":
            return "parameter/command expansion"
        if ch in "<>" and i + 1 < n and command[i + 1] == "(":
            return "process substitution"
        if ch == "<" and i + 1 < n and command[i + 1] == "<":
            return "heredoc/here-string"
        if ch == "~" and i + 1 < n and (
            command[i + 1] in "+-" or command[i + 1].isdigit()
        ):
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
            i += 1 if _redirect_is_dup(token) else 2
            continue
        if token and _ENV_ASSIGN.match(token):
            i += 1
            continue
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
    """The inline-program flags for ``program``, or None if it is not one."""
    if program in _NESTED_INLINE_FLAGS:
        return _NESTED_INLINE_FLAGS[program]
    if program == "python" or _PYTHON_INLINE.match(program):
        return frozenset({"-c"})
    return None


def _nested_inline_reason(command: str) -> str | None:
    """First nested interpreter given an inline program, or None.

    ``sh -c '…'``, ``python3 -c '…'``, ``node -e …`` and friends hide a
    whole program inside a quoted token the shell scanner never parses. They
    are never "simple", so full-auto caps them at ask instead of allowing
    them. Every token of a segment is inspected, so a wrapper (``env``,
    ``sudo``, …) does not hide the interpreter. This only ever tightens a
    verdict, so a false positive is safe.
    """
    for segment in _segments(_tokenize(command)):
        for index, token in enumerate(segment):
            if _is_operator(token) or _is_redirect(token) or not token:
                continue
            flags = _inline_flags(_program_name(token))
            if flags is None:
                continue
            for later in segment[index + 1 :]:
                if _is_operator(later) or _is_redirect(later):
                    continue
                if later.lower() in flags:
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
    "job_approvals.json",
)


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


def _matches_protected_name(token: str, names: set[str], fold_case: bool) -> bool:
    """True when any path component of ``token`` names a protected file or dir.

    Used for tokens seen while the shell cwd is unknown: the token may point
    anywhere, so a protected basename anywhere in it denies (fail closed).
    """
    parts = token.replace("\\", "/").split("/")
    if fold_case:
        names = {n.lower() for n in names}
        parts = [p.lower() for p in parts]
    return any(p in names for p in parts)


def _nested_inline_scripts(command: str) -> list[tuple[str, str, bool]]:
    """``(program, script, undecodable)`` for each nested inline program.

    ``cmd /c`` takes the rest of the line; every other interpreter takes the
    next argument after its flag. ``-EncodedCommand`` and a missing script
    argument cannot be decoded, so they are flagged undecodable (B1).
    """
    scripts: list[tuple[str, str, bool]] = []
    for segment in _segments(_tokenize(command)):
        for index, token in enumerate(segment):
            if _is_operator(token) or _is_redirect(token) or not token:
                continue
            program = _program_name(token)
            flags = _inline_flags(program)
            if flags is None:
                continue
            for pos in range(index + 1, len(segment)):
                flag = segment[pos]
                if _is_operator(flag) or _is_redirect(flag):
                    continue
                if flag.lower() not in flags:
                    continue
                if flag.lower() == "-encodedcommand":
                    scripts.append((token, "", True))
                    break
                if program == "cmd":
                    rest = " ".join(segment[pos + 1 :])
                    scripts.append((token, rest, not rest))
                    break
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
                break
    return scripts


def _nested_script_hits(
    command: str,
    cwd: str | Path,
    protected: list,
    deny_roots: list,
    fold_case: bool,
) -> tuple[str | None, bool]:
    """``(hit_reason, unknown)`` from scanning nested inline scripts (B1).

    Each inline script is scanned as a nested shell command at the same cwd
    for protected and deny-list targets; a hit denies. Undecodable scripts
    are unknown (ask at most). The substring check catches one-liners such as
    ``open('MEMORY.md','w')`` where no clean path token exists.
    """
    unknown = False
    for program, script, undecodable in _nested_inline_scripts(command):
        if undecodable or not script:
            unknown = True
            continue
        sub = _protected_substring(script, fold_case)
        if sub is not None:
            return f"protected file in nested script ({program}): {sub}", False
        targets, unknown_tokens = _scan_shell_paths(script, cwd)
        for target in targets:
            if _is_within(target, deny_roots):
                return f"path is on the deny list (nested {program}): {target}", False
            if _is_within(target, protected):
                return f"protected file (nested {program}): {target}", False
        if unknown_tokens:
            names = {p.name for p in protected}
            for token in unknown_tokens:
                if _matches_protected_name(token, names, fold_case):
                    return f"protected file (nested {program}, cwd unknown): {token}", False
            unknown = True
    return None, unknown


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
    shell_unknown = False
    shell_complex = ""

    if tool.name == "shell_run":
        command = str(args.get("command", ""))
        # S1: only fully-modelled commands may be auto-approved below.
        shell_complex = _shell_is_simple(command, platform.name) or ""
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

        # B1: nested inline scripts are scanned at the same cwd for
        # protected and deny-list targets; a hit denies. Undecodable scripts
        # (-EncodedCommand, missing arg) are unknown (ask at most). This
        # replaces the R4 blunt raw-substring rule: quoted mentions no longer
        # deny, but resolved reads/writes and nested targets still do.
        fold_case = platform.name in ("darwin", "win32")
        nested_hit, nested_unknown = _nested_script_hits(
            command, run_cwd, protected, deny_roots, fold_case
        )
        if nested_hit is not None:
            return "deny", nested_hit
        if nested_unknown:
            shell_unknown = True

        # Deny-list / protected must win even for paths used inside a shell command.
        # Reads stay conservative: protected files are denied in the shell, use fs_read.
        shell_targets, shell_unknown_tokens = _scan_shell_paths(command, run_cwd)
        for target in shell_targets:
            if _is_within(target, deny_roots):
                return "deny", f"path is on the deny list: {target}"
            if _is_within(target, protected):
                return "deny", f"protected file: {target} (use fs_read to read it)"
            if folder_modes and _folder_mode(target, folder_modes) == "deny":
                return "deny", f"folder policy denies: {target}"
        if shell_unknown_tokens:
            # The cwd is unknown after an unresolvable `cd`: a protected
            # basename anywhere in a token denies (fail closed); the rest cap
            # the verdict at ask below, never allow.
            protected_names = {p.name for p in protected}
            fold = platform.name in ("darwin", "win32")
            for token in shell_unknown_tokens:
                if _matches_protected_name(token, protected_names, fold):
                    return "deny", f"protected file: {token} (cwd unknown after cd)"
            shell_unknown = True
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

    # N3: tokens seen while the shell cwd is unknown (`cd` with an
    # unresolvable target) can be ask at most, never allow.
    if tool.name == "shell_run" and shell_unknown:
        return "ask", "cwd unknown after cd with an unresolvable target"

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
