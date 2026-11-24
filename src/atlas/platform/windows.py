from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

from .base import BasePlatform, COMMON_DANGEROUS

# Windows-specific hard-deny shell patterns (DESIGN_V2 §1.4). Matched against a
# normalised command: backtick escapes stripped and `.exe`/`.com` tolerated on programs.
_WIN_PROGRAM = r"(?<![\w.-]){name}(?:\.(?:exe|com))?\b"
# Suffix every Windows binary in the pack accepts (N5).
_WIN_SUFFIX = r"(?:\.(?:exe|com))?"


def _prefix_alternation(word: str, min_len: int = 1) -> str:
    """Alternation of every leading substring of ``word`` from length ``min_len`` up.

    PowerShell accepts any unambiguous parameter prefix, so ``-EncodedCommand`` can
    be spelled ``-e``, ``-en``, ``-enc``, … — generate the list so it can't drift.
    """
    return "|".join(word[:i] for i in range(min_len, len(word) + 1))


_ENCODED_PREFIXES = _prefix_alternation("encodedcommand", 1)  # e|en|enc|…|encodedcommand
_EXECPOL_PREFIXES = _prefix_alternation("executionpolicy", 2)  # ex|exe|…|executionpolicy
_VERB_PREFIXES = _prefix_alternation("verb", 1)  # v|ve|ver|verb

# --- Command segments (R2, A1) -------------------------------------------------
# A flag such as `-EncodedCommand` only counts when it is in the same command
# segment as the `powershell`/`pwsh`/`Start-Process` it belongs to, so that
# `powershell -c Get-Date; grep -ex Bypass f` stays ask. Segments are found by a
# small quote-aware splitter rather than a regex, and it fails closed: whenever
# it can't be sure where the segments are, the whole command is ONE segment
# (the pre-R2 behaviour), which denies.

_SEPARATORS = frozenset(";&|\n\r")  # `&&` and `||` are two separators in a row
# PowerShell also treats typographic quotes as quotes; rather than model them,
# their presence makes the splitter unsure.
_SMART_QUOTES = frozenset("‘’‚‛“”„")


def split_segments(command: str) -> list[str]:
    """Split ``command`` on ``; & && || |`` and newlines that are outside quotes.

    Understands ``"…"`` and ``'…'``, PowerShell's backtick escape (outside single
    quotes) and its doubled-quote escapes (``""`` inside ``"…"``, ``''`` inside
    ``'…'``). Returns ``[command]`` unsplit when the quotes don't balance, or when
    the reading depends on who parses it: ``\\"`` is an escaped quote to the
    Windows argv parser but a backslash plus a closing quote to PowerShell, and
    typographic quotes are not modelled.
    """
    if '\\"' in command or not _SMART_QUOTES.isdisjoint(command):
        return [command]
    segments: list[str] = []
    start = 0
    quote: str | None = None
    i, n = 0, len(command)
    while i < n:
        ch = command[i]
        if ch == "`" and quote != "'":
            i += 2  # the escaped character is literal, whatever it is
            continue
        if quote is not None:
            if ch == quote:
                if i + 1 < n and command[i + 1] == quote:
                    i += 2  # doubled quote: an escaped quote character
                    continue
                quote = None
        elif ch == '"' or ch == "'":
            quote = ch
        elif ch in _SEPARATORS:
            segments.append(command[start:i])
            start = i + 1
        i += 1
    if quote is not None:
        return [command]
    segments.append(command[start:])
    return [s for s in segments if s.strip()] or [command]


class _SegmentRule:
    """A program token followed, in the same segment, by a dangerous flag.

    Matching is linear: find the first program token in the segment, then search
    for the flag anywhere after it. Anywhere includes inside a quoted argument,
    so `powershell -c "Write-Host x -enc"` denies too; over-matching is the safe
    direction for a hard-deny rule.
    """

    def __init__(self, program: str, flag: str, label: str) -> None:
        self.program = re.compile(program, re.IGNORECASE)
        self.flag = re.compile(flag, re.IGNORECASE)
        self.label = label

    def matches(self, segment: str) -> bool:
        m = self.program.search(segment)
        return m is not None and self.flag.search(segment, m.end()) is not None


_POWERSHELL = rf"(?<![\w.-])(?:powershell|pwsh){_WIN_SUFFIX}\b"

WINDOWS_SEGMENT_RULES: tuple[_SegmentRule, ...] = (
    # The parameter form `-ExecutionPolicy Bypass`: any prefix from `-ex`, plus the
    # `-ep` alias; space or colon separator; `Bypass` or `Unrestricted`, quoted or
    # not. `grep -ex Bypass` stays ask (no powershell before it), as does
    # `-ex Bypass` after `;`/`&`/`|` (another segment). The `Set-` cmdlet form is
    # covered by the `Set-ExecutionPolicy` rule.
    _SegmentRule(
        _POWERSHELL,
        rf"\s-(?:{_EXECPOL_PREFIXES}|ep)(?:\s*:\s*|\s+)[\"']?(?:Bypass|Unrestricted)\b",
        "execution policy bypass",
    ),
    # `ec` is not a true prefix but was historically matched; keep denying.
    _SegmentRule(_POWERSHELL, rf"\s-(?:{_ENCODED_PREFIXES}|ec)\b", "encoded command"),
    # Every `-Verb` prefix from `-v`, plus the `-vb` alias; space or colon
    # separator; `RunAs` quoted or not.
    _SegmentRule(
        r"(?<![\w.-])Start-Process\b",
        rf"\s-(?:{_VERB_PREFIXES}|vb)(?:\s*:\s*|\s+)[\"']?RunAs\b",
        "privilege escalation (Start-Process -Verb RunAs)",
    ),
)

# Recursive-delete: rm aliases with any unambiguous -Recurse prefix, or /s (with or
# without a space, e.g. `/s`, `/s/q`).
_RECURSE_PROGRAMS = r"Remove-Item|ri|rm|del|erase|rd|rmdir"
_RECURSE_FLAG = r"(?:-(?:r(?:e(?:c(?:u(?:r(?:s(?:e)?)?)?)?)?)?)|/s)\b"

# Checked in order; the first match gives the deny reason. Plain (pattern, label)
# entries run on the whole normalised command; _SegmentRule entries run on each
# command segment (see split_segments).
WINDOWS_RULES: tuple[tuple[re.Pattern[str], str] | _SegmentRule, ...] = (
    (
        re.compile(
            # Glued cmd-style `/s` (`rd/s`) or a spaced `-Recurse…`/`/s` flag later on.
            rf"(?<![\w.-])(?:{_RECURSE_PROGRAMS}){_WIN_SUFFIX}(?:/s\b|\b[^\n]*(?:^|\s){_RECURSE_FLAG})",
            re.IGNORECASE,
        ),
        "recursive delete",
    ),
    (
        re.compile(r"(?<![\w.-])format(?:\.(?:exe|com))?\b\s+[A-Za-z]:", re.IGNORECASE),
        "filesystem format",
    ),
    (re.compile(_WIN_PROGRAM.format(name="format-volume"), re.IGNORECASE), "filesystem format (Format-Volume)"),
    (re.compile(_WIN_PROGRAM.format(name="diskpart"), re.IGNORECASE), "disk partitioning"),
    (re.compile(_WIN_PROGRAM.format(name="bcdedit"), re.IGNORECASE), "boot configuration edit"),
    (
        re.compile(
            rf"(?<![\w.-])vssadmin{_WIN_SUFFIX}\b[^\n]*\bdelete\b", re.IGNORECASE
        ),
        "shadow copy delete",
    ),
    (
        re.compile(
            rf"(?<![\w.-])wbadmin{_WIN_SUFFIX}\b[^\n]*\bdelete\b", re.IGNORECASE
        ),
        "backup delete",
    ),
    (
        re.compile(rf"(?<![\w.-])cipher{_WIN_SUFFIX}\b\s+/w", re.IGNORECASE),
        "free-space wipe (cipher /w)",
    ),
    (
        re.compile(rf"(?<![\w.-])reg{_WIN_SUFFIX}\b\s+delete\b", re.IGNORECASE),
        "registry delete",
    ),
    WINDOWS_SEGMENT_RULES[0],  # execution policy bypass
    (
        re.compile(r"(?<![\w.-])Set-ExecutionPolicy\b", re.IGNORECASE),
        "execution policy change",
    ),
    (
        re.compile(r"(?<![\w.-])(?:Invoke-Expression|iex)\b", re.IGNORECASE),
        "Invoke-Expression/iex",
    ),
    WINDOWS_SEGMENT_RULES[1],  # encoded command
    WINDOWS_SEGMENT_RULES[2],  # Start-Process -Verb RunAs
    (
        re.compile(
            r"(?<![\w.-])(?:iwr|Invoke-WebRequest)\b[^\n]*\|\s*(?:iex|Invoke-Expression)\b",
            re.IGNORECASE,
        ),
        "download piped to iex",
    ),
    (
        re.compile(
            rf"\|\s*[\"']?(?:[^\s|]*[\\/])?(?:powershell|pwsh|cmd){_WIN_SUFFIX}\b[\"']?",
            re.IGNORECASE,
        ),
        "pipe-to-shell (powershell/pwsh/cmd)",
    ),
)

# The whole-command patterns alone, for callers that want plain regexes.
WINDOWS_DANGEROUS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    r for r in WINDOWS_RULES if not isinstance(r, _SegmentRule)
)


def normalize_for_matching(command: str) -> str:
    """Strip PowerShell backtick escapes so ``I`e`x`` and ``-E`nc`` still match."""
    return re.sub(r"`(?=.)", "", command)


def match_windows_rules(command: str) -> str | None:
    """The label of the first Windows rule ``command`` hits, else None.

    Segments are split from the raw command (the splitter needs the backticks),
    then each is normalised like the whole command before matching.
    """
    normalized = normalize_for_matching(command)
    segments: list[str] | None = None
    for rule in WINDOWS_RULES:
        if isinstance(rule, _SegmentRule):
            if segments is None:
                segments = [normalize_for_matching(s) for s in split_segments(command)]
            if any(rule.matches(s) for s in segments):
                return rule.label
        elif rule[0].search(normalized):
            return rule[1]
    return None


def _windows_deny_paths() -> list[Path]:
    appdata = os.environ.get("APPDATA") or "%APPDATA%"
    local = os.environ.get("LOCALAPPDATA") or "%LOCALAPPDATA%"
    return [
        Path(f"{appdata}\\Microsoft\\Credentials"),
        Path(f"{local}\\Microsoft\\Credentials"),
        Path(f"{appdata}\\Microsoft\\Protect"),
        Path(f"{local}\\Google\\Chrome\\User Data"),
        Path(f"{local}\\Microsoft\\Edge\\User Data"),
        Path(f"{appdata}\\Mozilla\\Firefox"),
        Path("C:\\Windows\\System32\\config"),
    ]


class WindowsPlatform(BasePlatform):
    name = "win32"

    def default_deny_paths(self) -> list[Path]:
        return super().default_deny_paths() + _windows_deny_paths()

    def shell_argv(self, command: str) -> list[str]:
        # PowerShell 7 (pwsh) when present, else Windows PowerShell.
        shell = shutil.which("pwsh") or shutil.which("powershell") or "powershell"
        return [shell, "-NoProfile", "-Command", command]

    def dangerous_shell_patterns(self) -> list[tuple[re.Pattern[str], str]]:
        # Whole-command patterns only; the segment-scoped PowerShell rules need
        # the splitter, so use dangerous_shell_match() for the full check.
        return list(COMMON_DANGEROUS) + list(WINDOWS_DANGEROUS)

    def normalize_command(self, command: str) -> str:
        return normalize_for_matching(command)

    def dangerous_shell_match(self, command: str) -> str | None:
        normalized = normalize_for_matching(command)
        for pattern, label in COMMON_DANGEROUS:
            if pattern.search(normalized):
                return label
        return match_windows_rules(command)
