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
# Gap between a program token and its flag, staying within one command segment:
# `;`, `&` (covering `&&`), `|` and newline all start a new segment (R2) — but a
# separator inside quotes is a literal argument character, not a boundary, so the
# gap steps over `"..."` / `'...'` strings whole (R2 follow-up). Over-approximation:
# a flag-shaped string inside quotes (e.g. `powershell "; -ex Bypass"`) now denies.
# Fail-closed on pathological input is the safe direction.
_SEGMENT_GAP = r'''(?:"[^"\n]*"|'[^'\n]*'|[^|;&\n"'])*'''

# Recursive-delete: rm aliases with any unambiguous -Recurse prefix, or /s (with or
# without a space, e.g. `/s`, `/s/q`).
_RECURSE_PROGRAMS = r"Remove-Item|ri|rm|del|erase|rd|rmdir"
_RECURSE_FLAG = r"(?:-(?:r(?:e(?:c(?:u(?:r(?:s(?:e)?)?)?)?)?)?)|/s)\b"

WINDOWS_DANGEROUS: tuple[tuple[re.Pattern[str], str], ...] = (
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
    (
        # The parameter form `-ExecutionPolicy Bypass` (any prefix from `-ex`,
        # plus the `-ep` alias; space or colon separator; `Bypass` or
        # `Unrestricted`, quoted or not). Anchored like the `-EncodedCommand`
        # rule: only after a `powershell|pwsh` program token (optional path,
        # optional `.exe`/`.com`), within the same command segment — so
        # `grep -ex Bypass` stays ask, as does `-ex Bypass` after `;`/`&`
        # (it belongs to another program). The `Set-` cmdlet form is covered
        # by the `Set-ExecutionPolicy` rule below.
        re.compile(
            rf"(?<![\w.-])(?:[^\s|]*[\\/])?(?:powershell|pwsh){_WIN_SUFFIX}\b{_SEGMENT_GAP}"
            rf"(?:^|\s)-(?:{_EXECPOL_PREFIXES}|ep)(?:\s*:\s*|\s+)"
            r"[\"']?(?:Bypass|Unrestricted)\b[\"']?",
            re.IGNORECASE,
        ),
        "execution policy bypass",
    ),
    (
        re.compile(r"(?<![\w.-])Set-ExecutionPolicy\b", re.IGNORECASE),
        "execution policy change",
    ),
    (
        re.compile(r"(?<![\w.-])(?:Invoke-Expression|iex)\b", re.IGNORECASE),
        "Invoke-Expression/iex",
    ),
    (
        re.compile(
            rf"(?<![\w.-])(?:powershell|pwsh){_WIN_SUFFIX}\b{_SEGMENT_GAP}"
            # `ec` is not a true prefix but was historically matched; keep denying.
            rf"(?:^|\s)-(?:{_ENCODED_PREFIXES}|ec)\b",
            re.IGNORECASE,
        ),
        "encoded command",
    ),
    (
        re.compile(
            # Every `-Verb` prefix from `-v`, plus the `-vb` alias; space or colon
            # separator; `RunAs` quoted or not. The flag must be in the same
            # command segment as `Start-Process` (R2).
            rf"(?<![\w.-])Start-Process\b{_SEGMENT_GAP}\s-(?:{_VERB_PREFIXES}|vb)"
            r"(?:\s*:\s*|\s+)[\"']?RunAs\b[\"']?",
            re.IGNORECASE,
        ),
        "privilege escalation (Start-Process -Verb RunAs)",
    ),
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


def normalize_for_matching(command: str) -> str:
    """Strip PowerShell backtick escapes so ``I`e`x`` and ``-E`nc`` still match."""
    return re.sub(r"`(?=.)", "", command)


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
        return list(COMMON_DANGEROUS) + list(WINDOWS_DANGEROUS)

    def normalize_command(self, command: str) -> str:
        return normalize_for_matching(command)
