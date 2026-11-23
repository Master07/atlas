from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

from .base import BasePlatform, COMMON_DANGEROUS

# Windows-specific hard-deny shell patterns (DESIGN_V2 §1.4). Matched against a
# normalised command: backtick escapes stripped and `.exe`/`.com` tolerated on programs.
_WIN_PROGRAM = r"(?<![\w.-]){name}(?:\.(?:exe|com))?\b"

# Recursive-delete: rm aliases with any unambiguous -Recurse prefix, or /s (with or
# without a space, e.g. `/s`, `/s/q`).
_RECURSE_PROGRAMS = r"Remove-Item|ri|rm|del|erase|rd|rmdir"
_RECURSE_FLAG = r"(?:-(?:r(?:e(?:c(?:u(?:r(?:s(?:e)?)?)?)?)?)?)|/s)\b"

WINDOWS_DANGEROUS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            rf"(?<![\w.-])(?:{_RECURSE_PROGRAMS})(?:\.(?:exe|com))?\b[^\n]*"
            rf"(?:^|\s){_RECURSE_FLAG}",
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
        re.compile(r"(?<![\w.-])vssadmin(?:\.exe)?\b[^\n]*\bdelete\b", re.IGNORECASE),
        "shadow copy delete",
    ),
    (
        re.compile(r"(?<![\w.-])wbadmin(?:\.exe)?\b[^\n]*\bdelete\b", re.IGNORECASE),
        "backup delete",
    ),
    (re.compile(r"(?<![\w.-])cipher(?:\.exe)?\b\s+/w", re.IGNORECASE), "free-space wipe (cipher /w)"),
    (re.compile(r"(?<![\w.-])reg(?:\.exe)?\b\s+delete\b", re.IGNORECASE), "registry delete"),
    (
        # `Set-ExecutionPolicy Bypass` or the parameter form `-ExecutionPolicy Bypass`
        # (unambiguous prefix `-Exec…` accepted, e.g. `-Exec Bypass`).
        re.compile(
            r"(?<![\w.-])(?:Set-|-)exec[a-z]*\b[^\n]*\bBypass\b",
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
            r"(?<![\w.-])(?:powershell|pwsh)(?:\.exe)?\b[^\n]*"
            r"(?:^|\s)-(?:e|ec|en|enc|encodedcommand)\b",
            re.IGNORECASE,
        ),
        "encoded command",
    ),
    (
        re.compile(
            r"(?<![\w.-])Start-Process\b[^\n]*\s-(?:v|ve|verb)\s+RunAs\b",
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
            r"\|\s*(?:[^\s|]*[\\/])?(?:powershell|pwsh|cmd)(?:\.exe)?\b",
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
