from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

from .base import BasePlatform, COMMON_DANGEROUS

# Windows-specific hard-deny shell patterns (DESIGN_V2 §1.4).
WINDOWS_DANGEROUS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\bRemove-Item\b[^\n]*\s-Recurse\b", re.IGNORECASE),
        "recursive delete (Remove-Item -Recurse)",
    ),
    (
        re.compile(r"\b(?:rmdir|rd|del)\b[^\n]*\s/s\b", re.IGNORECASE),
        "recursive delete (rmdir/rd/del /s)",
    ),
    (re.compile(r"\bformat\b\s+[A-Za-z]:", re.IGNORECASE), "filesystem format"),
    (re.compile(r"\bdiskpart\b", re.IGNORECASE), "disk partitioning"),
    (re.compile(r"\bbcdedit\b", re.IGNORECASE), "boot configuration edit"),
    (re.compile(r"\bvssadmin\b[^\n]*\bdelete\b", re.IGNORECASE), "shadow copy delete"),
    (re.compile(r"\bwbadmin\b[^\n]*\bdelete\b", re.IGNORECASE), "backup delete"),
    (re.compile(r"\bcipher\b\s+/w", re.IGNORECASE), "free-space wipe (cipher /w)"),
    (re.compile(r"\breg\b\s+delete\b", re.IGNORECASE), "registry delete"),
    (re.compile(r"\bSet-ExecutionPolicy\b", re.IGNORECASE), "execution policy change"),
    (re.compile(r"\bInvoke-Expression\b|\biex\b", re.IGNORECASE), "Invoke-Expression/iex"),
    (re.compile(r"\b-EncodedCommand\b|\s-enc\b", re.IGNORECASE), "encoded command"),
    (
        re.compile(r"\bStart-Process\b[^\n]*\s-Verb\s+RunAs\b", re.IGNORECASE),
        "privilege escalation (Start-Process -Verb RunAs)",
    ),
    (
        re.compile(r"\b(?:iwr|Invoke-WebRequest)\b[^\n]*\|\s*iex\b", re.IGNORECASE),
        "download piped to iex",
    ),
)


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
