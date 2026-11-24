from __future__ import annotations

import subprocess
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
        return super().screenshot(path)
