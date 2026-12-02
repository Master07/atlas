"""Desktop notifications, one per platform (phase 4c).

The text always travels as process arguments, never inside a script or a
shell string, so a title holding quotes or shell words is shown literally.
macOS uses ``osascript`` (part of every macOS); Linux uses ``notify-send``
when it is installed; Windows is skipped for now (see KNOWN_LIMITS).
"""
from __future__ import annotations

import logging
import shutil
import subprocess
from typing import Callable

logger = logging.getLogger("atlas")

#: The whole script: constant, with the title and body read from argv.
NOTIFY_SCRIPT = (
    "on run argv\n"
    "display notification (item 2 of argv) with title (item 1 of argv)\n"
    "end run"
)

Runner = Callable[[list[str]], object]


def _default_runner(argv: list[str]) -> int:
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=15)  # noqa: S603 - fixed argv, text as arguments
    except OSError:
        return 1
    return proc.returncode


def _code(result: object) -> int:
    if isinstance(result, int):
        return result
    return int(getattr(result, "returncode", 1))


def notify(title: str, body: str, *, runner: Runner | None = None,
         platform_name: str | None = None) -> bool:
    """Show one desktop notification. True when it was handed to the OS.

    ``runner`` runs one argv and returns its exit code (or a completed
    process); tests inject a fake so no real notification program ever runs.
    """
    from .base import effective_platform

    run = runner or _default_runner
    name = platform_name or effective_platform()
    if name == "darwin":
        return _code(run(["/usr/bin/osascript", "-e", NOTIFY_SCRIPT, title, body])) == 0
    if name == "linux":
        if not shutil.which("notify-send"):
            logger.warning("Desktop notification skipped: notify-send is not installed.")
            return False
        return _code(run(["notify-send", "--", title, body])) == 0
    logger.warning("Desktop notifications are not available on Windows yet; one was skipped.")
    return False
