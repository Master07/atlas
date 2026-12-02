"""Shared pieces for `atlas service …` (phase 4c): names, the instance lock,
the loopback check, and the injectable service-manager runner.

Every call to launchctl, systemctl or schtasks goes through one runner —
`run(argv) -> (exit code, stdout)` — so tests use a fake and never touch the
real service manager.
"""
from __future__ import annotations

import os
import subprocess
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator

from .._filelock import try_exclusive_lock

LABEL = "dev.atlas.agent"          # the launchd label
UNIT_NAME = "atlas.service"        # the systemd user unit
TASK_NAME = "Atlas"                # the Task Scheduler task
MANIFEST_NAME = "service-manifest.json"
LOG_NAME = "service.log"
LOCK_NAME = "service.lock"

ALREADY_RUNNING = "Atlas is already running in the background. See `atlas service status`."
LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")


class ServiceError(ValueError):
    """A plain-English reason a service command was refused."""


# --- locations ---------------------------------------------------------------


def manifest_path(settings) -> Path:
    return Path(settings.state_dir) / MANIFEST_NAME


def log_path(settings) -> Path:
    return Path(settings.state_dir) / LOG_NAME


def lock_path(settings) -> Path:
    return Path(settings.state_dir) / LOCK_NAME


def cockpit_address(settings) -> str:
    host = settings.web.host
    shown = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"http://{shown}:{settings.web.port}"


# --- loopback only (rule 2) ----------------------------------------------------


def is_loopback(host: str) -> bool:
    return host.strip().lower() in LOOPBACK_HOSTS


def loopback_problem(settings) -> str | None:
    """The refusal when the cockpit isn't loopback-only, else None."""
    host = settings.web.host
    if is_loopback(host):
        return None
    return (
        f"Atlas won't start with web.host set to \"{host}\": while Atlas runs in the "
        "background the cockpit must stay on this computer. Set web.host to 127.0.0.1, "
        "::1 or localhost in config.toml."
    )


# --- one Atlas at a time (rule 9) ------------------------------------------------


def service_lock_held(settings) -> bool:
    """True while `atlas service run` holds the instance lock."""
    try:
        with try_exclusive_lock(lock_path(settings)):
            return False
    except OSError:
        return True


@contextmanager
def hold_service_lock(settings) -> Iterator[None]:
    """Hold the instance lock, or raise ServiceError(ALREADY_RUNNING)."""
    try:
        with try_exclusive_lock(lock_path(settings)):
            yield
    except ServiceError:
        raise
    except OSError:
        raise ServiceError(ALREADY_RUNNING) from None


# --- the service-manager runner ---------------------------------------------------


Runner = Callable[[list[str]], "tuple[int, str]"]


def default_runner(argv: list[str]) -> tuple[int, str]:
    """The real runner: one service-manager call, output captured.

    A manager that is missing, fails to start, or hangs past the timeout
    is a failed call ``(1, "")``, never an exception: callers turn a failed
    call into a plain-English refusal.
    """
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,  # noqa: S603 - fixed argv from the manage code
                              encoding="utf-8", errors="replace", timeout=60)
    except (OSError, subprocess.SubprocessError):
        return 1, ""
    return proc.returncode, proc.stdout or ""


def current_uid() -> int:
    return os.getuid() if hasattr(os, "getuid") else 0


def current_euid() -> int:
    return os.geteuid() if hasattr(os, "geteuid") else -1
