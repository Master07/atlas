"""Path locks (P5a): two writers (two tasks, or a task and a chat) never write the same file at once.

A file write takes the lock for its resolved path while it writes. A second writer waits, up to a time limit,
then gets a plain error. Locks live in memory only, so none survives a restart.
"""
from __future__ import annotations

import os
import threading
import time
from contextlib import contextmanager

WAIT = 30.0
_guard = threading.Lock()
_locks: dict[str, threading.Lock] = {}


class PathBusy(RuntimeError):
    pass


class Stopped(PathBusy):
    """The call was stopped (Stop, a suspension, a task limit) while it waited for the lock: nothing is written."""


def _stop_signal():
    from ..tools.streaming import current
    call = current()
    return call.stop if call is not None else None


def _key(path) -> str:
    return os.path.normcase(os.path.realpath(os.path.expanduser(str(path))))


@contextmanager
def writing(*paths, wait: float | None = None):
    """Hold the write lock for every path (in a fixed order, so two writers can't deadlock)."""
    keys = sorted({_key(p) for p in paths})
    with _guard:
        locks = [_locks.setdefault(k, threading.Lock()) for k in keys]
    held = []
    stop = _stop_signal()
    try:
        give_up = time.monotonic() + (WAIT if wait is None else wait)  # one wait for all the paths together
        for key, lock in zip(keys, locks):
            while not lock.acquire(timeout=max(0.0, min(0.05, give_up - time.monotonic()))):
                if stop is not None and stop.is_set():
                    raise Stopped("STOPPED before this ran: it was stopped while waiting for the file")
                if time.monotonic() >= give_up:
                    raise PathBusy(f"{key} is being written by another task; try again in a moment")
            held.append(lock)
        if stop is not None and stop.is_set():
            raise Stopped("STOPPED before this ran: it was stopped while waiting for the file")
        yield
    finally:
        for lock in reversed(held):
            lock.release()


def held() -> list[str]:
    """Paths whose lock is held right now (for tests and the restart check)."""
    with _guard:
        return [k for k, lock in _locks.items() if lock.locked()]
