"""Path locks (P5a): two writers (two tasks, or a task and a chat) never write the same file at once.

A file write takes the lock for its resolved path while it writes. A second writer waits, up to a time limit,
then gets a plain error. Locks live in memory only, so none survives a restart.
"""
from __future__ import annotations

import os
import threading
from contextlib import contextmanager

WAIT = 30.0
_guard = threading.Lock()
_locks: dict[str, threading.Lock] = {}


class PathBusy(RuntimeError):
    pass


def _key(path) -> str:
    return os.path.normcase(os.path.realpath(os.path.expanduser(str(path))))


@contextmanager
def writing(*paths, wait: float | None = None):
    """Hold the write lock for every path (in a fixed order, so two writers can't deadlock)."""
    keys = sorted({_key(p) for p in paths})
    with _guard:
        locks = [_locks.setdefault(k, threading.Lock()) for k in keys]
    held = []
    try:
        for key, lock in zip(keys, locks):
            if not lock.acquire(timeout=WAIT if wait is None else wait):
                raise PathBusy(f"{key} is being written by another task; try again in a moment")
            held.append(lock)
        yield
    finally:
        for lock in reversed(held):
            lock.release()


def held() -> list[str]:
    """Paths whose lock is held right now (for tests and the restart check)."""
    with _guard:
        return [k for k, lock in _locks.items() if lock.locked()]
