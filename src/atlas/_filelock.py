"""Cross-platform exclusive file lock (stdlib only).

``fcntl.flock`` does not exist on Windows and ``msvcrt.locking`` does not exist
on POSIX, so the backend is picked at *call* time and both imports are lazy:
neither module is ever imported on the wrong OS, and tests can exercise either
branch on any host. No new dependency: the stdlib route is correct.
"""

from __future__ import annotations

import os
import time
from contextlib import contextmanager
from pathlib import Path
from typing import IO, Any, Iterator

_RETRY_SECONDS = 0.01


@contextmanager
def exclusive_lock(lock_path: str | Path) -> Iterator[None]:
    """Hold an exclusive lock on ``lock_path`` (created if missing).

    Blocks until the lock is acquired and always releases it, even when the
    body raises. Uses ``msvcrt.locking`` on byte 0 of the file on Windows and
    ``fcntl.flock`` everywhere else.
    """
    # Don't re-wrap Path objects: Path() would re-dispatch on os.name and drop an
    # explicit flavour; str input still converts.
    path = lock_path if isinstance(lock_path, Path) else Path(lock_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+b") as handle:
        if os.name == "nt":
            _lock_windows(handle)
            try:
                yield
            finally:
                _unlock_windows(handle)
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle, fcntl.LOCK_UN)


def _lock_windows(handle: IO[Any]) -> None:
    import msvcrt

    _ensure_lock_byte(handle)
    handle.seek(0)  # locking() locks at the current position
    while True:
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
            return
        except OSError:
            time.sleep(_RETRY_SECONDS)


def _unlock_windows(handle: IO[Any]) -> None:
    import msvcrt

    handle.seek(0)
    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)


def _ensure_lock_byte(handle: IO[Any]) -> None:
    """Byte 0 must exist: locking an empty file fails with EINVAL."""
    if os.fstat(handle.fileno()).st_size == 0:
        handle.write(b"\0")
        handle.flush()
