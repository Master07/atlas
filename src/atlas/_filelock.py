"""Cross-platform exclusive file lock (stdlib only).

``fcntl.flock`` does not exist on Windows and ``msvcrt.locking`` does not exist
on POSIX, so the backend is picked at *call* time and both imports are lazy:
neither module is ever imported on the wrong OS, and tests can exercise either
branch on any host. No new dependency: the stdlib route is correct.
"""

from __future__ import annotations

import errno
import os
import time
from contextlib import contextmanager
from pathlib import Path
from typing import IO, Any, Callable, Iterator

_RETRY_SECONDS = 0.01
# Upper bound on waiting for the Windows lock. LK_LOCK itself retries for ~10 s
# before raising, so this allows several of those rounds, then gives up loudly.
_MAX_WAIT_SECONDS = 60.0
# What msvcrt.locking raises when another process holds the byte. Anything else
# (EBADF, EINVAL, …) is a real error and must not be retried forever.
_CONTENTION_ERRNOS = frozenset(
    {errno.EACCES, errno.EDEADLK, getattr(errno, "EDEADLOCK", errno.EDEADLK), errno.EAGAIN, errno.EINTR}
)


@contextmanager
def exclusive_lock(lock_path: str | Path) -> Iterator[None]:
    """Hold an exclusive lock on ``lock_path`` (created if missing).

    Blocks until the lock is acquired and always releases it, even when the
    body raises. Uses ``msvcrt.locking`` on byte 0 of the file on Windows (giving
    up with TimeoutError after ``_MAX_WAIT_SECONDS``) and ``fcntl.flock``
    everywhere else. If both the body and the unlock fail, the body's exception
    is the one raised.
    """
    # Don't re-wrap Path objects: Path() would re-dispatch on os.name and drop an
    # explicit flavour; str input still converts.
    path = lock_path if isinstance(lock_path, Path) else Path(lock_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+b") as handle:
        if os.name == "nt":
            _lock_windows(handle)
            unlock: Callable[[], None] = lambda: _unlock_windows(handle)  # noqa: E731
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX)
            unlock = lambda: fcntl.flock(handle, fcntl.LOCK_UN)  # noqa: E731
        try:
            yield
        except BaseException:
            try:
                unlock()
            except OSError:
                pass  # closing the handle below releases the lock anyway
            raise
        unlock()


@contextmanager
def try_exclusive_lock(lock_path: str | Path) -> Iterator[None]:
    """Hold an exclusive lock only if it is free; raise OSError at once when
    another process holds it (``BlockingIOError`` on POSIX). Used to tell
    whether the background service is already running (phase 4c)."""
    path = lock_path if isinstance(lock_path, Path) else Path(lock_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+b") as handle:
        if os.name == "nt":
            import msvcrt

            _ensure_lock_byte(handle)
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            unlock: Callable[[], None] = lambda: _unlock_windows(handle)  # noqa: E731
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            unlock = lambda: fcntl.flock(handle, fcntl.LOCK_UN)  # noqa: E731
        try:
            yield
        finally:
            try:
                unlock()
            except OSError:
                pass  # closing the handle below releases the lock anyway


def _lock_windows(handle: IO[Any]) -> None:
    import msvcrt

    _ensure_lock_byte(handle)
    deadline = time.monotonic() + _MAX_WAIT_SECONDS
    while True:
        handle.seek(0)  # locking() locks at the current position
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
            return
        except OSError as exc:
            if exc.errno not in _CONTENTION_ERRNOS:
                raise
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"could not lock {getattr(handle, 'name', handle)} within {_MAX_WAIT_SECONDS:.0f}s"
                ) from exc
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
