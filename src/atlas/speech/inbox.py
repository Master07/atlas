"""The private folder a recording waits in while it's transcribed.

An uploaded recording is written, owner-only, into a fresh folder in the system's per-user temp
folder (``tempfile.mkdtemp``, which creates it ``0700``); the file inside is created ``0600`` and
exclusively, so an existing file or link there is never followed or reused. The folder is always
deleted afterwards, whatever happened (success, a refusal, a program failing, a timeout, the
client leaving, an exception). A recording never sits in the state folder, which the helper
sandbox hides from the programs it runs.

The location and the clock are seams (`root`, `now`) so tests never touch the real temp folder or
the wall clock. Nothing here runs a program or opens a socket.
"""
from __future__ import annotations

import os
import shutil
import stat
import tempfile
import time
from pathlib import Path

#: The prefix every folder Atlas makes here carries; the sweep removes only folders with it.
#: It is deliberately not `atlas-voice-`: that is `atlas voice`'s own long-lived recording folder,
#: which the sweep must never touch.
PREFIX = "atlas-speech-"

#: A folder older than this was left by a crash, and the sweep at cockpit start removes it.
STALE_SECONDS = 3600.0


def make_folder(root: str | os.PathLike | None = None) -> Path:
    """Create and return a new owner-only folder for one recording.

    With `root`, the folder is made inside it (a test folder); without, in the system's per-user
    temp folder. The folder's name starts with `PREFIX` ('atlas-speech-') so the sweep recognises
    it without touching `atlas voice`'s 'atlas-voice-' folder. It is the caller's to delete (see
    :func:`discard`), and is never reused. A failure to create it
    propagates to the caller; it is never swallowed or silently retried."""
    parent = str(root) if root is not None else None
    return Path(tempfile.mkdtemp(prefix=PREFIX, dir=parent))


def write_recording(folder: Path, data: bytes, name: str = "recording") -> Path:
    """Write `data` into `folder` as a new owner-only file and return its path.

    The file is created exclusively (`O_EXCL`, `0600`), so a file or link already there is never
    followed or overwritten; a name clash is a failure, not a silent reuse. The name is a fixed,
    short one Atlas chooses, never anything from the request. The file is deleted by
    :func:`discard`, with its folder. An I/O failure, including a name clash, propagates to the
    caller; it is never swallowed."""
    path = Path(folder) / name
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    except BaseException:
        _unlink(path)
        raise
    return path


def discard(folder: Path | None) -> None:
    """Delete a recording's folder and everything in it, and never follow a link out of it.

    Safe to call more than once and safe when the folder is already gone. Never raises."""
    if folder is None:
        return
    try:
        shutil.rmtree(folder, ignore_errors=True)
    except OSError:
        _unlink(Path(folder))


def _unlink(path: Path) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def sweep(root: str | os.PathLike | None = None, now: float | None = None,
          stale_seconds: float = STALE_SECONDS) -> list[str]:
    """Remove leftover recording folders of this user older than `stale_seconds`, at cockpit start.

    Only entries directly inside `root` (the per-user temp folder by default) whose name starts
    with `PREFIX` ('atlas-speech-') are considered; anything else, including `atlas voice`'s
    'atlas-voice-' folder, is left alone. A symlink is removed as the
    link itself and never followed (its target is untouched), as is a plain file of that name. A
    folder is removed only when its own change time is older than the limit; a young folder, a
    folder owned by someone else, or one whose name doesn't match is kept. `now` is a seam for
    the clock. Returns the paths it removed. Never raises."""
    folder = Path(root) if root is not None else Path(tempfile.gettempdir())
    clock = time.time() if now is None else now
    removed: list[str] = []
    try:
        entries = list(os.scandir(folder))
    except OSError:
        return removed
    for entry in entries:
        if not entry.name.startswith(PREFIX):
            continue
        try:
            info = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if clock - info.st_mtime < stale_seconds:
            continue
        # Check the owner for every entry, links included, before anything is removed.
        if hasattr(os, "getuid") and info.st_uid != os.getuid():
            continue
        path = Path(entry.path)
        if entry.is_symlink() or not stat.S_ISDIR(info.st_mode):
            _unlink(path)
            if not os.path.lexists(path):
                removed.append(entry.path)
            continue
        try:
            shutil.rmtree(path)
        except OSError:
            pass
        if not os.path.lexists(path):
            removed.append(entry.path)
    return removed
