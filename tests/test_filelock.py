from __future__ import annotations

import ast
import multiprocessing as mp
import os
import sys
import threading
import time
from pathlib import Path

import pytest

import atlas
from atlas._filelock import exclusive_lock


def _incr_unsafe(counter: Path) -> None:
    value = int(counter.read_text(encoding="utf-8"))
    time.sleep(0.0005)  # widen the race window: an unlocked run loses updates
    counter.write_text(str(value + 1), encoding="utf-8")


def test_exclusive_lock_serialises_thread_writers(tmp_path: Path) -> None:
    lock_path = tmp_path / "w.lock"
    counter = tmp_path / "counter.txt"
    counter.write_text("0", encoding="utf-8")
    n_threads, n_incr = 8, 25

    def worker() -> None:
        for _ in range(n_incr):
            with exclusive_lock(lock_path):
                _incr_unsafe(counter)

    threads = [threading.Thread(target=worker) for _ in range(n_threads)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert all(not thread.is_alive() for thread in threads)
    assert int(counter.read_text(encoding="utf-8")) == n_threads * n_incr


def _process_worker(lock_path: str, counter_path: str, n: int) -> None:
    from atlas._filelock import exclusive_lock

    for _ in range(n):
        with exclusive_lock(lock_path):
            value = int(Path(counter_path).read_text(encoding="utf-8"))
            Path(counter_path).write_text(str(value + 1), encoding="utf-8")


@pytest.mark.skipif(os.name == "nt", reason="POSIX-only; threads cover Windows")
def test_exclusive_lock_serialises_processes_posix(tmp_path: Path) -> None:
    lock_path = tmp_path / "p.lock"
    counter = tmp_path / "counter.txt"
    counter.write_text("0", encoding="utf-8")
    n_procs, n_incr = 4, 15
    procs = [
        mp.Process(target=_process_worker, args=(str(lock_path), str(counter), n_incr))
        for _ in range(n_procs)
    ]
    for proc in procs:
        proc.start()
    for proc in procs:
        proc.join(timeout=60)
    assert all(proc.exitcode == 0 for proc in procs)
    assert int(counter.read_text(encoding="utf-8")) == n_procs * n_incr


def test_posix_branch_releases_lock_on_exception(tmp_path: Path) -> None:
    fcntl = pytest.importorskip("fcntl")
    lock_path = tmp_path / "x.lock"
    with pytest.raises(RuntimeError):
        with exclusive_lock(lock_path):
            raise RuntimeError("boom")
    # A non-blocking exclusive flock must now succeed, proving the release.
    with open(lock_path, "a+b") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(handle, fcntl.LOCK_UN)


class _FakeMsvcrt:
    """Stand-in for the Windows-only msvcrt module (real constant values)."""

    LK_UNLCK = 0
    LK_LOCK = 1
    LK_NBLCK = 2

    def __init__(self, failures: int = 0) -> None:
        self.calls: list[tuple[int, int, int]] = []  # (fd, mode, nbytes)
        self.failures = failures

    def locking(self, fd: int, mode: int, nbytes: int) -> None:
        self.calls.append((fd, mode, nbytes))
        if mode == self.LK_LOCK and self.failures > 0:
            self.failures -= 1
            raise OSError("locked")


def _use_windows_branch(monkeypatch: pytest.MonkeyPatch, fake: _FakeMsvcrt) -> None:
    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setitem(sys.modules, "msvcrt", fake)


def test_windows_branch_locks_byte_zero_and_unlocks(tmp_path: Path, monkeypatch) -> None:
    fake = _FakeMsvcrt()
    _use_windows_branch(monkeypatch, fake)
    lock_path = tmp_path / "w.lock"
    with exclusive_lock(lock_path):
        pass
    assert [(mode, nbytes) for _, mode, nbytes in fake.calls] == [
        (_FakeMsvcrt.LK_LOCK, 1),
        (_FakeMsvcrt.LK_UNLCK, 1),
    ]
    assert fake.calls[0][0] == fake.calls[1][0]  # same fd
    assert lock_path.stat().st_size >= 1  # byte 0 exists (empty files fail EINVAL)


def test_windows_branch_retries_until_locked(tmp_path: Path, monkeypatch) -> None:
    import atlas._filelock as filelock

    fake = _FakeMsvcrt(failures=2)
    _use_windows_branch(monkeypatch, fake)
    sleeps: list[float] = []
    monkeypatch.setattr(filelock.time, "sleep", sleeps.append)
    with exclusive_lock(tmp_path / "w.lock"):
        pass
    modes = [mode for _, mode, _ in fake.calls]
    assert modes == [_FakeMsvcrt.LK_LOCK] * 3 + [_FakeMsvcrt.LK_UNLCK]
    assert len(sleeps) == 2


def test_windows_branch_unlocks_on_exception(tmp_path: Path, monkeypatch) -> None:
    fake = _FakeMsvcrt()
    _use_windows_branch(monkeypatch, fake)
    with pytest.raises(RuntimeError):
        with exclusive_lock(tmp_path / "w.lock"):
            raise RuntimeError("boom")
    modes = [mode for _, mode, _ in fake.calls]
    assert modes[0] == _FakeMsvcrt.LK_LOCK
    assert modes[-1] == _FakeMsvcrt.LK_UNLCK


_PLATFORM_ONLY_MODULES = frozenset(
    {"fcntl", "msvcrt", "pwd", "grp", "termios", "resource", "pty", "syslog", "curses"}
)


def test_no_module_level_platform_only_imports() -> None:
    """Every platform-only import must be lazy or inside `if os.name` (Windows CI)."""
    root = Path(atlas.__file__).resolve().parent
    offenders: list[str] = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in tree.body:  # direct statements only: nested imports are guarded
            if isinstance(node, ast.Import):
                mods = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                mods = [(node.module or "").split(".")[0]]
            else:
                continue
            for mod in mods:
                if mod in _PLATFORM_ONLY_MODULES:
                    offenders.append(f"{path.relative_to(root)}:{node.lineno}: {mod}")
    assert offenders == []
