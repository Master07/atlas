from __future__ import annotations

import ast
import errno
import multiprocessing as mp
import subprocess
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

    def __init__(
        self,
        failures: int = 0,
        err: int = errno.EDEADLK,
        unlock_error: OSError | None = None,
    ) -> None:
        self.calls: list[tuple[int, int, int]] = []  # (fd, mode, nbytes)
        self.failures = failures  # -1 = fail forever
        self.err = err  # real msvcrt raises EDEADLOCK after LK_LOCK's ~10 s of retries
        self.unlock_error = unlock_error

    def locking(self, fd: int, mode: int, nbytes: int) -> None:
        self.calls.append((fd, mode, nbytes))
        if mode == self.LK_LOCK and self.failures != 0:
            self.failures -= 1 if self.failures > 0 else 0
            raise OSError(self.err, os.strerror(self.err))
        if mode == self.LK_UNLCK and self.unlock_error is not None:
            raise self.unlock_error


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
    assert sleeps.count(filelock._RETRY_SECONDS) == 2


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


# --- C1: retry only lock contention, cap the wait, keep the body's exception ---


@pytest.mark.parametrize(
    "err", [errno.EACCES, errno.EDEADLK, errno.EAGAIN, errno.EINTR], ids=errno.errorcode.get
)
def test_c1_windows_retries_contention_errnos(tmp_path: Path, monkeypatch, err: int) -> None:
    import atlas._filelock as filelock

    fake = _FakeMsvcrt(failures=2, err=err)
    _use_windows_branch(monkeypatch, fake)
    monkeypatch.setattr(filelock.time, "sleep", lambda _s: None)
    with exclusive_lock(tmp_path / "w.lock"):
        pass
    assert [m for _, m, _ in fake.calls].count(_FakeMsvcrt.LK_LOCK) == 3


@pytest.mark.parametrize("err", [errno.EBADF, errno.EINVAL, errno.ENOSPC], ids=errno.errorcode.get)
def test_c1_windows_other_errnos_raise_without_looping(
    tmp_path: Path, monkeypatch, err: int
) -> None:
    import atlas._filelock as filelock

    fake = _FakeMsvcrt(failures=-1, err=err)
    _use_windows_branch(monkeypatch, fake)
    sleeps: list[float] = []
    monkeypatch.setattr(filelock.time, "sleep", sleeps.append)
    with pytest.raises(OSError) as excinfo:
        with exclusive_lock(tmp_path / "w.lock"):
            pytest.fail("body must not run")
    assert excinfo.value.errno == err
    assert len(fake.calls) == 1 and sleeps == []


def test_c1_windows_total_wait_is_capped(tmp_path: Path, monkeypatch) -> None:
    import atlas._filelock as filelock

    fake = _FakeMsvcrt(failures=-1)  # never acquired
    _use_windows_branch(monkeypatch, fake)
    clock = iter(range(0, 10_000, 15))  # each LK_LOCK attempt "takes" 15 s
    monkeypatch.setattr(filelock.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(filelock.time, "sleep", lambda _s: None)
    with pytest.raises(TimeoutError):
        with exclusive_lock(tmp_path / "w.lock"):
            pytest.fail("body must not run")
    assert 3 <= len(fake.calls) <= 6  # ~60 s of 15 s attempts, then give up


def test_c1_windows_unlock_failure_does_not_hide_body_exception(
    tmp_path: Path, monkeypatch
) -> None:
    fake = _FakeMsvcrt(unlock_error=OSError(errno.EBADF, "bad fd"))
    _use_windows_branch(monkeypatch, fake)
    with pytest.raises(RuntimeError, match="boom"):
        with exclusive_lock(tmp_path / "w.lock"):
            raise RuntimeError("boom")


def test_c1_windows_unlock_failure_is_raised_when_body_succeeds(
    tmp_path: Path, monkeypatch
) -> None:
    fake = _FakeMsvcrt(unlock_error=OSError(errno.EBADF, "bad fd"))
    _use_windows_branch(monkeypatch, fake)
    with pytest.raises(OSError) as excinfo:
        with exclusive_lock(tmp_path / "w.lock"):
            pass
    assert excinfo.value.errno == errno.EBADF


_HOLDER = """
import sys, time
from atlas._filelock import exclusive_lock
with exclusive_lock(sys.argv[1]):
    print("locked", flush=True)
    time.sleep(float(sys.argv[2]))
"""


@pytest.mark.skipif(os.name != "nt", reason="real msvcrt contention needs Windows")
def test_c1_windows_two_processes_real_msvcrt(tmp_path: Path) -> None:
    """A second process waits on a lock another process holds, then gets it.

    Uses subprocess, not multiprocessing (some Windows hosts block
    _multiprocessing.pyd under Application Control)."""
    lock_path = tmp_path / "real.lock"
    holder = subprocess.Popen(
        [sys.executable, "-c", _HOLDER, str(lock_path), "1.5"],
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        env={**os.environ, "PYTHONPATH": str(Path(atlas.__file__).resolve().parents[1])},
    )
    try:
        assert holder.stdout is not None
        assert holder.stdout.readline().strip() == "locked"
        t0 = time.monotonic()
        with exclusive_lock(lock_path):
            waited = time.monotonic() - t0
        assert waited >= 0.5, waited  # it really blocked on the other process
    finally:
        holder.communicate(timeout=30)
    assert holder.returncode == 0
