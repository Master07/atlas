"""P2c.1: per-decide normaliser counters, so the Windows timing is explainable."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.config import Settings
from atlas.safety.policy import (
    _decide_inner,
    _safe_norm,
    decide,
    decide_stats,
)
from atlas.tools import get_tool

ZERO = {"norm": 0, "hits": 0, "fs": 0, "fs_ms": 0.0}


@pytest.fixture
def dws(tmp_path: Path) -> Settings:
    ws = (tmp_path / "ws").resolve()
    (ws / "notes0").mkdir(parents=True)
    (ws / "MEMORY.md").write_text("m", encoding="utf-8")
    return Settings(workspace=ws, state_dir=tmp_path / "st")


def _configure(settings: Settings) -> Settings:
    settings.policy.mode = "full-auto"
    settings.policy.shell_allowlist = ["echo", "cd", "cat", "git", "ls"]
    return settings


def _args(settings: Settings, command: str) -> dict:
    return {"command": command, "cwd": str(settings.workspace)}


def test_counters_are_zero_outside_decide() -> None:
    assert decide_stats() == ZERO
    # A normaliser call outside decide() must not be counted anywhere.
    _safe_norm("anything")
    assert decide_stats() == ZERO


def test_decide_populates_counters(dws: Settings, monkeypatch) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    settings = _configure(dws)
    home = dws.workspace.parent / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / "config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / "state"))
    settings.policy.include_cwd = False
    stats = {}
    decide(get_tool("shell_run"), _args(dws, "echo hi"), settings, stats=stats)
    # The default deny pack is built from paths that exist on the host, so
    # the exact counts are host-specific: pin them on a macOS host (where
    # they were measured) and check the relationships everywhere.
    assert stats["norm"] > 0
    assert 0 <= stats["hits"] < stats["norm"]
    assert stats["fs"] > 0
    assert stats["fs_ms"] >= 0.0
    if sys.platform == "darwin":
        # +1 workspace/memory daily notes (A4 §8.3).
        # +4 E2a unified approval store (approvals.db and -wal/-shm/-journal).
        # +6 L2 offboarding (records_root + install.json, file-record.jsonl,
        # key-names.json, startup-record.jsonl, offboarding-pointer.json).
        # Earlier pins: +1 memory-never.json; +2 tasks.db and blocked-actions;
        # audit log + backup; +1 browser folder (P4e); +1 HEARTBEAT.md; +1 L1.
        assert stats["norm"] == 62
        assert stats["hits"] == 3
        assert stats["fs"] == 76


@pytest.mark.parametrize(
    "command",
    [
        "echo hi",
        "cd notes0 && echo x > out.txt",
        "echo x > MEMORY.md",
        "git diff HEAD~1",
    ],
)
def test_verdicts_identical_with_and_without_the_cache(dws: Settings, command: str) -> None:
    settings = _configure(dws)
    cached = decide(get_tool("shell_run"), _args(dws, command), settings)
    # `_decide_inner` runs without a decide() frame: same verdict expected.
    uncached = _decide_inner(get_tool("shell_run"), _args(dws, command), settings)
    assert cached == uncached


def test_decide_5k_reports_normaliser_counters() -> None:
    from atlas.fieldtest.core import Ctx
    from atlas.fieldtest.packs import perf as perf_pack
    from atlas.fieldtest.sandbox import Sandbox

    box = Sandbox()
    try:
        with box:
            outcome = perf_pack._decide_5k(Ctx(box))
    finally:
        box.cleanup()
    text = outcome.actual + " " + outcome.reason
    assert "norm=" in text, text
    assert "hits=" in text, text
    assert "fs=" in text, text
    assert "fs_ms=" in text, text


def test_fs_counter_counts_failures_and_resets() -> None:
    from atlas.platform.base import _NORMALIZER_STATS, _normalizer_fs

    stats = dict(ZERO)
    token = _NORMALIZER_STATS.set(stats)
    try:
        def fail():
            raise OSError("missing")
        with pytest.raises(OSError):
            _normalizer_fs(fail)
        assert stats["fs"] == 1
        assert stats["fs_ms"] >= 0
    finally:
        _NORMALIZER_STATS.reset(token)
    assert _NORMALIZER_STATS.get() is None
    assert decide_stats() == ZERO


def test_active_counters_and_memo_hits(dws: Settings, monkeypatch) -> None:
    import atlas.safety.policy as policy

    def inner(*args):
        assert decide_stats() == ZERO
        _safe_norm("repeated")
        _safe_norm("repeated")
        assert decide_stats()["norm"] == 2
        assert decide_stats()["hits"] == 1
        return "allow", "test"

    monkeypatch.setattr(policy, "_decide_inner", inner)
    stats = {}
    decide(get_tool("shell_run"), {}, dws, stats=stats)
    assert stats["norm"] == 2 and stats["hits"] == 1
    assert decide_stats() == ZERO


def test_decide_frames_are_thread_local(dws, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    import atlas.safety.policy as policy

    barrier = Barrier(2)
    count = 200

    def inner(*args):
        for i in range(count):
            barrier.wait(timeout=10)
            _safe_norm(f"thread-path-{i}")
            barrier.wait(timeout=10)
        return "allow", "test"

    def run():
        stats = {}
        decide(get_tool("shell_run"), {}, _configure(dws), stats=stats)
        return stats

    monkeypatch.setattr(policy, "_decide_inner", inner)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: run(), range(2)))
    assert [s["norm"] for s in results] == [count, count]
    assert [s["hits"] for s in results] == [0, 0]
    assert decide_stats() == ZERO


@pytest.mark.parametrize("command", [None, "cd -P notes0 && echo hi", "cat notes*"])
def test_fs_counter_matches_path_calls(dws, monkeypatch, command):
    from collections import Counter
    from atlas.fieldtest.packs.perf import _long_command

    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    home = dws.workspace.parent / "home"
    legacy = home / "Library" / "Application Support" / "atlas"
    legacy.mkdir(parents=True)
    (legacy / "config.toml").write_text("")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / "config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / "state"))
    calls = Counter()
    # Count explicit operations, not stat calls made internally by pathlib.
    for name in ("resolve", "exists", "is_dir", "is_file", "iterdir"):
        original = getattr(Path, name)

        def spy(self, *args, _name=name, _original=original, **kwargs):
            calls[_name] += 1
            return _original(self, *args, **kwargs)

        monkeypatch.setattr(Path, name, spy)
    import glob
    original_glob = glob.glob

    def spy_glob(*args, **kwargs):
        calls["glob"] += 1
        return original_glob(*args, **kwargs)

    monkeypatch.setattr(glob, "glob", spy_glob)
    stats = {}
    decide(get_tool("shell_run"), _args(dws, command or _long_command()),
           _configure(dws), stats=stats)
    assert all(calls[name] > 0 for name in ("resolve", "exists", "is_dir"))
    assert stats["fs"] == sum(calls.values()), dict(calls)
