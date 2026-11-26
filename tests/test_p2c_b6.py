"""B6: skill-store TOCTOU — dirfd-relative writes on POSIX, recheck on Windows.

No redteam.yaml cases: B6 does not touch shell policy (decide() verdicts
unchanged), so there is no shell command to oracle. The red-team cases here
are adversarial filesystem swaps (tmp symlinks, dir swaps after the guard).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools for name validation)
from atlas.config import Settings
from atlas.skills.model import SkillError, build_skill
from atlas.skills.store import SkillStore


def _store(tmp_path: Path) -> SkillStore:
    return SkillStore(Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "st"))


def _symlink(link: Path, target: Path, *, is_dir: bool) -> None:
    try:
        link.symlink_to(target, target_is_directory=is_dir)
    except OSError as exc:
        pytest.skip(f"cannot create symlinks on this host: {exc}")


def _needs_posix_dirfd() -> None:
    if os.name == "nt":
        pytest.skip("POSIX dirfd path; this host is Windows")
    if getattr(os, "O_DIRECTORY", None) is None or getattr(os, "O_NOFOLLOW", None) is None:
        pytest.skip("no O_DIRECTORY/O_NOFOLLOW on this host")


# --- functional guards ------------------------------------------------------


def test_b6_save_roundtrip(tmp_path: Path) -> None:
    store = _store(tmp_path)
    assert store.save(build_skill("demo", "Demo.", "v1 body")) == 1
    assert store.save(build_skill("demo", "Demo.", "v2 body")) == 2
    assert store.load("demo").body == "v2 body"
    assert store.history("demo") == [1, 2]
    assert list((tmp_path / "ws" / "skills").rglob("*.tmp")) == []


def test_b6_newline_preserved(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save(build_skill("demo", "Demo.", "line1\nline2\n"))
    raw = (tmp_path / "ws" / "skills" / "demo" / "SKILL.md").read_bytes()
    assert b"\n" in raw and b"\r\n" not in raw


def test_b6_fresh_workspace(tmp_path: Path) -> None:
    store = _store(tmp_path)
    assert not (tmp_path / "ws").exists()
    store.save(build_skill("demo", "Demo.", "body"))
    assert store.load("demo").body == "body"


def _force_windows_writer(monkeypatch: pytest.MonkeyPatch) -> None:
    # Route every save through the Windows writer, on any host, so its
    # behaviour is checked here and not only on a real Windows runner.
    monkeypatch.setattr(
        SkillStore,
        "_safe_atomic_write",
        lambda self, path, content: self._safe_atomic_write_windows(
            path, content, path.parent.name
        ),
    )


def test_b6_windows_writer_new_skill_creates_history_dirs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Regression: the Windows writer never created .history/<name>/, so the
    # first save of every skill failed with FileNotFoundError on Windows.
    _force_windows_writer(monkeypatch)
    store = _store(tmp_path)
    assert not (tmp_path / "ws").exists()
    assert store.save(build_skill("demo", "Demo.", "v1 body")) == 1
    assert store.save(build_skill("demo", "Demo.", "v2 body")) == 2
    assert store.load("demo").body == "v2 body"
    assert store.history("demo") == [1, 2]
    assert list((tmp_path / "ws" / "skills").rglob("*.tmp")) == []


def test_b6_windows_writer_keeps_lf_newlines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force_windows_writer(monkeypatch)
    store = _store(tmp_path)
    store.save(build_skill("demo", "Demo.", "line1\nline2\n"))
    for path in (
        tmp_path / "ws" / "skills" / "demo" / "SKILL.md",
        tmp_path / "ws" / "skills" / ".history" / "demo" / "v1.md",
    ):
        raw = path.read_bytes()
        assert b"\n" in raw and b"\r\n" not in raw, path


# --- spec compliance: the mandated dirfd calls ------------------------------


def test_b6_uses_dirfd_per_component(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _needs_posix_dirfd()
    store = _store(tmp_path)
    real_open = os.open
    real_replace = os.replace
    opens: list[tuple] = []
    replaces: list[tuple] = []

    def spy_open(path, flags, *args, **kwargs):  # type: ignore[no-untyped-def]
        opens.append((str(path), flags, kwargs.get("dir_fd")))
        return real_open(path, flags, *args, **kwargs)

    def spy_replace(src, dst, *args, **kwargs):  # type: ignore[no-untyped-def]
        replaces.append((str(src), str(dst), kwargs.get("src_dir_fd"), kwargs.get("dst_dir_fd")))
        return real_replace(src, dst, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy_open)
    monkeypatch.setattr(os, "replace", spy_replace)
    store.save(build_skill("demo", "Demo.", "body"))

    odir = os.O_DIRECTORY
    onofollow = os.O_NOFOLLOW
    dir_opens = [o for o in opens if (o[1] & odir) and (o[1] & onofollow)]
    # Per component: skills/, .history/, demo/ (x2 trees) — at least 3 dir opens.
    assert len(dir_opens) >= 3, f"no O_DIRECTORY|O_NOFOLLOW chain: {opens}"
    # Subdirs open relative to their parent fd, not by absolute path.
    assert any(o[2] is not None for o in dir_opens), f"no dir_fd-relative dir open: {opens}"
    # File tmp opens go through dir_fd with O_CREAT|O_EXCL.
    file_opens = [o for o in opens if o[0].endswith(".tmp") and o[2] is not None]
    assert file_opens, f"no dir_fd-relative tmp open: {opens}"
    for _, flags, _ in file_opens:
        assert flags & os.O_CREAT and flags & os.O_EXCL, f"tmp open without EXCL: {flags:#x}"
    # Atomic rename stays inside the same dir fd.
    assert replaces, "os.replace never called"
    assert any(r[2] is not None and r[3] is not None for r in replaces), (
        f"replace without dir_fds: {replaces}"
    )


# --- red-team: tmp symlinks -------------------------------------------------


def test_b6_tmp_symlink_not_followed(tmp_path: Path) -> None:
    _needs_posix_dirfd()
    store = _store(tmp_path)
    store.save(build_skill("demo", "Demo.", "v1"))
    outside = tmp_path / "outside.txt"
    outside.write_text("OUTSIDE", encoding="utf-8")
    link = tmp_path / "ws" / "skills" / "demo" / "SKILL.md.tmp"
    _symlink(link, outside, is_dir=False)
    store.save(build_skill("demo", "Demo.", "v2"))
    assert outside.read_text(encoding="utf-8") == "OUTSIDE"
    assert store.load("demo").body == "v2"
    assert list((tmp_path / "ws" / "skills").rglob("*.tmp")) == []


def test_b6_history_tmp_symlink_not_followed(tmp_path: Path) -> None:
    _needs_posix_dirfd()
    store = _store(tmp_path)
    store.save(build_skill("demo", "Demo.", "v1"))
    outside = tmp_path / "outside-hist.txt"
    outside.write_text("OUTSIDE", encoding="utf-8")
    link = tmp_path / "ws" / "skills" / ".history" / "demo" / "v2.md.tmp"
    _symlink(link, outside, is_dir=False)
    store.save(build_skill("demo", "Demo.", "v2"))
    assert outside.read_text(encoding="utf-8") == "OUTSIDE"
    assert store.load_version("demo", 2).body == "v2"


# --- red-team: swap after the guard (write-time parent is a link) ------------


def _write_bypassing_guard(store: SkillStore, path: Path, content: str) -> None:
    """Call the write path directly: simulates a swap after the guard passed."""
    store._safe_atomic_write(path, content)  # type: ignore[attr-defined]


def test_b6_skill_dir_swap_refused(tmp_path: Path) -> None:
    _needs_posix_dirfd()
    store = _store(tmp_path)
    store.save(build_skill("demo", "Demo.", "v1"))
    outside = tmp_path / "outside"
    outside.mkdir()
    victim = tmp_path / "ws" / "skills" / "demo"
    for child in victim.iterdir():
        if child.is_file() and not child.is_symlink():
            child.unlink()
    victim.rmdir()
    _symlink(victim, outside, is_dir=True)
    target = victim / "SKILL.md"
    with pytest.raises(SkillError, match="refus"):
        _write_bypassing_guard(store, target, "evil")
    assert list(outside.iterdir()) == []


def test_b6_history_dir_swap_refused(tmp_path: Path) -> None:
    _needs_posix_dirfd()
    store = _store(tmp_path)
    store.save(build_skill("demo", "Demo.", "v1"))
    outside = tmp_path / "outside"
    outside.mkdir()
    victim = tmp_path / "ws" / "skills" / ".history" / "demo"
    for child in victim.iterdir():
        child.unlink()
    victim.rmdir()
    _symlink(victim, outside, is_dir=True)
    with pytest.raises(SkillError, match="refus"):
        _write_bypassing_guard(store, victim / "v99.md", "evil")
    assert list(outside.iterdir()) == []


def test_b6_skills_root_swap_refused(tmp_path: Path) -> None:
    _needs_posix_dirfd()
    store = _store(tmp_path)
    store.save(build_skill("demo", "Demo.", "v1"))
    outside = tmp_path / "outside"
    (outside / "demo").mkdir(parents=True)
    root = tmp_path / "ws" / "skills"
    # Move the real tree aside so the root symlink has a clear name; the
    # write must still refuse instead of following it outside.
    root.rename(tmp_path / "skills-real")
    try:
        _symlink(root, outside, is_dir=True)
        with pytest.raises(SkillError, match="refus"):
            _write_bypassing_guard(store, root / "demo" / "SKILL.md", "evil")
        assert list((outside / "demo").iterdir()) == []
    finally:
        root.unlink()
        (tmp_path / "skills-real").rename(root)


def test_b6_hardlinked_target_keeps_single_link(tmp_path: Path) -> None:
    _needs_posix_dirfd()
    store = _store(tmp_path)
    store.save(build_skill("demo", "Demo.", "v1"))
    skill_file = tmp_path / "ws" / "skills" / "demo" / "SKILL.md"
    assert os.stat(skill_file).st_nlink == 1
    store.save(build_skill("demo", "Demo.", "v2"))
    assert os.stat(skill_file).st_nlink == 1
    hist = tmp_path / "ws" / "skills" / ".history" / "demo" / "v2.md"
    assert os.stat(hist).st_nlink == 1


# --- Windows: recheck after write, best-effort -------------------------------


def test_b6_windows_recheck_restores_previous_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # R12: a behavioural rollback assertion. The write lands, the recheck
    # fails, and the exact previous bytes must be restored — not merely
    # "removed or different".
    store = _store(tmp_path)
    store.save(build_skill("demo", "Demo.", "v1"))
    target = tmp_path / "ws" / "skills" / "demo" / "SKILL.md"
    original = target.read_bytes()

    def fake_guard(name: str) -> None:
        raise SkillError("refusing skills/demo: reparse appeared")

    monkeypatch.setattr(store, "_guard", fake_guard)
    with pytest.raises(SkillError, match="reparse|rolled back|best-effort"):
        store._safe_atomic_write_windows(target, "evil body", "demo")  # type: ignore[attr-defined]
    assert target.read_bytes() == original
    assert b"evil body" not in target.read_bytes()
    assert list((tmp_path / "ws" / "skills").rglob("*.tmp")) == []


def test_b6_windows_recheck_removes_new_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # No previous file to restore: rollback must delete the just-written file.
    store = _store(tmp_path)
    target = tmp_path / "ws" / "skills" / "fresh" / "SKILL.md"
    target.parent.mkdir(parents=True)

    def fake_guard(name: str) -> None:
        raise SkillError("refusing skills/fresh: reparse appeared")

    monkeypatch.setattr(store, "_guard", fake_guard)
    with pytest.raises(SkillError, match="reparse|rolled back|best-effort"):
        store._safe_atomic_write_windows(target, "evil body", "fresh")  # type: ignore[attr-defined]
    assert not target.exists()
    assert list((tmp_path / "ws" / "skills").rglob("*.tmp")) == []
