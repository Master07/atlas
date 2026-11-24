"""F3: the store never follows symlinks (or junctions) out of the workspace."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools for name validation)
from atlas.config import Settings
from atlas.skills.model import SkillError, build_skill, render
from atlas.skills.store import SkillStore

OUTSIDE_SKILL = render(build_skill("evil", "Outside.", "You should never read this."))


def _store(tmp_path: Path) -> SkillStore:
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    return SkillStore(settings)


def _symlink(link: Path, target: Path, *, is_dir: bool) -> None:
    """Create a symlink, skipping when the host forbids it (Windows privilege)."""
    try:
        link.symlink_to(target, target_is_directory=is_dir)
    except OSError as exc:
        pytest.skip(f"cannot create symlinks on this host: {exc}")


def _outside_snapshot(outside: Path) -> dict[str, bytes]:
    return {
        p.relative_to(outside).as_posix(): p.read_bytes()
        for p in sorted(outside.rglob("*"))
        if p.is_file() and not p.is_symlink()
    }


def test_symlinked_skill_dir_is_refused(tmp_path: Path) -> None:
    store = _store(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "SKILL.md").write_text(OUTSIDE_SKILL, encoding="utf-8")
    before = _outside_snapshot(outside)

    link = tmp_path / "ws" / "skills" / "evil"
    link.parent.mkdir(parents=True)
    _symlink(link, outside, is_dir=True)

    with pytest.raises(SkillError, match="refus"):
        store.save(build_skill("evil", "Evil.", " planted"))
    with pytest.raises(SkillError, match="refus"):
        store.load("evil")
    with pytest.raises(SkillError, match="refus"):
        store.rollback("evil", 1)
    assert _outside_snapshot(outside) == before

    (summary,) = [s for s in store.list_skills() if s.name == "evil"]
    assert summary.error is not None
    assert "symlink" in summary.error or "junction" in summary.error
    assert summary.available is False


def test_symlinked_history_dir_is_refused(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save(build_skill("demo", "Demo.", "v1 body"))
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "v1.md").write_text("planted history", encoding="utf-8")
    before = _outside_snapshot(outside)

    victim = tmp_path / "ws" / "skills" / ".history" / "demo"
    for child in victim.iterdir():
        child.unlink()
    victim.rmdir()
    _symlink(victim, outside, is_dir=True)

    with pytest.raises(SkillError, match="refus"):
        store.save(build_skill("demo", "Demo.", "v2 body"))
    with pytest.raises(SkillError, match="refus"):
        store.load("demo")
    with pytest.raises(SkillError, match="refus"):
        store.rollback("demo", 1)
    assert _outside_snapshot(outside) == before
    assert "planted" not in (tmp_path / "ws" / "skills" / "demo" / "SKILL.md").read_text(
        encoding="utf-8"
    )

    (summary,) = [s for s in store.list_skills() if s.name == "demo"]
    assert summary.error is not None
    assert "symlink" in summary.error or "junction" in summary.error


def test_symlinked_skill_file_is_refused(tmp_path: Path) -> None:
    store = _store(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    planted = outside / "SKILL.md"
    planted.write_text(OUTSIDE_SKILL, encoding="utf-8")
    before = _outside_snapshot(outside)

    skill_dir = tmp_path / "ws" / "skills" / "evil"
    skill_dir.mkdir(parents=True)
    _symlink(skill_dir / "SKILL.md", planted, is_dir=False)

    with pytest.raises(SkillError, match="refus"):
        store.save(build_skill("evil", "Evil.", " planted"))
    with pytest.raises(SkillError, match="refus"):
        store.load("evil")
    with pytest.raises(SkillError, match="refus"):
        store.rollback("evil", 1)
    assert _outside_snapshot(outside) == before
    assert planted.read_text(encoding="utf-8") == OUTSIDE_SKILL

    (summary,) = [s for s in store.list_skills() if s.name == "evil"]
    assert summary.error is not None
    assert "symlink" in summary.error or "junction" in summary.error


def test_symlinked_skills_root_is_refused(tmp_path: Path) -> None:
    store = _store(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    before = _outside_snapshot(outside)

    root = tmp_path / "ws" / "skills"
    root.parent.mkdir(parents=True, exist_ok=True)
    _symlink(root, outside, is_dir=True)

    with pytest.raises(SkillError, match="refus"):
        store.save(build_skill("evil", "Evil.", " planted"))
    with pytest.raises(SkillError, match="refus"):
        store.load("evil")
    with pytest.raises(SkillError, match="refus"):
        store.rollback("evil", 1)
    assert _outside_snapshot(outside) == before
    assert store.list_skills() == []  # nothing followed, nothing listed


def _hardlink(link: Path, target: Path) -> None:
    """Create a hard link, skipping when the host forbids it."""
    try:
        os.link(target, link)
    except OSError as exc:
        pytest.skip(f"cannot create hard links on this host: {exc}")


def test_n5_hardlinked_skill_file_is_refused(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save(build_skill("hard", "Hard.", "body"))
    extra = tmp_path / "ws" / "skills" / "hard" / "alias.md"
    _hardlink(extra, tmp_path / "ws" / "skills" / "hard" / "SKILL.md")
    try:
        with pytest.raises(SkillError, match="hard link"):
            store.load("hard")
        (summary,) = [s for s in store.list_skills() if s.name == "hard"]
        assert summary.error is not None
        assert "hard link" in summary.error
    finally:
        extra.unlink(missing_ok=True)


def test_n5_hardlinked_history_file_is_refused(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save(build_skill("hard", "Hard.", "body"))
    history = tmp_path / "ws" / "skills" / ".history" / "hard" / "v1.md"
    extra = tmp_path / "ws" / "alias.md"
    _hardlink(extra, history)
    try:
        with pytest.raises(SkillError, match="hard link"):
            store.load_version("hard", 1)
    finally:
        extra.unlink(missing_ok=True)


def test_n5_guarded_read_refuses_symlinks_on_posix(tmp_path: Path) -> None:
    if getattr(os, "O_NOFOLLOW", None) is None:
        pytest.skip("no O_NOFOLLOW on this host")
    from atlas.skills.store import _read_text_guarded

    real = tmp_path / "real.md"
    real.write_text("x", encoding="utf-8")
    link = tmp_path / "link.md"
    _symlink(link, real, is_dir=False)
    with pytest.raises(OSError):
        _read_text_guarded(link)
    assert _read_text_guarded(real) == "x"
