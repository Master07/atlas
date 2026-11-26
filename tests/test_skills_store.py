"""Skill store: atomic save, versioning, history/rollback, enabled state."""

from __future__ import annotations

from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools for name validation)
from atlas.config import Settings
from atlas.skills.model import SkillError, SkillNotFound, build_skill, parse, render
from atlas.skills.store import SkillStore


def _store(tmp_path: Path) -> SkillStore:
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    return SkillStore(settings)


def _skill(body: str = "Do it.", **kw) -> "object":
    args = {"name": "demo", "description": "A demo skill.", "body": body}
    args.update(kw)
    return build_skill(**args)


def test_save_assigns_versions_and_ignores_given_value(tmp_path: Path) -> None:
    store = _store(tmp_path)
    assert store.save(_skill()) == 1
    again = _skill(body="Changed.")
    again.version = 99
    assert store.save(again) == 2
    assert store.load("demo").body == "Changed."
    assert store.load("demo").version == 2


def test_save_writes_skill_file_and_history(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save(_skill())
    store.save(_skill(body="v2"))
    ws = tmp_path / "ws"
    raw = (ws / "skills" / "demo" / "SKILL.md").read_text(encoding="utf-8")
    assert raw
    # The file content round-trips through parse/render...
    current = store.load("demo")
    assert parse(raw) == current
    assert raw == render(current)
    assert current.body == "v2" and current.version == 2
    # ... and the history entry for the current version is identical to it.
    history_raw = (ws / "skills" / ".history" / "demo" / "v2.md").read_text(
        encoding="utf-8"
    )
    assert history_raw == raw
    assert parse(history_raw) == current
    assert store.history("demo") == [1, 2]
    v1 = store.load_version("demo", 1)
    assert v1.body == "Do it." and v1.version == 1
    # Atomic writes leave no temp residue behind.
    assert list((ws / "skills").rglob("*.tmp")) == []


def test_save_writes_history_before_skill_file(tmp_path: Path, monkeypatch) -> None:
    store = _store(tmp_path)
    order: list[str] = []
    real = store._safe_atomic_write

    def spy(path, content) -> None:
        order.append(Path(path).name)
        real(path, content)

    monkeypatch.setattr(store, "_safe_atomic_write", spy)
    store.save(_skill())
    assert order == ["v1.md", "SKILL.md"]


def test_crash_between_writes_leaves_current_version_in_history(
    tmp_path: Path, monkeypatch
) -> None:
    store = _store(tmp_path)
    store.save(_skill(body="v1"))
    calls: list[str] = []
    armed = True
    real = store._safe_atomic_write

    def maybe_crash(path, content) -> None:
        calls.append(Path(path).name)
        if armed and len(calls) == 2:
            raise OSError("crash mid-save")
        real(path, content)

    monkeypatch.setattr(store, "_safe_atomic_write", maybe_crash)
    with pytest.raises(OSError, match="crash mid-save"):
        store.save(_skill(body="v2-attempt"))
    armed = False
    # History-first: the attempted v2 is in history, SKILL.md is still v1...
    assert store.history("demo") == [1, 2]
    assert store.load("demo").body == "v1"
    assert store.load_version("demo", 2).body == "v2-attempt"
    # ... and the next save keeps SKILL.md equal to its history entry.
    store.save(_skill(body="v2-retry"))
    assert store.load("demo").version == 3
    assert store.load("demo").body == store.load_version("demo", 3).body


def test_save_is_utf8_and_exact(tmp_path: Path) -> None:
    store = _store(tmp_path)
    skill = _skill(body="héllo → wörld ✓")
    store.save(skill)
    raw = (tmp_path / "ws" / "skills" / "demo" / "SKILL.md").read_bytes()
    assert raw.decode("utf-8") == render(store.load("demo"))


def test_history_unknown_skill_is_empty(tmp_path: Path) -> None:
    assert _store(tmp_path).history("missing") == []


def test_load_missing_raises_not_found(tmp_path: Path) -> None:
    with pytest.raises(SkillNotFound):
        _store(tmp_path).load("missing")
    with pytest.raises(SkillNotFound):
        _store(tmp_path).load_version("missing", 1)
    with pytest.raises(SkillNotFound):
        _store(tmp_path).load("Bad Name!")


def test_rollback_creates_v3_equal_to_v1(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save(_skill(body="first"))
    store.save(_skill(body="second"))
    assert store.rollback("demo", 1) == 3
    assert store.history("demo") == [1, 2, 3]
    v3 = store.load("demo")
    v1 = store.load_version("demo", 1)
    assert v3.version == 3
    assert v3.body == v1.body == "first"


def test_rollback_unknown_version_raises(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save(_skill())
    with pytest.raises(SkillNotFound):
        store.rollback("demo", 9)


def test_enabled_defaults_true_and_toggle_is_versionless(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save(_skill())
    assert store.is_enabled("demo") is True
    assert store.is_enabled("never-saved") is True
    store.set_enabled("demo", False)
    assert store.is_enabled("demo") is False
    assert store.load("demo").version == 1
    assert store.history("demo") == [1]
    store.set_enabled("demo", True)
    assert store.is_enabled("demo") is True


def test_enabled_state_survives_reload(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save(_skill())
    store.set_enabled("demo", False)
    assert _store(tmp_path).is_enabled("demo") is False


def test_malformed_file_is_skipped_and_reported(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save(_skill())
    bad_dir = tmp_path / "ws" / "skills" / "broken"
    bad_dir.mkdir(parents=True)
    (bad_dir / "SKILL.md").write_text("this is not frontmatter\n", encoding="utf-8")
    summaries = {s.name: s for s in store.list_skills()}
    assert summaries["demo"].error is None
    assert summaries["broken"].error is not None
    assert summaries["broken"].version is None
    assert summaries["broken"].available is False
    with pytest.raises(SkillError):
        store.load("broken")


def test_name_folder_mismatch_is_malformed(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save(_skill())
    other = build_skill("other", "Other.", "body")
    path = tmp_path / "ws" / "skills" / "demo" / "SKILL.md"
    path.write_text(render(other), encoding="utf-8")
    (summary,) = [s for s in store.list_skills() if s.name == "demo"]
    assert summary.error is not None
    with pytest.raises(SkillError, match="different skill"):
        store.load("demo")


def test_save_rejects_trigger_conflict(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save(build_skill("aaa", "A.", "a", triggers=["Standup"]))
    with pytest.raises(SkillError, match="already claimed by skill 'aaa'"):
        store.save(build_skill("bbb", "B.", "b", triggers=[" standup "]))
    # Updating the same skill keeps its own trigger.
    store.save(build_skill("aaa", "A2.", "a2", triggers=["standup"]))
    assert store.load("aaa").version == 2


def test_match_trigger_exact_case_insensitive_trimmed(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save(build_skill("aaa", "A.", "a", triggers=["standup"]))
    assert store.match_trigger("standup") == "aaa"
    assert store.match_trigger("  StandUp ") == "aaa"
    assert store.match_trigger("standup now") is None
    assert store.match_trigger("") is None


def test_match_trigger_skips_disabled(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save(build_skill("aaa", "A.", "a", triggers=["standup"]))
    store.set_enabled("aaa", False)
    assert store.match_trigger("standup") is None


def test_list_skills_reports_availability_and_triggers(tmp_path: Path) -> None:
    import atlas.platform.base as platbase

    store = _store(tmp_path)
    store.save(build_skill("aaa", "A.", "a", triggers=["go"]))
    (summary,) = store.list_skills()
    assert summary.triggers == ["go"]
    assert summary.description == "A."
    assert summary.available is True
    other = "win32" if platbase.effective_platform() != "win32" else "darwin"
    store.save(build_skill("ooo", "O.", "o", platforms=[other]))
    by_name = {s.name: s for s in store.list_skills()}
    assert by_name["ooo"].available is False
    assert "not available on" in by_name["ooo"].reason


def test_next_version(tmp_path: Path) -> None:
    store = _store(tmp_path)
    assert store.next_version("demo") == 1
    store.save(_skill())
    assert store.next_version("demo") == 2


def test_history_paths_reject_traversal_names(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save(_skill())
    for bad in ("../demo", "..", "a/b", "", "Demo!"):
        with pytest.raises(SkillNotFound):
            store.history(bad)
        with pytest.raises(SkillNotFound):
            store.load_version(bad, 1)


@pytest.mark.parametrize('enabled', [True, False])
def test_missing_skill_toggle_does_not_create_state(tmp_path, enabled):
    store = _store(tmp_path)
    with pytest.raises(SkillNotFound):
        store.set_enabled('well-formed-missing', enabled)
    assert not store.state_path.exists()
    assert not store.state_path.with_suffix('.lock').exists()
