"""P5a section 1: task records, limits and folders."""
from __future__ import annotations

import pytest

from atlas.config import Settings
from atlas.tasks.store import TaskError, TaskStore, check_folders, check_limits, own_folder


@pytest.fixture
def settings(tmp_path):
    ws = tmp_path / "ws"
    (ws / "skills").mkdir(parents=True)
    (ws / "notes").mkdir()
    return Settings(workspace=ws, state_dir=tmp_path / "state")


def test_a_proposal_is_inert_until_the_user_starts_it(settings):
    store = TaskStore(settings)
    task = store.propose("Tidy Downloads", "Sort my Downloads folder by type")
    assert task.state == "proposed" and task.limits == {"minutes": 30.0, "steps": 60, "spend_usd": 1.0}
    assert not own_folder(settings, task.id).exists()
    started = store.start(task.id, limits={"minutes": 10, "steps": 20})
    assert started.state == "queued" and started.limits == {"minutes": 10, "steps": 20, "spend_usd": 1.0}
    assert own_folder(settings, task.id).is_dir()
    with pytest.raises(TaskError):
        store.start(task.id)  # only once


@pytest.mark.parametrize("limits, words", [
    ({"minutes": 0}, "between 1 and"), ({"minutes": 9999}, "between 1 and"),
    ({"steps": 0}, "whole number"), ({"steps": 2.5}, "whole number"), ({"steps": 501}, "whole number"),
    ({"spend_usd": -1}, "spending cap"), ({"spend_usd": 51}, "spending cap"),
    ({"steps": "many"}, "must be a number"), ({"steps": True}, "must be a number"), ({"forever": 1}, "unknown limit"),
])
def test_limits_stay_within_bounds_whoever_sets_them(settings, limits, words):
    with pytest.raises(TaskError, match=words):
        check_limits(settings, limits)


def test_extra_folders_must_be_usable_and_never_protected_or_denied(settings, tmp_path):
    assert check_folders(settings, ["notes"]) == [str((settings.workspace / "notes").resolve())]
    with pytest.raises(TaskError, match="outside the folders"):
        check_folders(settings, [str(tmp_path / "elsewhere")])
    with pytest.raises(TaskError, match="protected"):
        check_folders(settings, ["skills"])
    with pytest.raises(TaskError, match="protected"):
        check_folders(settings, ["."])  # the workspace holds MEMORY.md, skills/ and the persona files
    (settings.workspace / "private").mkdir()
    settings.policy.deny_paths = [settings.workspace / "private"]
    with pytest.raises(TaskError, match="deny list"):
        check_folders(settings, ["private"])
    with pytest.raises(TaskError, match="deny list"):
        check_folders(settings, ["."])  # holds a denied folder


def test_titles_and_goals_are_checked(settings):
    store = TaskStore(settings)
    with pytest.raises(TaskError, match="title"):
        store.propose("  ", "goal")
    with pytest.raises(TaskError, match="too long"):
        store.propose("x" * 81, "goal")
    assert store.propose("  Two   words ", "goal").title == "Two words"


def test_a_restart_stops_running_and_waiting_tasks_and_they_can_be_resumed(settings):
    store = TaskStore(settings)
    a, b, c = (store.start(store.propose(f"T{i}", "g").id) for i in range(3))
    store.update(a.id, state="running")
    store.update(b.id, state="waiting")
    changed = {t.id for t in TaskStore(settings).recover_after_restart()}
    assert changed == {a.id, b.id}
    assert store.get(a.id).reason == "Stopped by restart" and store.get(c.id).state == "queued"
    assert store.resume(a.id).state == "queued"


def test_discard_and_clear_only_where_they_make_sense(settings):
    store = TaskStore(settings)
    t = store.propose("T", "g")
    assert store.discard(t.id).state == "discarded" and t.id not in {x.id for x in store.list()}
    u = store.start(store.propose("U", "g").id)
    with pytest.raises(TaskError):
        store.clear(u.id)
    store.update(u.id, state="done")
    store.clear(u.id)
    assert u.id not in {x.id for x in store.list()}


def test_an_extra_folder_must_already_exist(settings):
    with pytest.raises(TaskError, match="isn't an existing folder"):
        check_folders(settings, ["workspace"])  # what a model wrote for "the workspace": ws/workspace
    (settings.workspace / "report.txt").write_text("x")
    with pytest.raises(TaskError, match="isn't an existing folder"):
        check_folders(settings, ["report.txt"])
