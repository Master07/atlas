"""P5a section 3: a task writes freely only in its own folders; everywhere else asks. Path locks."""
from __future__ import annotations

import threading
import time

import pytest

from atlas.config import Settings
from atlas.safety.policy import decide
from atlas.tasks.locks import PathBusy, held, writing
from atlas.tasks.scope import folders_for, task_settings
from atlas.tasks.store import TaskStore
from atlas.tools import get_tool
from atlas.tools.paths import workspace_args


@pytest.fixture
def world(tmp_path):
    ws = tmp_path / "ws"
    (ws / "notes").mkdir(parents=True)
    (ws / "shared").mkdir()
    settings = Settings(workspace=ws, state_dir=tmp_path / "state")
    store = TaskStore(settings)
    task = store.start(store.propose("T", "g", folders=["shared"]).id)
    own = settings.tasks_dir / task.id
    return settings, task_settings(settings, folders_for(settings, task)), own, ws


def verdict(settings, name, args, home):
    return decide(get_tool(name), workspace_args(name, args, home), settings)[0]


def test_writes_inside_the_task_folders_run_without_asking(world):
    base, ts, own, ws = world
    assert verdict(ts, "fs_write", {"path": "report.md", "content": "x"}, own) == "allow"
    assert verdict(ts, "fs_write", {"path": str(ws / "shared" / "a.txt"), "content": "x"}, own) == "allow"
    assert verdict(ts, "fs_mkdir", {"path": "sub"}, own) == "allow"
    # The same write from a normal chat still asks, as before.
    assert verdict(base, "fs_write", {"path": str(own / "r.md"), "content": "x"}, ws) == "ask"


@pytest.mark.parametrize("name, args", [
    ("fs_write", {"path": "../../notes/n.md", "content": "x"}),
    ("fs_write", {"path": "{ws}/notes/n.md", "content": "x"}),
    ("fs_move", {"src": "report.md", "dst": "{ws}/notes/report.md"}),
    ("fs_delete", {"path": "{ws}/notes"}),
    ("fs_mkdir", {"path": "{ws}/new"}),
    ("shell_run", {"command": "echo x > {ws}/notes/n.md"}),
    ("shell_run", {"command": "cd .. && cd .. && echo x > notes/n.md"}),
    ("shell_run", {"command": "cp report.md {ws}/notes/"}),
])
def test_writes_anywhere_else_ask(world, name, args):
    base, ts, own, ws = world
    filled = {k: v.replace("{ws}", str(ws)) if isinstance(v, str) else v for k, v in args.items()}
    assert verdict(ts, name, filled, own) in ("ask", "deny")
    assert verdict(ts, name, filled, own) != "allow"


def test_the_deny_list_and_protected_files_still_win_inside_a_task(world):
    base, ts, own, ws = world
    assert verdict(ts, "fs_write", {"path": str(ws / "MEMORY.md"), "content": "x"}, own) == "deny"
    ts2 = task_settings(base.model_copy(update={"policy": base.policy.model_copy(
        update={"deny_paths": [own / "secret"]})}), [str(own)])
    assert verdict(ts2, "fs_write", {"path": "secret/x", "content": "x"}, own) == "deny"


def test_reads_follow_the_normal_rules(world):
    base, ts, own, ws = world
    assert verdict(ts, "fs_read", {"path": str(ws / "notes")}, own) == verdict(base, "fs_read", {"path": str(ws / "notes")}, ws)


def test_two_writers_of_one_file_take_turns(tmp_path):
    target = tmp_path / "same.txt"
    order = []

    def slow():
        with writing(target):
            order.append("a-start")
            time.sleep(0.3)
            order.append("a-end")

    t = threading.Thread(target=slow)
    t.start()
    time.sleep(0.05)
    with writing(target):
        order.append("b")
    t.join()
    assert order == ["a-start", "a-end", "b"] and held() == []


def test_a_writer_that_waits_too_long_gets_a_plain_error(tmp_path):
    target = tmp_path / "busy.txt"
    with writing(target):
        result = []
        t = threading.Thread(target=lambda: result.append(_try(target)))
        t.start()
        t.join()
    assert "being written by another task" in result[0]


def _try(target):
    try:
        with writing(target, wait=0.1):
            return "got it"
    except PathBusy as exc:
        return str(exc)


def test_fs_write_never_leaves_a_half_written_file(world):
    from atlas.tools.files import fs_write

    base, ts, own, ws = world
    big = "x" * 2_000_000
    threads = [threading.Thread(target=fs_write, args=(str(own / "f.txt"), big, True)) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert (own / "f.txt").read_text() == big and not list(own.glob(".*atlas-writing"))


def test_fs_write_keeps_permissions_and_writes_through_symlinks(tmp_path):
    import os
    import stat

    from atlas.tools.files import fs_write

    script = tmp_path / "run.sh"
    script.write_text("old")
    os.chmod(script, 0o750)
    fs_write(str(script), "new", True)
    assert script.read_text() == "new"
    assert os.name == "nt" or stat.S_IMODE(script.stat().st_mode) == 0o750
    link = tmp_path / "link.sh"
    link.symlink_to(script)
    fs_write(str(link), "through", True)
    assert link.is_symlink() and script.read_text() == "through"


@pytest.mark.parametrize("auto", [["shell_run", "fs_write", "fs_move"], "full-auto"])
def test_auto_approval_never_lets_a_task_write_outside_its_folders(world, auto):
    base, ts, own, ws = world
    if auto == "full-auto":
        base.policy.mode, base.policy.shell_allowlist = "full-auto", ["echo", "cp", "sh"]
    else:
        base.policy.auto_approve = auto
    scoped = task_settings(base, folders_for(base, TaskStore(base).list()[0]))
    for name, args in [
        ("shell_run", {"command": f"echo x > {ws}/notes/n.md"}),
        ("shell_run", {"command": "cd .. && cd .. && echo x > notes/n.md"}),
        ("fs_write", {"path": f"{ws}/notes/n.md", "content": "x"}),
        ("fs_move", {"src": "a.txt", "dst": f"{ws}/notes/a.txt"}),
    ]:
        assert verdict(scoped, name, args, own) != "allow", (name, args)
    assert verdict(scoped, "fs_write", {"path": "report.md", "content": "x"}, own) == "allow"  # its own folder


def test_the_users_own_auto_folders_dont_widen_a_task(world):
    base, ts, own, ws = world
    base.policy.paths = {str(ws): "auto", str(ws / "notes"): "auto", str(ws / "private"): "deny"}
    scoped = task_settings(base, folders_for(base, TaskStore(base).list()[0]))
    assert verdict(base, "fs_write", {"path": f"{ws}/notes/x.txt", "content": "x"}, ws) == "allow"  # a chat: auto
    assert verdict(scoped, "fs_write", {"path": f"{ws}/notes/x.txt", "content": "x"}, own) == "ask"
    assert verdict(scoped, "fs_write", {"path": f"{ws}/private/x.txt", "content": "x"}, own) == "deny"
    assert verdict(scoped, "fs_write", {"path": "report.md", "content": "x"}, own) == "allow"


def test_a_planted_link_at_the_old_temporary_name_isnt_followed(world):
    from atlas.tools.files import fs_write

    base, ts, own, ws = world
    victim = ws / "notes" / "victim.txt"
    victim.write_text("keep me")
    (own / ".report.md.atlas-writing").symlink_to(victim)
    fs_write(str(own / "report.md"), "new content", True)
    assert victim.read_text() == "keep me" and (own / "report.md").read_text() == "new content"


def test_moving_into_a_folder_locks_the_file_actually_written(world, monkeypatch):
    import atlas.tasks.locks as locks
    from atlas.tools.files import fs_move

    base, ts, own, ws = world
    (own / "a.txt").write_text("x")
    seen = []
    real = locks.writing

    def spy(*paths, **kw):
        seen.extend(str(p) for p in paths)
        return real(*paths, **kw)

    monkeypatch.setattr(locks, "writing", spy)
    fs_move(str(own / "a.txt"), str(ws / "shared"))
    assert str(ws / "shared" / "a.txt") in seen and (ws / "shared" / "a.txt").exists()


def test_a_write_waiting_for_a_lock_is_dropped_when_stopped(world):
    from atlas.tools.files import fs_write
    from atlas.tools.streaming import CallStream, call_stream

    base, ts, own, ws = world
    target = own / "contended.txt"
    stream = CallStream()
    out = []
    with writing(target):
        t = threading.Thread(target=lambda: out.append(_write_in(stream, fs_write, target)))
        t.start()
        time.sleep(0.2)
        stream.stop.set()  # Stop (or a suspension) while it waits for the file
        t.join(2)
    assert out and out[0].startswith("STOPPED") and not target.exists()


def _write_in(stream, fs_write, target):
    from atlas.tools.streaming import call_stream
    with call_stream(stream):
        return fs_write(str(target), "late", True)
