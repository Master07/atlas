"""atlas.speech.inbox: the private folder, always deleted, and the start-up sweep (rule 5)."""
from __future__ import annotations

import os
import stat
import sys
import time
from pathlib import Path

import pytest

from atlas.speech import inbox

posix = pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits; Windows uses ACLs (§3.4)")


def test_a_new_folder_is_named_for_the_sweep_and_deleted(tmp_path):
    folder = inbox.make_folder(tmp_path)
    try:
        assert folder.parent == tmp_path
        assert folder.name.startswith(inbox.PREFIX)
    finally:
        inbox.discard(folder)
    assert not folder.exists()


@posix
def test_a_new_folder_is_owner_only(tmp_path):
    # §3.4: permission bits are a POSIX check; Windows uses ACLs, so this part is skipped there.
    folder = inbox.make_folder(tmp_path)
    try:
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    finally:
        inbox.discard(folder)


@posix
def test_the_recording_is_owner_only_and_created_exclusively(tmp_path):
    folder = inbox.make_folder(tmp_path)
    try:
        path = inbox.write_recording(folder, b"audio-bytes")
        assert path.read_bytes() == b"audio-bytes"
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        # rule 5: an existing file there is never followed or reused.
        with pytest.raises(FileExistsError):
            inbox.write_recording(folder, b"second")
        assert path.read_bytes() == b"audio-bytes"
        # A link already there is refused too, and never followed.
        victim = tmp_path / "victim.txt"
        victim.write_text("keep", encoding="utf-8")
        os.unlink(path)
        os.symlink(victim, path)
        with pytest.raises(FileExistsError):
            inbox.write_recording(folder, b"third")
        assert victim.read_text(encoding="utf-8") == "keep"
    finally:
        inbox.discard(folder)


def test_discard_is_safe_twice_and_when_gone(tmp_path):
    folder = inbox.make_folder(tmp_path)
    inbox.write_recording(folder, b"x")
    inbox.discard(folder)
    assert not folder.exists()
    inbox.discard(folder)  # again
    inbox.discard(None)    # and nothing


def _older(path: Path, seconds: float, now: float | None = None) -> None:
    stamp = (time.time() if now is None else now) - seconds
    os.utime(path, (stamp, stamp))


def test_the_start_up_sweep_removes_only_stale_recordings(tmp_path):
    # The parts that work on every system: old folders gone, young ones and foreign names kept.
    now = time.time()
    old = inbox.make_folder(tmp_path)
    inbox.write_recording(old, b"stale")
    _older(old, 2 * 3600, now)

    young = inbox.make_folder(tmp_path)
    inbox.write_recording(young, b"fresh")

    foreign = tmp_path / "not-atlas-voice"
    foreign.mkdir()
    _older(foreign, 4 * 3600, now)
    stray = tmp_path / (inbox.PREFIX + "file")
    stray.write_text("x", encoding="utf-8")
    _older(stray, 4 * 3600, now)

    removed = inbox.sweep(tmp_path, now=now)

    assert not old.exists()          # an old folder of this user's is removed
    assert young.exists()            # a young one is kept
    assert foreign.exists()          # a foreign name is kept
    assert not stray.exists()        # an old plain file with the prefix is removed
    assert set(removed) == {str(old), str(stray)}
    # A missing root is not an error.
    assert inbox.sweep(tmp_path / "missing", now=now) == []


@posix
def test_the_sweep_removes_an_old_link_and_never_follows_it(tmp_path):
    # §3.4: os.symlink and utime(follow_symlinks=False) are POSIX-only; skipped on Windows.
    now = time.time()
    target = tmp_path / "outside.txt"
    target.write_text("keep", encoding="utf-8")
    link = tmp_path / (inbox.PREFIX + "link")
    os.symlink(target, link)
    stamp = now - 4 * 3600
    os.utime(link, (stamp, stamp), follow_symlinks=False)  # the link's own time, never the target's

    removed = inbox.sweep(tmp_path, now=now)

    assert not link.exists()         # an old link is removed…
    assert target.read_text(encoding="utf-8") == "keep"  # …and its target is never followed
    assert str(link) in removed


@posix
def test_the_sweep_never_enters_a_linked_folder(tmp_path):
    now = time.time()
    victim = tmp_path / "precious"
    victim.mkdir()
    (victim / "file.txt").write_text("keep", encoding="utf-8")
    link = tmp_path / (inbox.PREFIX + "dir-link")
    os.symlink(victim, link)
    stamp = now - 4 * 3600
    os.utime(link, (stamp, stamp), follow_symlinks=False)
    inbox.sweep(tmp_path, now=now)
    assert not link.exists()
    assert (victim / "file.txt").read_text(encoding="utf-8") == "keep"  # a linked folder is never entered


@posix
def test_the_sweep_checks_the_owner_of_a_link_too(tmp_path, monkeypatch):
    # rule 5: the owner is checked for every entry, before a link is unlinked. A stale link owned
    # by someone else is kept, just as a folder would be.
    target = tmp_path / "outside.txt"
    target.write_text("keep", encoding="utf-8")
    link = tmp_path / (inbox.PREFIX + "foreign-link")
    os.symlink(target, link)
    stamp = time.time() - 4 * 3600
    os.utime(link, (stamp, stamp), follow_symlinks=False)
    real = os.getuid
    monkeypatch.setattr("atlas.speech.inbox.os.getuid", lambda: real() + 1)
    removed = inbox.sweep(tmp_path, now=time.time())
    assert link.exists()
    assert str(link) not in removed


def test_a_delete_that_fails_is_not_reported_as_removed(tmp_path, monkeypatch):
    # rule 5: the sweep lists only what is really gone. A delete that failed leaves the entry, so
    # it must not be named as removed.
    now = time.time()
    stray = tmp_path / (inbox.PREFIX + "stuck")
    stray.write_text("x", encoding="utf-8")
    stamp = now - 4 * 3600
    os.utime(stray, (stamp, stamp))

    def refuse(path):
        raise OSError("delete refused")

    monkeypatch.setattr("atlas.speech.inbox.os.unlink", refuse)
    removed = inbox.sweep(tmp_path, now=now)
    assert stray.exists()
    assert str(stray) not in removed


def test_the_sweep_leaves_an_old_atlas_voice_folder_alone(tmp_path):
    # `atlas voice` records in its own long-lived `atlas-voice-` folder; the cockpit's sweep must
    # never treat that as a leftover recording, even when it has been idle for hours.
    now = time.time()
    old = tmp_path / "atlas-voice-live-session"
    old.mkdir()
    stamp = now - 4 * 3600
    os.utime(old, (stamp, stamp))
    removed = inbox.sweep(tmp_path, now=now)
    assert old.exists()
    assert str(old) not in removed


no_getuid = pytest.mark.skipif(not hasattr(os, "getuid"),
                               reason="ownership is a POSIX check; Windows has no os.getuid (§3.4)")


@no_getuid
def test_the_sweep_never_removes_a_folder_owned_by_someone_else(tmp_path, monkeypatch):
    folder = inbox.make_folder(tmp_path)
    stamp = time.time() - 4 * 3600
    os.utime(folder, (stamp, stamp))
    real = os.getuid
    monkeypatch.setattr("atlas.speech.inbox.os.getuid", lambda: real() + 1)
    assert inbox.sweep(tmp_path, now=time.time()) == []
    assert folder.exists()
