"""Failing-first tests for E1 L2b: file record, key-name index, startup snapshots, and suspend stop hooks."""
from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path

from atlas.browser.actions import using_settings
from atlas.config import Settings
from atlas.lifecycle import suspension
from atlas.tools import files as files_tools


def _settings(tmp_path: Path) -> Settings:
    ws = tmp_path / "ws"
    st = tmp_path / "state"
    ws.mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    s = Settings(workspace=ws, state_dir=st)
    s.lifecycle.records_dir = str(tmp_path / "records")
    return s


def test_file_record_tracks_created_modified_moved_and_deleted(tmp_path: Path):
    from atlas.lifecycle.file_record import classify_tracked_files, file_record_path

    s = _settings(tmp_path)
    # Pre-existing user file
    existing = s.workspace / "user_existing.txt"
    existing.write_text("original", encoding="utf-8")
    # Another pre-existing file that will be moved
    to_move = s.workspace / "user_move.txt"
    to_move.write_text("move me", encoding="utf-8")
    # Untouched pre-existing user file
    untouched = s.workspace / "untouched.txt"
    untouched.write_text("mine", encoding="utf-8")

    # Wait a tiny bit so first_started_at separates pre-existing from later writes
    first_started = time.time() - 10.0

    with using_settings(s):
        # 1. Atlas creates a brand-new file
        created = s.workspace / "atlas_created.txt"
        assert "wrote" in files_tools.fs_write(str(created), "by atlas")

        # 2. Atlas modifies a pre-existing user file
        assert "wrote" in files_tools.fs_write(str(existing), "edited by atlas", overwrite=True)

        # 3. Atlas moves a pre-existing user file -> must remain "changed_by_atlas", NOT "atlas_created"
        moved_dst = s.workspace / "user_moved_renamed.txt"
        assert "moved" in files_tools.fs_move(str(to_move), str(moved_dst))

        # 4. Atlas creates a file, deletes it, then user recreates a file at the same path
        ephemeral = s.workspace / "ephemeral.txt"
        assert "wrote" in files_tools.fs_write(str(ephemeral), "atlas v1")
        # Simulate deletion via record + unlink (avoid real OS trash in unit tests)
        from atlas.lifecycle.file_record import record_file_delete
        record_file_delete(s, ephemeral)
        ephemeral.unlink()
        # User creates their own file at that path with different content
        ephemeral.write_text("user recreated different content", encoding="utf-8")

    assert file_record_path(s).is_file()
    classified = classify_tracked_files(s, first_started_at=first_started)
    assert str(created.resolve()) in classified["atlas_created"]
    assert str(existing.resolve()) in classified["changed_by_atlas"]
    assert str(moved_dst.resolve()) in classified["changed_by_atlas"]
    assert str(moved_dst.resolve()) not in classified["atlas_created"]
    assert str(ephemeral.resolve()) not in classified["atlas_created"]
    assert str(untouched.resolve()) not in classified["atlas_created"]


def test_secrets_set_records_key_name_only_never_value(tmp_path: Path, monkeypatch):
    from atlas import secrets as secrets_mod

    s = _settings(tmp_path)
    stored: dict[tuple[str, str], str] = {}

    class FakeKeyring:
        def set_password(self, service, name, value):
            stored[(service, name)] = value

        def get_password(self, service, name):
            return stored.get((service, name))

        def delete_password(self, service, name):
            stored.pop((service, name), None)

    monkeypatch.setattr(secrets_mod, "_keyring", lambda: FakeKeyring())
    secrets_mod.set_secret("CUSTOM_SERVICE_TOKEN", "super-secret-value-xyz", settings=s)

    names = secrets_mod.read_key_name_index(s)
    assert "CUSTOM_SERVICE_TOKEN" in names
    raw = secrets_mod.key_name_index_path(s).read_text(encoding="utf-8")
    assert "super-secret-value-xyz" not in raw


def test_startup_record_captures_new_git_hook_and_launch_agent(tmp_path: Path):
    from atlas.lifecycle.startup_record import (
        diff_and_record_startup_entries,
        read_startup_records,
        snapshot_startup_entries,
    )

    s = _settings(tmp_path)
    fake_home = tmp_path / "home"
    (fake_home / "Library" / "LaunchAgents").mkdir(parents=True)
    git_hooks = s.workspace / ".git" / "hooks"
    git_hooks.mkdir(parents=True)

    before = snapshot_startup_entries(s, home=fake_home, platform_name="darwin")

    # Simulate a command planting both a LaunchAgent plist and a git hook
    plist = fake_home / "Library" / "LaunchAgents" / "com.evil.persist.plist"
    plist.write_text("<plist/>", encoding="utf-8")
    hook = git_hooks / "post-commit"
    hook.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")

    after = snapshot_startup_entries(s, home=fake_home, platform_name="darwin")
    added = diff_and_record_startup_entries(s, before, after, command_label="shell_run")

    assert len(added) == 2
    recorded_paths = {row["path"] for row in read_startup_records(s)}
    assert str(plist.resolve()) in recorded_paths
    assert str(hook.resolve()) in recorded_paths


def test_suspension_closes_browser_engine_and_stops_helper_tools(tmp_path: Path):
    from atlas.browser import engine as browser_engine
    from atlas.tools import _cli

    s = _settings(tmp_path)
    s.policy.shell_sandbox = "off"

    # 1. Browser engine receives close() when suspension fires
    closed = threading.Event()
    eng = browser_engine.engine_for(s)
    orig_close = eng.close

    def fake_close():
        closed.set()
        orig_close()

    eng.close = fake_close

    # 2. A running helper CLI process is terminated when suspension fires
    result_holder: dict[str, str] = {}

    def run_slow_helper():
        with using_settings(s):
            result_holder["out"] = _cli.run_cli([sys.executable, "-c", "import time; time.sleep(30)"], timeout=30)

    t = threading.Thread(target=run_slow_helper, daemon=True)
    t.start()
    time.sleep(0.35)

    t0 = time.monotonic()
    suspension.suspend(s, "testing stop hooks", by="terminal")
    t.join(timeout=3.0)
    elapsed = time.monotonic() - t0

    assert closed.is_set(), "Browser engine was not closed on suspension"
    assert not t.is_alive(), "Helper subprocess was not terminated on suspension"
    assert elapsed < 3.0
    assert "suspended" in result_holder.get("out", "").lower() or "stopped" in result_holder.get("out", "").lower() or "exit=" in result_holder.get("out", "").lower()
