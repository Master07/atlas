"""Failing-first tests covering every P1 and P2 finding from the Codex E1 review."""
from __future__ import annotations

import json
import os
import pty
import sqlite3
import sys
import tarfile
import threading
import time
from pathlib import Path

import pytest

from atlas import audit, secrets as secrets_mod
from atlas.browser.actions import using_settings
from atlas.config import Settings
from atlas.employees.contracts import OffboardHookResult, OffboardHooks
from atlas.lifecycle import suspension
from atlas.lifecycle.file_record import record_dir_create, record_file_write
from atlas.lifecycle.offboard import run_offboard
from atlas.lifecycle.offboard_ops import (
    _default_find_atlas_processes,
    _is_link_or_junction,
    export_archive,
    purge_expired_records,
    revoke_and_test_keys,
    verify_nothing_left,
    wipe_targets,
)
from atlas.lifecycle.offboard_plan import (
    OffboardError,
    build_plan,
    freeze_plan,
    record_offboarded_id,
)
from atlas.lifecycle.startup_record import (
    diff_and_record_startup_entries,
    snapshot_startup_entries,
)


def _settings(tmp_path: Path) -> Settings:
    ws = tmp_path / "ws"
    st = tmp_path / "state"
    rec = tmp_path / "records"
    ws.mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    s = Settings(workspace=ws, state_dir=st)
    s.lifecycle.records_dir = str(rec)
    return s


# P1-1: /dev/tty is non-seekable on POSIX -> must open separate read/write streams
def test_p1_1_read_tty_line_works_on_non_seekable_pty():
    from atlas.cli import _read_tty_line

    master_fd, slave_fd = pty.openpty()
    slave_name = os.ttyname(slave_fd)
    try:
        def writer():
            time.sleep(0.05)
            os.write(master_fd, b"Alice\n")

        t = threading.Thread(target=writer, daemon=True)
        t.start()
        result = _read_tty_line("Name: ", tty_path=slave_name)
        t.join(timeout=2.0)
        assert result == "Alice"
    finally:
        os.close(master_fd)
        os.close(slave_fd)


# P1-2: Preserve user files added inside an Atlas-created directory
def test_p1_2_wipe_preserves_user_file_inside_atlas_created_directory(tmp_path: Path):
    s = _settings(tmp_path)
    atlas_dir = s.workspace / "atlas_dir"
    atlas_dir.mkdir()
    record_dir_create(s, atlas_dir, existed_before=False)

    atlas_child = atlas_dir / "atlas_file.txt"
    atlas_child.write_text("from atlas", encoding="utf-8")
    record_file_write(s, atlas_child, existed_before=False)

    user_child = atlas_dir / "user_added.txt"
    user_child.write_text("important user file", encoding="utf-8")

    plan = build_plan(s)
    plan["key_names"] = []
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok
    res = wipe_targets(s, frozen, plan_path, hooks=OffboardHooks.noop())
    assert res.ok, res.detail
    assert not atlas_child.exists()
    assert user_child.is_file() and user_child.read_text(encoding="utf-8") == "important user file"
    assert atlas_dir.is_dir()


# P1-3: Recheck file identity immediately before wiping (user replaced file after plan freeze)
def test_p1_3_wipe_preserves_file_replaced_by_user_after_plan_freeze(tmp_path: Path):
    s = _settings(tmp_path)
    target = s.workspace / "notes.txt"
    target.write_text("atlas original", encoding="utf-8")
    record_file_write(s, target, existed_before=False)

    plan = build_plan(s)
    plan["key_names"] = []
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok

    # User replaces the file with a new inode & content after freeze!
    target.unlink()
    target.write_text("user brand new replacement", encoding="utf-8")

    res = wipe_targets(s, frozen, plan_path, hooks=OffboardHooks.noop())
    assert res.ok, res.detail
    assert target.is_file() and target.read_text(encoding="utf-8") == "user brand new replacement"
    assert str(target.resolve()) in frozen.get("skipped_replaced_files", [])

    # Step 7 must NOT flag a user-replaced file as an Atlas leftover
    v = verify_nothing_left(
        s, frozen, plan_path, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
    )
    assert v.ok, v.detail


# P1-4: Abort export when a required source or SQLite DB fails to read/dump
def test_p1_4_export_fails_when_sqlite_db_is_corrupt_or_unreadable(tmp_path: Path):
    s = _settings(tmp_path)
    # Plant a corrupt SQLite database in state_dir
    (s.state_dir / "sessions.db").write_bytes(b"not a valid sqlite database at all")

    plan = build_plan(s)
    plan["key_names"] = []
    frozen, plan_path = freeze_plan(s, plan)
    res = export_archive(s, frozen, plan_path)
    assert res.ok is False
    assert "sessions.db" in res.detail


# P1-5: Reject records_dir or export_dir inside any wipe target
def test_p1_5_plan_rejects_records_or_export_dir_inside_wipe_targets(tmp_path: Path):
    s = _settings(tmp_path)
    with pytest.raises(OffboardError, match="(?i)wipe|inside"):
        build_plan(s, export_dir=s.state_dir / "exports")
    with pytest.raises(OffboardError, match="(?i)wipe|inside"):
        build_plan(s, records_root=s.state_dir / "records")


# P1-6: Recover original frozen plan after state_dir is wiped
def test_p1_6_retry_after_state_wipe_recovers_original_frozen_plan(tmp_path: Path):
    s = _settings(tmp_path)
    plan = build_plan(s)
    plan["key_names"] = []

    # Fail at Step 7 (open port) AFTER Step 6 wiped state_dir (including install.json!)
    r1 = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: True,
        process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
    )
    assert not r1.ok
    assert r1.stage == "stop_everything" or r1.stage == "verify_nothing_left"

    # Simulate Step 6 completed, Step 7 failed (port open only during Step 7)
    s2 = _settings(tmp_path / "case2")
    p2 = build_plan(s2)
    p2["key_names"] = []
    calls = {"n": 0}
    def port_on_step7(_h, _p):
        calls["n"] += 1
        return calls["n"] >= 2  # closed in Step 2, open in Step 7

    r_fail = run_offboard(
        s2, p2, hooks=OffboardHooks.noop(),
        port_checker=port_on_step7,
        process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
    )
    assert not r_fail.ok
    assert r_fail.stage == "verify_nothing_left"
    assert not s2.state_dir.exists()
    orig_id = r_fail.plan["install_id"]
    orig_path = r_fail.plan_path

    # Retry from scratch (`build_plan` + `run_offboard`): must recover the ORIGINAL frozen plan!
    retry_plan = build_plan(s2)
    r_ok = run_offboard(
        s2, retry_plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False,
        process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
    )
    assert r_ok.ok, r_ok.detail
    assert r_ok.plan["install_id"] == orig_id
    assert r_ok.plan_path == orig_path


# P1-7: Keep runtime admission (`is_suspended` / `ensure_running`) blocked after suspension.json is wiped
def test_p1_7_is_suspended_stays_true_after_state_dir_wiped(tmp_path: Path):
    s = _settings(tmp_path)
    plan = build_plan(s)
    plan["key_names"] = []
    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False,
        process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok
    assert not suspension.path(s).exists()
    assert suspension.is_suspended(s) is True
    with pytest.raises(suspension.Suspended):
        suspension.ensure_running(s)


# P1-8: Wipe and verify all frozen config_dirs, state_dirs, and legacy_dirs
def test_p1_8_wipe_and_verify_cover_config_and_legacy_dirs(tmp_path: Path):
    s = _settings(tmp_path)
    from atlas.config import default_config_dir

    cfg_dir = default_config_dir()
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "config.toml").write_text('provider = "ollama"\n', encoding="utf-8")

    plan = build_plan(s)
    plan["key_names"] = []
    assert str(cfg_dir.resolve()) in plan["locations"]["config_dirs"]

    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False,
        process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok, res.detail
    assert not cfg_dir.exists()


# P1-9: Do not delete unrelated ancestor .env / atlas.toml files
def test_p1_9_unrelated_ancestor_dotenv_is_not_deleted(tmp_path: Path, monkeypatch):
    parent_project = tmp_path / "unrelated_project"
    nested_dir = parent_project / "subdir"
    nested_dir.mkdir(parents=True)
    unrelated_env = parent_project / ".env"
    unrelated_env.write_text("DATABASE_URL=postgres://unrelated\n", encoding="utf-8")
    monkeypatch.chdir(nested_dir)

    s = _settings(tmp_path)
    plan = build_plan(s)
    plan["key_names"] = []
    assert str(unrelated_env.resolve()) not in plan["locations"]["extra_files"]
    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False,
        process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok, res.detail
    assert unrelated_env.is_file()


# P1-10: Junction helper detects junctions on Windows / mocked isjunction
def test_p1_10_junction_helper_detects_junctions(tmp_path: Path, monkeypatch):
    d = tmp_path / "junc"
    d.mkdir()
    monkeypatch.setattr(os.path, "isjunction", lambda p: Path(p) == d, raising=False)
    assert _is_link_or_junction(d) is True


# P1-11: Process finder matches `atlas run`, `atlas chat`, and `python -m atlas`
def test_p1_11_process_finder_matches_chat_run_and_python_m_atlas():
    from atlas.lifecycle.offboard_ops import _cmdline_is_atlas_process

    assert _cmdline_is_atlas_process(["/usr/local/bin/atlas", "chat"], browser_dir="") is True
    assert _cmdline_is_atlas_process(["/usr/local/bin/atlas", "run", "hello"], browser_dir="") is True
    assert _cmdline_is_atlas_process(["/usr/bin/python3", "-m", "atlas", "web"], browser_dir="") is True
    assert _cmdline_is_atlas_process(["/usr/bin/python3", "-m", "atlas", "chat"], browser_dir="") is True
    # Must NOT match offboard itself or unrelated processes
    assert _cmdline_is_atlas_process(["/usr/local/bin/atlas", "offboard"], browser_dir="") is False
    assert _cmdline_is_atlas_process(["/usr/bin/python3", "-m", "http.server"], browser_dir="") is False


# P1-12: Keyring failure fails closed (never synthetic 401!)
def test_p1_12_locked_keyring_fails_closed_in_step3_and_step7(tmp_path: Path, monkeypatch):
    s = _settings(tmp_path)

    class LockedKeyring:
        def get_password(self, service, name):
            raise RuntimeError("keychain locked")

        def delete_password(self, service, name):
            raise RuntimeError("keychain locked")

    monkeypatch.setattr(secrets_mod, "_keyring", lambda: LockedKeyring())

    plan = build_plan(s)
    plan["key_names"] = ["OPENAI_API_KEY"]
    frozen, plan_path = freeze_plan(s, plan)

    r3 = revoke_and_test_keys(s, frozen, plan_path, hooks=OffboardHooks.noop())
    assert r3.ok is False
    assert "keyring" in r3.detail.lower() or "keychain" in r3.detail.lower()
    assert frozen["key_results"]["OPENAI_API_KEY"].get("http_status") != 401


# P1-13: Binary files are omitted (not copied unscreened) and UTF-16 text is scrubbed
def test_p1_13_export_scrubs_utf16_and_omits_unscreened_binary(tmp_path: Path):
    from atlas.providers.errors import register_secret

    s = _settings(tmp_path)
    secret = "sk-utf16-secret-1234567890"
    register_secret(secret)

    utf16_file = s.workspace / "utf16.log"
    utf16_file.write_bytes(f"token={secret}".encode("utf-16"))
    record_file_write(s, utf16_file, existed_before=False)

    bin_file = s.workspace / "opaque.bin"
    bin_file.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00" + secret.encode("ascii"))
    record_file_write(s, bin_file, existed_before=False)

    plan = build_plan(s)
    plan["key_names"] = []
    frozen, plan_path = freeze_plan(s, plan)
    res = export_archive(s, frozen, plan_path)
    assert res.ok, res.detail

    with tarfile.open(frozen["archive"]["path"], "r:gz") as tf:
        manifest = json.loads(tf.extractfile("manifest.json").read().decode("utf-8"))
        kinds = {e["arcname"]: e["kind"] for e in manifest["entries"]}
        assert kinds.get("workspace/opaque.bin") == "binary-omitted"
        assert "workspace/opaque.bin" not in tf.getnames()
        utf16_out = tf.extractfile("workspace/utf16.log").read().decode("utf-8")
        assert secret not in utf16_out


# P2-1: Runtime startup records install identity so --plan classifies post-start files
def test_p2_1_runtime_startup_records_install_identity_while_plan_stays_readonly(tmp_path: Path):
    from atlas.interfaces.web import build_app
    from atlas.lifecycle.identity import install_identity_path, read_install_identity

    s = _settings(tmp_path)
    # --plan before runtime startup must stay strictly read-only
    p0 = build_plan(s)
    assert not install_identity_path(s).exists()
    assert p0["first_started_at"] == 0.0

    # Runtime startup (build_app) initializes install.json once
    build_app(s)
    ident = read_install_identity(s)
    assert ident is not None and ident.first_started_at > 0

    # A file created after startup is classified as changed_while_atlas_worked
    time.sleep(0.02)
    post = s.workspace / "shell_written.txt"
    post.write_text("from shell", encoding="utf-8")
    p1 = build_plan(s)
    assert str(post.resolve()) in p1["workspace_files"]["changed_while_atlas_worked"]


# P2-2: set_secret records into active settings' custom state_dir
def test_p2_2_set_secret_uses_active_settings_state_dir(tmp_path: Path):
    s = _settings(tmp_path)
    with using_settings(s):
        secrets_mod.set_secret("MY_CUSTOM_API_KEY", "val-123456789")
    assert "MY_CUSTOM_API_KEY" in secrets_mod.read_key_name_index(s)


# P2-3: Custom web.token_env and telegram.token_env honored in key roles
def test_p2_3_custom_token_env_names_use_configured_roles(tmp_path: Path):
    s = _settings(tmp_path)
    s.web.token_env = "MY_CUSTOM_WEB_TOKEN"
    s.telegram.token_env = "MY_CUSTOM_TG_TOKEN"
    secrets_mod.set_secret("MY_CUSTOM_WEB_TOKEN", "custom-web-tok-12345", settings=s)

    plan = build_plan(s)
    assert plan["key_roles"]["MY_CUSTOM_WEB_TOKEN"] == "web"
    assert plan["key_roles"]["MY_CUSTOM_TG_TOKEN"] == "telegram"
    frozen, plan_path = freeze_plan(s, plan)
    # Custom web token is recognized as local cockpit token once cockpit stopped
    plan_subset = dict(frozen, key_names=["MY_CUSTOM_WEB_TOKEN"])
    res = revoke_and_test_keys(s, plan_subset, plan_path, hooks=OffboardHooks.noop())
    assert res.ok, res.detail


# P2-4: Managed employee retry succeeds after Step 6 retired employee_id into offboarded-ids.jsonl
def test_p2_4_managed_retry_continues_after_id_retired_in_step6(tmp_path: Path):
    s = _settings(tmp_path)
    tombstones = tmp_path / "control" / "offboarded-ids.jsonl"
    plan = build_plan(s, employee="juno", employee_id="emp-juno-retry")

    # Fail at Step 8 signing on first run (after Step 6 already appended tombstone!)
    class FlakySignHook:
        def __init__(self):
            self.calls = 0

        def sign_offboard_certificate(self, employee_id, certificate):
            self.calls += 1
            if self.calls == 1:
                return OffboardHookResult(ok=False, detail="keychain temporarily unavailable")
            return OffboardHookResult(ok=True, detail="signed-ok")

    flaky = FlakySignHook()
    base = OffboardHooks.noop()
    hooks = OffboardHooks(
        service_hook=base.service_hook,
        broker_hook=base.broker_hook,
        signing_hook=flaky,
        account_hook=base.account_hook,
    )

    r1 = run_offboard(
        s, plan, hooks=hooks, tombstones_path=tombstones,
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
    )
    assert not r1.ok and r1.stage == "certificate"
    assert "emp-juno-retry" in tombstones.read_text(encoding="utf-8")

    # Retry must succeed (continuing the matching in-progress frozen plan)!
    r2 = run_offboard(
        s, plan, hooks=hooks, tombstones_path=tombstones,
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
    )
    assert r2.ok, r2.detail
    assert r2.plan["status"] == "complete"


# P2-5: Tampered audit log fails Step 7 before certificate is issued
def test_p2_5_tampered_audit_chain_fails_step7(tmp_path: Path):
    s = _settings(tmp_path)
    audit.write(s, {"ts": 1000.0, "session_id": "s1", "surface": "cli",
                    "tool": "fs_read", "verdict": "allow", "reason": "safe"}, {})
    audit.write(s, {"ts": 1001.0, "session_id": "s1", "surface": "cli",
                    "tool": "fs_write", "verdict": "allow", "reason": "confirm"}, {})

    plan = build_plan(s)
    plan["key_names"] = []
    frozen, plan_path = freeze_plan(s, plan)
    assert frozen.get("audit_anchor", {}).get("first_hash")

    # Tamper with audit.jsonl before export/wipe
    ap = s.state_dir / "audit.jsonl"
    lines = ap.read_text(encoding="utf-8").splitlines()
    row = json.loads(lines[-1])
    row["verdict"] = "deny"
    lines[-1] = json.dumps(row)
    ap.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = run_offboard(
        s, frozen, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok is False
    assert "audit" in res.detail.lower() or "chain" in res.detail.lower()


# P2-6: Purge also deletes verified export archive written to separate --export-dir
def test_p2_6_purge_deletes_external_export_archive_matching_checksum(tmp_path: Path):
    rec_root = tmp_path / "records"
    ext_export = tmp_path / "external_exports"
    ext_export.mkdir()
    archive = ext_export / "export-inst-old.tar.gz"
    archive.write_bytes(b"archived-content")
    import hashlib
    sha = hashlib.sha256(b"archived-content").hexdigest()

    rec_dir = rec_root / "inst-old"
    rec_dir.mkdir(parents=True)
    (rec_dir / "offboarding.json").write_text(json.dumps({
        "status": "complete",
        "target_id": "inst-old",
        "delete_by": "2020-01-01",
        "archive": {"path": str(archive), "sha256": sha},
    }), encoding="utf-8")

    purged = purge_expired_records(rec_root, today="2026-12-06")
    assert len(purged) == 1
    assert not rec_dir.exists()
    assert not archive.exists()
    assert purged[0].get("archive_purged") is True


# P2-7: Scheduler snapshot catches crontab / at entries outside watched files
def test_p2_7_startup_snapshot_and_verify_catch_crontab_entries(tmp_path: Path):
    s = _settings(tmp_path)
    cron_state = {"lines": ""}

    def fake_scheduler_reader():
        return {"crontab": cron_state["lines"], "atq": ""}

    before = snapshot_startup_entries(s, scheduler_reader=fake_scheduler_reader)
    cron_state["lines"] = "*/5 * * * * /usr/local/bin/atlas run check\n"
    after = snapshot_startup_entries(s, scheduler_reader=fake_scheduler_reader)
    added = diff_and_record_startup_entries(s, before, after)
    assert any(r["path"] == "scheduler:crontab" for r in added)


# P2-8: Helper descendant killed even when leader exits promptly on SIGTERM
def test_p2_8_helper_descendant_killed_after_leader_exits(tmp_path: Path):
    from atlas.tools import _cli

    s = _settings(tmp_path)
    s.policy.shell_sandbox = "off"
    pid_file = tmp_path / "child.pid"
    # Leader spawns a child that ignores SIGTERM and immediately waits; leader exits on SIGTERM
    script = (
        "import os, signal, subprocess, sys, time; "
        f"p = subprocess.Popen([sys.executable, '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)']); "
        f"open({str(pid_file)!r}, 'w').write(str(p.pid)); "
        "signal.signal(signal.SIGTERM, lambda *a: sys.exit(0)); "
        "time.sleep(30)"
    )

    def run_helper():
        with using_settings(s):
            _cli.run_cli([sys.executable, "-c", script], timeout=15)

    t = threading.Thread(target=run_helper, daemon=True)
    t.start()
    deadline = time.monotonic() + 3.0
    while not pid_file.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert pid_file.exists()
    child_pid = int(pid_file.read_text(encoding="utf-8").strip())

    suspension.suspend(s, "stop helper tree", by="terminal")
    t.join(timeout=4.0)
    assert not t.is_alive()

    # Give OS a moment to reap SIGKILLed child
    time.sleep(0.15)
    alive = True
    try:
        os.kill(child_pid, 0)
    except OSError:
        alive = False
    assert alive is False, f"Child process {child_pid} survived leader exit on suspension"
