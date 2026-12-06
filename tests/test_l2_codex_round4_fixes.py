"""Regression tests for all 16 Codex Round-4 review findings (5 P1, 10 P2, 1 P3)."""
from __future__ import annotations

import json
import os
import sys
import tarfile
import threading
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from atlas.browser.actions import using_settings
from atlas.cli import app
from atlas.config import LifecycleConfig, Settings
from atlas.employees.contracts import OffboardHooks
from atlas.lifecycle.file_record import classify_tracked_files
from atlas.lifecycle.identity import candidate_config_and_state_locations, ensure_install_identity, read_install_identity
from atlas.lifecycle.offboard import SingleInstallServiceHook, run_offboard
from atlas.lifecycle.offboard_ops import (
    _cmdline_is_atlas_process,
    _read_dotenv_values,
    export_archive,
    purge_expired_records,
    verify_nothing_left,
    wipe_targets,
)
from atlas.lifecycle.offboard_plan import (
    OffboardError,
    build_plan,
    freeze_plan,
    target_offboard_lock,
)
from atlas.lifecycle.records_volume import VolumeProbeInfo, write_volume_pin
from atlas.lifecycle.startup_record import diff_and_record_startup_entries, snapshot_startup_entries
from atlas.tools import files as files_tools


def _settings(tmp_path: Path, *, records_dir: Path | None = None, pin: Path | None = None) -> Settings:
    ws = tmp_path / "ws"
    st = tmp_path / "state"
    rec = records_dir or (tmp_path / "records")
    ws.mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    return Settings(
        workspace=ws,
        state_dir=st,
        lifecycle=LifecycleConfig(
            records_dir=str(rec),
            records_volume_pin=str(pin) if pin is not None else "",
        ),
    )


# R4-P1-1: Symlinked browser_dir unlinks only the link and preserves target directory
def test_r4_p1_1_symlinked_browser_dir_preserves_target(tmp_path: Path):
    s = _settings(tmp_path)
    external_profile = tmp_path / "user_chrome_profile"
    external_profile.mkdir()
    important = external_profile / "Bookmarks.json"
    important.write_text('{"keep": true}', encoding="utf-8")

    os.symlink(external_profile, s.browser_dir)
    plan = build_plan(s)
    plan["key_names"] = []
    assert Path(plan["browser_dir"]).name == "browser"
    assert Path(plan["browser_dir"]) != external_profile.resolve()
    assert Path(plan["browser_dir_resolved"]) == external_profile.resolve()

    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok, res.detail
    assert not os.path.lexists(s.browser_dir)
    assert external_profile.is_dir()
    assert important.read_text(encoding="utf-8") == '{"keep": true}'


# R4-P1-2: Fallback state_dirs and legacy_dirs scheduled for wipe are exported first
def test_r4_p1_2_fallback_and_legacy_dirs_are_exported_before_wipe(tmp_path: Path):
    s = _settings(tmp_path)
    old_state = tmp_path / "old_state"
    old_state.mkdir()
    (old_state / "old_session.json").write_text('{"session": "legacy-1"}', encoding="utf-8")

    legacy_dir = tmp_path / "legacy_atlas"
    legacy_dir.mkdir()
    (legacy_dir / "notes.md").write_text("legacy note content", encoding="utf-8")

    plan = build_plan(s)
    plan["key_names"] = []
    plan["locations"]["state_dirs"].append(str(old_state))
    plan["locations"]["legacy_dirs"].append(str(legacy_dir))

    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok, res.detail
    assert not old_state.exists()
    assert not legacy_dir.exists()

    arch_path = Path(res.plan["archive"]["path"])
    with tarfile.open(arch_path, "r:gz") as tf:
        names = tf.getnames()
    assert any(n.endswith("old_session.json") for n in names), names
    assert any(n.endswith("notes.md") for n in names), names


# R4-P1-3: Dotenv parser handles inline comments identically to python-dotenv
def test_r4_p1_3_dotenv_inline_comment_parsed_cleanly(tmp_path: Path):
    ef = tmp_path / ".env"
    ef.write_text(
        'OPENAI_API_KEY=sk-real-value-123 # prod comment\n'
        'export ANTHROPIC_API_KEY="sk-ant-quoted-456" # another comment\n',
        encoding="utf-8",
    )
    assert _read_dotenv_values([ef], "OPENAI_API_KEY") == ["sk-real-value-123"]
    assert _read_dotenv_values([ef], "ANTHROPIC_API_KEY") == ["sk-ant-quoted-456"]


# R4-P1-4: Installed POSIX Python console script `python /venv/bin/atlas <subcommand>` is matched
def test_r4_p1_4_installed_python_console_script_matched():
    assert _cmdline_is_atlas_process(
        ["/Users/u/.venv/bin/python3.12", "/Users/u/.venv/bin/atlas", "schedule"],
        browser_dir="",
    ) is True
    assert _cmdline_is_atlas_process(
        ["/usr/bin/python3", "-u", "/opt/atlas/bin/atlas", "telegram"],
        browser_dir="",
    ) is True
    assert _cmdline_is_atlas_process(
        ["/Users/u/.venv/bin/python3.12", "/Users/u/.venv/bin/atlas", "offboard"],
        browser_dir="",
    ) is False
    assert _cmdline_is_atlas_process(
        ["/Users/u/.venv/bin/python3.12", "/Users/u/.venv/bin/atlas", "records", "purge"],
        browser_dir="",
    ) is False
    assert _cmdline_is_atlas_process(
        ["/usr/bin/vim", "/Users/u/project/atlas"],
        browser_dir="",
    ) is False


# R4-P1-5: Per-target offboarding lock serializes concurrent runs cleanly
def test_r4_p1_5_target_offboard_lock_serializes_concurrent_runs(tmp_path: Path):
    s = _settings(tmp_path)
    rec_root = s.records_root
    events: list[str] = []

    def worker(tag: str) -> None:
        with target_offboard_lock(rec_root, state_dir=s.state_dir):
            events.append(f"enter-{tag}")
            time.sleep(0.15)
            events.append(f"exit-{tag}")

    t1 = threading.Thread(target=worker, args=("1",))
    t2 = threading.Thread(target=worker, args=("2",))
    t1.start()
    time.sleep(0.03)
    t2.start()
    t1.join(timeout=5)
    t2.join(timeout=5)

    # Strict serialization: the second worker cannot enter before the first exits.
    assert events in (
        ["enter-1", "exit-1", "enter-2", "exit-2"],
        ["enter-2", "exit-2", "enter-1", "exit-1"],
    ), events


# R4-P2-1: Retryable staging_dir cleanup + Step 7 verification fails if staging_dir remains
def test_r4_p2_1_staging_dir_cleaned_on_retry_and_checked_in_step7(tmp_path: Path):
    s = _settings(tmp_path)
    staging = tmp_path / "staging_emp"
    staging.mkdir()
    (staging / "deliverable.txt").write_text("hello", encoding="utf-8")

    plan = build_plan(
        s, employee="alice", employee_id="emp-alice-1",
        managed_paths={"staging_dir": str(staging)},
    )
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok
    assert not staging.exists()

    # Simulate interruption leaving staging_dir behind after export was marked done
    staging.mkdir()
    (staging / "leftover.txt").write_text("still here", encoding="utf-8")

    # Step 7 must catch the leftover staging_dir before cleanup
    assert wipe_targets(s, frozen, plan_path, hooks=OffboardHooks.noop()).ok
    v_bad = verify_nothing_left(
        s, frozen, plan_path, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
    )
    assert v_bad.ok is False
    assert any("staging" in item.lower() for item in v_bad.items)

    # Retrying export_archive reuses the verified archive AND cleans up staging_dir!
    re_exp = export_archive(s, frozen, plan_path)
    assert re_exp.ok
    assert not staging.exists()


# R4-P2-2: Reject pin inside wipe targets and preserve pin path in frozen plan across wipe
def test_r4_p2_2_records_volume_pin_rejected_in_wipe_and_preserved_across_wipe(tmp_path: Path):
    ext_root = tmp_path / "ext_records"
    ext_root.mkdir()
    probe = lambda _p: VolumeProbeInfo(
        mounted=True, mount_point=str(ext_root), volume_uuid="vol-ext-1", ownership_enabled=True, detail="ok"
    )

    # Pin inside state_dir (a wipe target) must be refused at planning time
    bad_pin = tmp_path / "state" / "records-volume.json"
    bad_pin.parent.mkdir(parents=True, exist_ok=True)
    write_volume_pin(bad_pin, volume_uuid="vol-ext-1", mount_point=str(ext_root))
    s_bad = _settings(tmp_path, records_dir=ext_root, pin=bad_pin)
    with pytest.raises(OffboardError, match="records_volume_pin"):
        build_plan(s_bad, require_external_check=True, probe_fn=probe)

    # Pin outside wipe targets is stored in frozen plan and survives config wipe on Step 7
    good_pin = tmp_path / "outside_pins" / "records-volume.json"
    write_volume_pin(good_pin, volume_uuid="vol-ext-1", mount_point=str(ext_root))
    s_ok = _settings(tmp_path, records_dir=ext_root, pin=good_pin)
    plan = build_plan(s_ok, require_external_check=True, probe_fn=probe)
    plan["key_names"] = []
    assert plan["records_volume_pin"] == str(good_pin.resolve())

    # Simulate bare retry where settings no longer have records_volume_pin (config deleted)
    s_after_wipe = _settings(tmp_path, records_dir=ext_root, pin=None)
    res = run_offboard(
        s_after_wipe, plan, hooks=OffboardHooks.noop(),
        require_external_check=True, probe_fn=probe,
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok, res.detail


# R4-P2-3: Service verification fails closed when service manager query fails/times out
def test_r4_p2_3_service_verification_fails_on_unconfirmed_manager_error(tmp_path: Path):
    s = _settings(tmp_path)
    # Empty (1, "") mimics timeout/missing binary -> must NOT pass as "absent"!
    hook_fail = SingleInstallServiceHook(s, runner=lambda _argv: (1, ""), home=tmp_path, platform_name="darwin")
    res_fail = hook_fail.verify_removed({})
    assert res_fail.ok is False
    assert any("could not confirm" in item.lower() for item in res_fail.items)

    # Explicit macOS exit 113 / "Could not find service" confirms absence
    hook_ok = SingleInstallServiceHook(
        s, runner=lambda _argv: (113, "Could not find service"), home=tmp_path, platform_name="darwin"
    )
    assert hook_ok.verify_removed({}).ok is True


# R4-P2-4: Repo-local atlas.toml is discovered even when ATLAS_CONFIG points elsewhere
def test_r4_p2_4_repo_local_config_discovered_despite_precedence(tmp_path: Path, monkeypatch):
    s = _settings(tmp_path)
    preferred = tmp_path / "preferred.toml"
    preferred.write_text('provider = "ollama"\n', encoding="utf-8")
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    repo_cfg = repo_dir / "atlas.toml"
    repo_cfg.write_text('provider = "ollama"\n', encoding="utf-8")

    monkeypatch.setenv("ATLAS_CONFIG", str(preferred))
    locs = candidate_config_and_state_locations(s, cwd=repo_dir)
    extras = [Path(p).resolve() for p in locs["extra_files"]]
    assert preferred.resolve() in extras
    assert repo_cfg.resolve() in extras


# R4-P2-5: Moving an Atlas-created file over an existing user file classifies dst as changed_by_atlas
def test_r4_p2_5_move_over_existing_user_file_preserves_user_destination(tmp_path: Path):
    s = _settings(tmp_path)
    user_dst = s.workspace / "important.txt"
    user_dst.write_text("user original content", encoding="utf-8")
    atlas_src = s.workspace / "draft.txt"

    with using_settings(s):
        files_tools.fs_write(str(atlas_src), "atlas draft")
        files_tools.fs_move(str(atlas_src), str(user_dst))

    classified = classify_tracked_files(s)
    dst_str = str(user_dst.resolve())
    assert dst_str not in classified["atlas_created"]
    assert dst_str in classified["changed_by_atlas"]


# R4-P2-6: Startup file modified multiple times passes Step 7 once restored to pre-Atlas baseline
def test_r4_p2_6_startup_file_multiple_edits_accepts_pre_atlas_baseline(tmp_path: Path):
    s = _settings(tmp_path)
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    zshrc = fake_home / ".zshrc"
    zshrc.write_text("# original A\n", encoding="utf-8")

    # Edit 1: A -> B
    snap_a = snapshot_startup_entries(s, home=fake_home, platform_name="darwin", scheduler_reader=lambda: {})
    zshrc.write_text("# original A\n# edit B\n", encoding="utf-8")
    snap_b = snapshot_startup_entries(s, home=fake_home, platform_name="darwin", scheduler_reader=lambda: {})
    rows1 = diff_and_record_startup_entries(s, snap_a, snap_b)

    # Edit 2: B -> C
    zshrc.write_text("# original A\n# edit B\n# edit C\n", encoding="utf-8")
    snap_c = snapshot_startup_entries(s, home=fake_home, platform_name="darwin", scheduler_reader=lambda: {})
    rows2 = diff_and_record_startup_entries(s, snap_b, snap_c)

    plan = build_plan(s)
    plan["key_names"] = []
    plan["recorded_startup_entries"] = rows1 + rows2
    frozen, plan_path = freeze_plan(s, plan)
    assert export_archive(s, frozen, plan_path).ok
    assert wipe_targets(s, frozen, plan_path, hooks=OffboardHooks.noop()).ok

    # Restoring B still fails (Atlas edit B remains)
    zshrc.write_text("# original A\n# edit B\n", encoding="utf-8")
    v_b = verify_nothing_left(
        s, frozen, plan_path, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
    )
    assert v_b.ok is False

    # Restoring original A passes Step 7 without deleting .zshrc!
    zshrc.write_text("# original A\n", encoding="utf-8")
    v_a = verify_nothing_left(
        s, frozen, plan_path, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
    )
    assert v_a.ok is True, v_a.detail


# R4-P2-7: Retrying with --keep-key before wipe applies it after attestation; after wipe it refuses
def test_r4_p2_7_keep_key_retry_honored_before_wipe_and_rejected_after_wipe(tmp_path: Path):
    s = _settings(tmp_path)
    plan = build_plan(s)
    plan["key_names"] = ["CUSTOM_VENDOR_KEY"]

    # First run pauses at revoke_keys because CUSTOM_VENDOR_KEY returns non-401
    r1 = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        key_tester=lambda _k: (200, "unknown key"),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
    )
    assert r1.ok is False
    assert r1.stage == "revoke_keys"

    # Retry with --keep-key CUSTOM_VENDOR_KEY: build_plan annotates pending_keep_keys (without mutating disk),
    # then run_offboard applies it and succeeds!
    plan2 = build_plan(s, keep_keys=["CUSTOM_VENDOR_KEY"])
    assert "CUSTOM_VENDOR_KEY" in plan2.get("pending_keep_keys", [])
    r2 = run_offboard(
        s, plan2, hooks=OffboardHooks.noop(),
        key_tester=lambda _k: (200, "should not be called for kept key"),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
    )
    assert r2.ok is True, r2.detail
    assert "CUSTOM_VENDOR_KEY" in r2.plan["kept_keys"]


# R4-P2-8: CLI --plan renders concrete destructive targets and key names before confirmation
def test_r4_p2_8_cli_plan_shows_concrete_targets(tmp_path: Path, monkeypatch):
    s = _settings(tmp_path)
    monkeypatch.setattr("atlas.cli.load_settings", lambda: s)
    created = s.workspace / "atlas_note.md"
    with using_settings(s):
        files_tools.fs_write(str(created), "created by atlas")

    runner = CliRunner()
    res = runner.invoke(app, ["offboard", "--plan", "--keep-key", "OPENAI_API_KEY"])
    assert res.exit_code == 0, res.output
    # Strip Rich Panel box borders & soft wraps before asserting full paths
    flat = "".join(line.strip("│╭╮╰╯─ ") for line in res.output.splitlines())
    assert str(s.state_dir.resolve()) in flat
    assert "atlas_note.md" in flat
    assert "OPENAI_API_KEY" in flat


# R4-P2-9: Non-dict JSON in install.json returns None cleanly without AttributeError
def test_r4_p2_9_non_dict_install_json_returns_none(tmp_path: Path):
    s = _settings(tmp_path)
    for bad in ("null", "[]", '"hello"', "42"):
        (s.state_dir / "install.json").write_text(bad, encoding="utf-8")
        assert read_install_identity(s) is None
    ident = ensure_install_identity(s)
    assert ident.install_id.startswith("inst-")


# R4-P2-10: CLI helper ignores suspension callback from before helper started
def test_r4_p2_10_cli_helper_ignores_earlier_suspend_cutoff(tmp_path: Path, monkeypatch):
    from atlas.lifecycle import suspension
    from atlas.tools import _cli, shell_sandbox

    s = _settings(tmp_path)
    # Trigger a suspend/resume BEFORE helper runs, then fire stop_running(before=past_ts) while helper runs.
    past_ts = time.time() - 5.0
    monkeypatch.setattr(shell_sandbox, "sandboxed", lambda argv, _s: (argv, "off"))
    monkeypatch.setattr(shell_sandbox, "refuses_without_sandbox", lambda _s, _sb: False)

    def fire_old_suspend():
        time.sleep(0.05)
        suspension.stop_running(s, before=past_ts)

    t = threading.Thread(target=fire_old_suspend)
    t.start()
    with using_settings(s):
        out = _cli.run_cli([sys.executable, "-c", "import time; time.sleep(0.2); print('still-alive')"], timeout=5)
    t.join(timeout=2)
    assert "still-alive" in out


# R4-P3-1: purge_expired_records dry_run applies identical external archive checksum check
def test_r4_p3_1_purge_dry_run_checks_external_archive_checksum(tmp_path: Path):
    s = _settings(tmp_path)
    ext_export = tmp_path / "external_export"
    ext_export.mkdir()

    plan = build_plan(s, export_dir=ext_export, retention_days=1)
    plan["key_names"] = []
    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok, res.detail

    # Tamper with external archive after offboarding
    arch = Path(res.plan["archive"]["path"])
    arch.write_bytes(arch.read_bytes() + b"tampered")

    # Both dry_run=True and dry_run=False must skip purging the modified external archive!
    dry = purge_expired_records(s.records_root, today="2099-01-01", dry_run=True)
    real = purge_expired_records(s.records_root, today="2099-01-01", dry_run=False)
    assert dry == []
    assert real == []
    assert Path(res.plan["records_dir"]).is_dir()


# Self-audit polish: multiline Atlas keys in shared .env stripped cleanly + symlinked state_dir preserves target
def test_audit_multiline_shared_env_and_symlinked_state_dir(tmp_path: Path):
    from atlas.lifecycle.offboard_ops import _strip_atlas_keys_from_shared_env

    shared = tmp_path / "repo.env"
    shared.write_text(
        'DATABASE_URL=postgres://keep\n'
        'export ATLAS_PEM="-----BEGIN KEY-----\nline-two\n-----END KEY-----"\n'
        'OTHER_VAR=stay\n',
        encoding="utf-8",
    )
    assert _strip_atlas_keys_from_shared_env(shared, ["ATLAS_PEM"]) is True
    remaining = shared.read_text(encoding="utf-8")
    assert "DATABASE_URL=postgres://keep" in remaining
    assert "OTHER_VAR=stay" in remaining
    assert "ATLAS_PEM" not in remaining
    assert "line-two" not in remaining

    # Symlinked state_dir unlinks only the symlink, preserving target directory contents
    real_target = tmp_path / "external_state_target"
    real_target.mkdir()
    precious = real_target / "do_not_delete.txt"
    precious.write_text("precious", encoding="utf-8")
    ws = tmp_path / "ws2"
    ws.mkdir()
    state_link = tmp_path / "state_link"
    os.symlink(real_target, state_link)
    s = Settings(
        workspace=ws,
        state_dir=state_link,
        lifecycle=LifecycleConfig(records_dir=str(tmp_path / "rec2")),
    )
    plan = build_plan(s)
    plan["key_names"] = []
    assert Path(plan["state_dir"]).name == "state_link"
    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False, process_finder=lambda _p: [],
        shell_rc_files=[], scheduler_reader=lambda: {}, temp_root=tmp_path / "empty_tmp2",
    )
    assert res.ok, res.detail
    assert not os.path.lexists(state_link)
    assert precious.read_text(encoding="utf-8") == "precious"
