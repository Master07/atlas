"""L2d tests: Step 7 'prove nothing is left' positive + planted-leftover negative suite and cockpit status."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from atlas import audit, secrets as secrets_mod
from atlas.config import Settings
from atlas.employees.contracts import OffboardHookResult, OffboardHooks
from atlas.lifecycle import suspension
from atlas.lifecycle.file_record import record_file_write
from atlas.lifecycle.offboard import run_offboard
from atlas.lifecycle.offboard_ops import verify_nothing_left
from atlas.lifecycle.offboard_plan import build_plan, freeze_plan
from atlas.lifecycle.records_volume import VolumeProbeInfo, write_volume_pin


def _settings(tmp_path: Path) -> Settings:
    ws = tmp_path / "ws"
    st = tmp_path / "state"
    rec = tmp_path / "records"
    ws.mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    s = Settings(workspace=ws, state_dir=st)
    s.lifecycle.records_dir = str(rec)
    return s


def _clean_offboard_to_step6(tmp_path: Path, **plan_kwargs):
    """Run Steps 1–6 cleanly so Step 7 can be tested with individual planted leftovers."""
    from atlas.lifecycle.offboard_ops import (
        export_archive,
        prepare_accounts,
        revoke_and_test_keys,
        stop_everything,
        wipe_targets,
    )

    s = _settings(tmp_path)
    audit.write(s, {"ts": 1000.0, "session_id": "s1", "surface": "cli",
                    "tool": "fs_read", "verdict": "allow", "reason": "safe"}, {})
    created = s.workspace / "atlas_created.txt"
    created.write_text("atlas output", encoding="utf-8")
    record_file_write(s, created, existed_before=False)

    plan = build_plan(s, **plan_kwargs)
    plan["key_names"] = ["TELEGRAM_BOT_TOKEN"]
    hooks = OffboardHooks.noop()
    frozen, plan_path = freeze_plan(s, plan)
    assert stop_everything(s, frozen, plan_path, hooks=hooks, port_checker=lambda _h, _p: False, process_finder=lambda _p: []).ok
    assert revoke_and_test_keys(s, frozen, plan_path, hooks=hooks, key_tester=lambda _n: (401, "ok")).ok
    assert prepare_accounts(s, frozen, plan_path, hooks=hooks).ok
    assert export_archive(s, frozen, plan_path).ok
    assert wipe_targets(s, frozen, plan_path, hooks=hooks).ok
    return s, frozen, plan_path, created


def test_step7_passes_on_clean_single_install(tmp_path: Path):
    s = _settings(tmp_path)
    audit.write(s, {"ts": 1000.0, "session_id": "s1", "surface": "cli",
                    "tool": "fs_read", "verdict": "allow", "reason": "safe"}, {})
    plan = build_plan(s)
    plan["key_names"] = []
    res = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        port_checker=lambda _h, _p: False,
        process_finder=lambda _p: [],
        shell_rc_files=[],
        temp_root=tmp_path / "empty_tmp",
    )
    assert res.ok is True, res.detail
    assert res.plan["status"] == "complete"
    assert res.plan["stages"]["verify_nothing_left"]["status"] == "done"


@pytest.mark.parametrize(
    "leftover_kind",
    [
        "legacy_dir",
        "atlas_created_file",
        "usage_reappeared",
        "keychain_item",
        "shell_rc_key",
        "running_process",
        "open_port",
        "service_remaining",
        "account_remaining",
        "startup_entry",
        "temp_folder",
        "volume_noowners",
    ],
)
def test_planted_leftover_fails_step7_and_keeps_resume_refused(tmp_path: Path, monkeypatch, leftover_kind: str):
    s, frozen, plan_path, created = _clean_offboard_to_step6(tmp_path)
    empty_tmp = tmp_path / "clean_tmp"
    empty_tmp.mkdir()
    hooks = OffboardHooks.noop()
    port_checker = lambda _h, _p: False
    process_finder = lambda _p: []
    rc_files: list[Path] = []
    startup_entries: list[dict] = []
    pin_path = None
    probe_fn = None
    require_ext = False

    if leftover_kind == "legacy_dir":
        leg = tmp_path / "legacy_atlas"
        leg.mkdir()
        frozen["locations"]["legacy_dirs"] = [str(leg)]
    elif leftover_kind == "atlas_created_file":
        created.write_text("stray file", encoding="utf-8")
    elif leftover_kind == "usage_reappeared":
        udir = tmp_path / "control" / "usage"
        udir.mkdir(parents=True)
        frozen["managed"]["usage_dir"] = str(udir)
    elif leftover_kind == "keychain_item":
        class FakeKeyring:
            def get_password(self, service, name):
                return "still-there" if name == "TELEGRAM_BOT_TOKEN" else None
        monkeypatch.setattr(secrets_mod, "_keyring", lambda: FakeKeyring())
    elif leftover_kind == "shell_rc_key":
        zshrc = tmp_path / ".zshrc"
        zshrc.write_text("export TELEGRAM_BOT_TOKEN=123:abc\n", encoding="utf-8")
        rc_files = [zshrc]
    elif leftover_kind == "running_process":
        process_finder = lambda _p: [99999]
    elif leftover_kind == "open_port":
        port_checker = lambda _h, _p: True
    elif leftover_kind == "service_remaining":
        class BadServiceHook:
            def stop_and_unload(self, fp):
                return OffboardHookResult(ok=True)
            def verify_removed(self, fp):
                return OffboardHookResult(ok=False, detail="dev.atlas.emp.juno still loaded")
        hooks = OffboardHooks(
            service_hook=BadServiceHook(),
            broker_hook=hooks.broker_hook,
            signing_hook=hooks.signing_hook,
            account_hook=hooks.account_hook,
        )
    elif leftover_kind == "account_remaining":
        class BadAccountHook:
            def prepare_removal_commands(self, fp):
                return ()
            def verify_removed(self, fp):
                return OffboardHookResult(ok=False, detail="_atlas_juno user still exists")
        hooks = OffboardHooks(
            service_hook=hooks.service_hook,
            broker_hook=hooks.broker_hook,
            signing_hook=hooks.signing_hook,
            account_hook=BadAccountHook(),
        )
    elif leftover_kind == "startup_entry":
        hook_file = s.workspace / ".git" / "hooks" / "post-commit"
        hook_file.parent.mkdir(parents=True, exist_ok=True)
        hook_file.write_text("#!/bin/sh\n", encoding="utf-8")
        startup_entries = [{"path": str(hook_file)}]
    elif leftover_kind == "temp_folder":
        (empty_tmp / "atlas-tool-stray123").mkdir()
    elif leftover_kind == "volume_noowners":
        pin_path = tmp_path / "records-volume.json"
        write_volume_pin(pin_path, volume_uuid="UUID-1", mount_point="/Volumes/External_SSD")
        require_ext = True
        probe_fn = lambda _p: VolumeProbeInfo(
            mounted=True, mount_point="/Volumes/External_SSD",
            volume_uuid="UUID-1", ownership_enabled=False,
        )

    res = verify_nothing_left(
        s, frozen, plan_path,
        hooks=hooks,
        pin_path=pin_path,
        probe_fn=probe_fn,
        require_external_check=require_ext,
        port_checker=port_checker,
        process_finder=process_finder,
        shell_rc_files=rc_files,
        temp_root=empty_tmp,
        startup_entries=startup_entries,
    )
    assert res.ok is False, f"Expected Step 7 to fail for {leftover_kind}"
    assert res.items, f"Expected named leftover items for {leftover_kind}"
    assert frozen["status"] == "in progress"

    # Resume remains refused even after Step 6 deleted state_dir!
    with pytest.raises(suspension.SuspensionError, match="(?i)offboard"):
        suspension.resume(s, "trying to resume with leftover", by="terminal")


def test_cockpit_lifecycle_exposes_readonly_offboarding_status_and_no_trigger_route(tmp_path: Path):
    from atlas.interfaces.web import build_app

    s = _settings(tmp_path)
    plan = build_plan(s)
    freeze_plan(s, plan)

    app = build_app(s)
    client = TestClient(
        app,
        base_url="http://127.0.0.1:8765",
        headers={"Authorization": "Bearer " + app.state.auth.token},
    )

    body = client.get("/api/lifecycle").json()
    assert body["suspended"] is True
    assert body["offboarding"]["active"] is True
    assert body["offboarding"]["status"] == "in progress"
    assert "offboard" in body["offboarding"]["reason"].lower()

    # Single-install cockpit must NEVER expose a route to start/advance offboarding
    assert client.post("/api/lifecycle/offboard", json={}).status_code == 404
    assert client.post("/api/offboard", json={}).status_code == 404
