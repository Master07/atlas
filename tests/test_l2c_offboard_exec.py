"""Failing-first tests for E1 L2c: audit hash chain, offboard Steps 2–6 & 8, crash re-run, and purge."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import tarfile
from pathlib import Path

import pytest

from atlas import audit
from atlas.config import Settings
from atlas.employees.contracts import OffboardHookResult, OffboardHooks
from atlas.lifecycle.file_record import record_file_write


def _settings(tmp_path: Path) -> Settings:
    ws = tmp_path / "ws"
    st = tmp_path / "state"
    rec = tmp_path / "records"
    ws.mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    s = Settings(workspace=ws, state_dir=st)
    s.lifecycle.records_dir = str(rec)
    s.log_max_bytes = 2000  # rotates once during 12 entries, keeping all 12 across .1 + current
    return s


def test_audit_hash_chain_links_across_rotation_and_detects_tampering(tmp_path: Path):
    s = _settings(tmp_path)
    for i in range(12):
        audit.write(s, {"ts": 1000.0 + i, "session_id": "s1", "surface": "cli",
                        "tool": "fs_read", "verdict": "allow", "reason": "safe"}, {"path": f"/tmp/f{i}"})

    # Rotation should have produced both audit.jsonl.1 and audit.jsonl
    assert (s.state_dir / "audit.jsonl").is_file()
    assert (s.state_dir / "audit.jsonl.1").is_file()

    ok, detail, count, first_h, last_h = audit.verify_chain(s)
    assert ok is True, detail
    assert count >= 12
    assert first_h and last_h and first_h != last_h

    # Tamper with one line in audit.jsonl -> verify_chain must fail!
    p = s.state_dir / "audit.jsonl"
    lines = p.read_text(encoding="utf-8").splitlines()
    row = json.loads(lines[-1])
    row["verdict"] = "deny"
    lines[-1] = json.dumps(row)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok2, detail2, *_ = audit.verify_chain(s)
    assert ok2 is False
    assert "hash" in detail2.lower() or "chain" in detail2.lower()


def test_step3_revocation_requires_raw_401_and_supports_kept_keys(tmp_path: Path):
    from atlas.lifecycle.offboard_ops import revoke_and_test_keys
    from atlas.lifecycle.offboard_plan import build_plan, freeze_plan

    s = _settings(tmp_path)
    plan = build_plan(s, keep_keys=["OPENAI_API_KEY"])
    plan["key_names"] = ["OPENAI_API_KEY", "TELEGRAM_BOT_TOKEN"]
    frozen, plan_path = freeze_plan(s, plan)

    # HTTP 403 must FAIL Step 3 (only raw HTTP 401 proves revocation)
    res_403 = revoke_and_test_keys(
        s, frozen, plan_path,
        hooks=OffboardHooks.noop(),
        key_tester=lambda name: (403, "forbidden"),
    )
    assert res_403.ok is False
    assert "401" in res_403.detail or "403" in res_403.detail

    # HTTP 401 for non-kept key + kept key marked kept -> PASSES
    res_401 = revoke_and_test_keys(
        s, frozen, plan_path,
        hooks=OffboardHooks.noop(),
        key_tester=lambda name: (401, "unauthorized"),
    )
    assert res_401.ok is True
    assert frozen["key_results"]["OPENAI_API_KEY"]["status"] == "kept"
    assert frozen["key_results"]["TELEGRAM_BOT_TOKEN"]["status"] == "revoked"
    assert frozen["key_results"]["TELEGRAM_BOT_TOKEN"]["http_status"] == 401


def test_export_scrubs_secrets_browser_symlinks_and_sqlite_and_tampered_archive_stops_wipe(tmp_path: Path):
    from atlas.lifecycle.offboard_ops import export_archive, wipe_targets
    from atlas.lifecycle.offboard_plan import build_plan, freeze_plan
    from atlas.providers.errors import register_secret

    s = _settings(tmp_path)
    secret_val = "sk-atlas-export-secret-9988776655"
    register_secret(secret_val)

    # Create workspace files: one Atlas-created, one pre-existing user file, one symlink to outside
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("do not copy or delete", encoding="utf-8")

    atlas_file = s.workspace / "atlas_made.txt"
    atlas_file.write_text(f"report with {secret_val} and email alice@example.com", encoding="utf-8")
    record_file_write(s, atlas_file, existed_before=False)

    user_file = s.workspace / "my_file.txt"
    user_file.write_text("user content", encoding="utf-8")
    record_file_write(s, user_file, existed_before=True)

    link = s.workspace / "outside_link.txt"
    link.symlink_to(outside)

    # Browser cookies (must NEVER enter archive)
    (s.browser_dir).mkdir(parents=True, exist_ok=True)
    (s.browser_dir / "Cookies").write_text("session-cookie-secret", encoding="utf-8")

    # SQLite sessions.db with a secret value
    conn = sqlite3.connect(s.db_path)
    conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, content TEXT)")
    conn.execute("INSERT INTO messages (content) VALUES (?)", (f"hello {secret_val}",))
    conn.commit()
    conn.close()

    # Audit log
    audit.write(s, {"ts": 1000.0, "session_id": "s1", "surface": "cli",
                    "tool": "fs_write", "verdict": "allow", "reason": "confirm"}, {})

    plan = build_plan(s)
    frozen, plan_path = freeze_plan(s, plan)

    exp_res = export_archive(s, frozen, plan_path, scrub_pii=True)
    assert exp_res.ok is True, exp_res.detail
    archive_path = Path(frozen["archive"]["path"])
    assert archive_path.is_file()

    # Inspect archive contents
    with tarfile.open(archive_path, "r:gz") as tf:
        names = tf.getnames()
        assert "manifest.json" in names
        assert not any("Cookies" in n or "browser" in n for n in names)
        assert not any(n.endswith(".db") for n in names)  # DB exported as scrubbed text, not raw .db
        all_text = ""
        for member in tf.getmembers():
            if member.isfile():
                fh = tf.extractfile(member)
                if fh is not None:
                    all_text += fh.read().decode("utf-8", errors="replace")
        assert secret_val not in all_text
        assert "alice@example.com" not in all_text
        assert "do not copy or delete" not in all_text

    # Tamper with archive -> wipe_targets MUST abort before deleting anything!
    orig_bytes = archive_path.read_bytes()
    archive_path.write_bytes(orig_bytes + b"tampered")
    bad_wipe = wipe_targets(s, frozen, plan_path, hooks=OffboardHooks.noop())
    assert bad_wipe.ok is False
    assert "checksum" in bad_wipe.detail.lower()
    assert atlas_file.exists()  # nothing deleted!

    # Restore valid archive -> wipe deletes atlas_file & state_dir, preserves user_file & outside target!
    archive_path.write_bytes(orig_bytes)
    good_wipe = wipe_targets(s, frozen, plan_path, hooks=OffboardHooks.noop())
    assert good_wipe.ok is True, good_wipe.detail
    assert not atlas_file.exists()
    assert user_file.exists()
    assert outside.exists() and outside.read_text(encoding="utf-8") == "do not copy or delete"
    # Audit logs moved to records_dir with checksums recorded
    rec_dir = Path(frozen["records_dir"])
    assert (rec_dir / "audit.jsonl").is_file()
    assert frozen["audit_checksums"].get("audit.jsonl")


def test_managed_hooks_order_quiesce_before_revoke_and_sign_certificate(tmp_path: Path):
    from atlas.lifecycle.offboard import run_offboard
    from atlas.lifecycle.offboard_plan import build_plan

    s = _settings(tmp_path)
    audit.write(s, {"ts": 1000.0, "session_id": "s1", "surface": "cli",
                    "tool": "fs_read", "verdict": "allow", "reason": "safe"}, {})
    calls: list[str] = []

    class TrackingServiceHook:
        def stop_and_unload(self, frozen_plan):
            calls.append("service.stop_and_unload")
            return OffboardHookResult(ok=True)

        def verify_removed(self, frozen_plan):
            calls.append("service.verify_removed")
            return OffboardHookResult(ok=True)

    class TrackingBrokerHook:
        def quiesce_and_seal(self, employee_id, frozen_plan):
            calls.append(f"broker.quiesce_and_seal:{employee_id}")
            return OffboardHookResult(ok=True)

        def revoke_all_leases(self, employee_id, frozen_plan):
            calls.append(f"broker.revoke_all_leases:{employee_id}")
            return OffboardHookResult(ok=True)

        def remove_mirrors(self, employee_id, frozen_plan):
            calls.append(f"broker.remove_mirrors:{employee_id}")
            return OffboardHookResult(ok=True)

    class TrackingSigningHook:
        def sign_offboard_certificate(self, employee_id, certificate):
            calls.append(f"signing.sign:{employee_id}")
            return OffboardHookResult(ok=True, detail="ed25519-sig")

    class TrackingAccountHook:
        def prepare_removal_commands(self, frozen_plan):
            calls.append("account.prepare_removal_commands")
            return ("sudo dscl . -delete /Users/_atlas_juno",)

        def verify_removed(self, frozen_plan):
            calls.append("account.verify_removed")
            return OffboardHookResult(ok=True)

    hooks = OffboardHooks(
        service_hook=TrackingServiceHook(),
        broker_hook=TrackingBrokerHook(),
        signing_hook=TrackingSigningHook(),
        account_hook=TrackingAccountHook(),
    )
    tombstones = tmp_path / "control" / "offboarded-ids.jsonl"

    plan = build_plan(s, employee="juno", employee_id="emp-juno-42")
    result = run_offboard(
        s, plan, hooks=hooks, tombstones_path=tombstones,
        key_tester=lambda _name: (401, "ok"),
        port_checker=lambda _h, _p: False,
        process_finder=lambda _plan: [],
    )
    assert result.ok is True, result.detail
    assert result.plan["status"] == "complete"
    # Strict ordering: quiesce_and_seal BEFORE revoke_all_leases BEFORE remove_mirrors BEFORE sign
    assert calls.index("broker.quiesce_and_seal:emp-juno-42") < calls.index("broker.revoke_all_leases:emp-juno-42")
    assert calls.index("broker.revoke_all_leases:emp-juno-42") < calls.index("broker.remove_mirrors:emp-juno-42")
    assert calls.index("broker.remove_mirrors:emp-juno-42") < calls.index("signing.sign:emp-juno-42")
    rec_dir = Path(result.plan["records_dir"])
    assert (rec_dir / "certificate.json").is_file()
    assert (rec_dir / "certificate.md").is_file()
    assert "emp-juno-42" in tombstones.read_text(encoding="utf-8")


def test_records_purge_deletes_only_expired_and_logs_to_purge_ledger(tmp_path: Path):
    from atlas.lifecycle.offboard_ops import purge_expired_records
    from atlas.lifecycle.offboard_plan import PURGE_LEDGER_FILENAME

    rec_root = tmp_path / "records"
    expired_dir = rec_root / "juno" / "emp-old-1"
    fresh_dir = rec_root / "juno" / "emp-new-2"
    expired_dir.mkdir(parents=True)
    fresh_dir.mkdir(parents=True)

    (expired_dir / "offboarding.json").write_text(json.dumps({
        "status": "complete", "target_id": "emp-old-1", "employee": "juno", "delete_by": "2020-01-01",
    }), encoding="utf-8")
    (fresh_dir / "offboarding.json").write_text(json.dumps({
        "status": "complete", "target_id": "emp-new-2", "employee": "juno", "delete_by": "2099-01-01",
    }), encoding="utf-8")

    purged = purge_expired_records(rec_root, today="2026-12-06")
    assert len(purged) == 1
    assert purged[0]["target_id"] == "emp-old-1"
    assert not expired_dir.exists()
    assert fresh_dir.exists()
    ledger = rec_root / PURGE_LEDGER_FILENAME
    assert ledger.is_file()
    assert "emp-old-1" in ledger.read_text(encoding="utf-8")


def test_crash_and_rerun_resumes_from_first_unfinished_stage(tmp_path: Path):
    from atlas.lifecycle.offboard import run_offboard
    from atlas.lifecycle.offboard_plan import build_plan

    s = _settings(tmp_path)
    audit.write(s, {"ts": 1000.0, "session_id": "s1", "surface": "cli",
                    "tool": "fs_read", "verdict": "allow", "reason": "safe"}, {})
    plan = build_plan(s)
    plan["key_names"] = ["TELEGRAM_BOT_TOKEN"]

    # First run fails at Step 3 (simulated 403 / interrupted before export)
    r1 = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        key_tester=lambda _n: (403, "still active"),
        port_checker=lambda _h, _p: False,
        process_finder=lambda _p: [],
        shell_rc_files=[],
        temp_root=tmp_path / "empty_tmp",
    )
    assert r1.ok is False
    assert r1.stage == "revoke_keys"
    assert r1.plan["status"] == "in progress"
    assert r1.plan["stages"]["stop_everything"]["status"] == "done"

    # Second run resumes from the same frozen plan and completes cleanly
    r2 = run_offboard(
        s, plan, hooks=OffboardHooks.noop(),
        key_tester=lambda _n: (401, "revoked"),
        port_checker=lambda _h, _p: False,
        process_finder=lambda _p: [],
        shell_rc_files=[],
        temp_root=tmp_path / "empty_tmp",
    )
    assert r2.ok is True, r2.detail
    assert r2.plan["status"] == "complete"
    assert r2.plan_path == r1.plan_path
