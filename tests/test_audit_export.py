"""Section 4 (rules 9, 10, 11, 14): activity kinds and a content-free export."""
from __future__ import annotations

import csv
import io
import json
import time

import pytest
from fastapi.testclient import TestClient

from atlas.audit import write
from atlas.config import Settings


def _settings(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    return Settings(workspace=ws, state_dir=tmp_path / "state")


def _client(settings, monkeypatch):
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    from atlas.interfaces.web import build_app

    app = build_app(settings)
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    return app, client, {"Authorization": "Bearer " + app.state.auth.token}


def _record(tool, **extra):
    row = dict(ts=time.time(), tool=tool, verdict="allow", reason="requires confirmation",
               surface="web", approval=None, session_id="session-secret-id")
    row.update(extra)
    return row


# Rule 9: the export is content-free. Security guard.
def test_export_drops_arguments_paths_ids_and_formulae(tmp_path):
    from atlas.audit_export import build_export

    settings = _settings(tmp_path)
    secret_name = "sk-" + ("b" * 24)
    write(settings, _record("fs_write", reason="/Users/sam/.ssh/id_rsa needs confirm"),
          {secret_name: "sk-" + ("c" * 24), "path": "=cmd"})
    write(settings, _record("=HYPERLINK(\"http://evil\")", verdict="deny"), {"note": "x"})
    filename, body = build_export(settings, now=lambda: __import__("datetime").datetime(2026, 12, 4, tzinfo=__import__("datetime").timezone.utc))
    text = body.decode("utf-8")
    assert secret_name not in text
    assert "id_rsa" not in text
    assert ".ssh" not in text
    assert "session-secret-id" not in text
    assert "<str:" not in text
    assert "an unknown tool" in text
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0] == ["When", "Kind of action", "Tool", "Decision", "How it was decided",
                       "Where from", "How long"]
    assert all("_" not in cell for cell in rows[0])
    for row in rows[1:]:
        for cell in row:
            assert not cell[:1] in "=+-@", cell
    assert "\r\n" in text
    again = list(csv.reader(io.StringIO(text.replace("\r\n", "\n"))))
    assert again == rows
    assert filename == "activity-2026-12-04.csv"
    saved = (settings.state_dir / "audit.jsonl").read_text(encoding="utf-8")
    assert "activity_export" in saved or "Activity export" in saved


def test_a_tampered_reason_stays_a_fixed_category(tmp_path):
    from datetime import datetime, timezone

    from atlas.audit_export import build_export

    settings = _settings(tmp_path)
    planted = 'policy: =1+1\n/Users/sam/.ssh/id_rsa, secret'
    _name, body = build_export(
        settings,
        records=[
            _record("fs_write", reason="policy: confirm", ts=2),
            _record("fs_write", reason=planted, ts=1),
        ],
        now=lambda: datetime(2026, 12, 4, tzinfo=timezone.utc),
    )
    text = body.decode("utf-8")
    assert "policy: confirm" in text
    assert "=1+1" not in text
    assert "id_rsa" not in text
    assert "secret" not in text
    rows = list(csv.reader(io.StringIO(text)))
    decided = [row[4] for row in rows[1:]]
    assert decided == ["policy: confirm", "policy decision"]
    for row in rows[1:]:
        for cell in row:
            assert "\n" not in cell and "," not in cell


def test_export_is_computer_only(tmp_path, monkeypatch):
    settings = _settings(tmp_path)
    write(settings, _record("fs_write"), {"path": "notes/a.txt"})
    _app, client, auth = _client(settings, monkeypatch)
    computer = client.get("/api/audit/export", headers=auth)
    assert computer.status_code == 200
    assert "Kind of action" in computer.text
    from atlas.interfaces.web_auth import _PHONE_COMPUTER_ONLY_READS, _PHONE_FORBIDDEN_PREFIXES
    assert "/api/audit/export" in _PHONE_COMPUTER_ONLY_READS
    assert "/api/audit/export" not in _PHONE_FORBIDDEN_PREFIXES

    from atlas.phone.devices import PhoneStore, phone_db_path

    (settings.state_dir / "phone-manifest.json").write_text(json.dumps(
        {"version": 1, "enabled": True, "private_name": "my-mac.tailscale123.ts.net",
         "cockpit_port": 8765}), encoding="utf-8")
    sid = PhoneStore(phone_db_path(settings)).create_session("Test phone", now=time.time())
    phone = client.get("/api/audit/export", headers={
        "Host": "my-mac.tailscale123.ts.net",
        "Cookie": f"atlas_phone={sid}",
        "Authorization": "",
    })
    assert phone.status_code == 403
    assert "Kind of action" not in phone.text


# Rule 11: kind= is exact, and paging still works.
def test_kind_filter_is_exact_and_pages(tmp_path, monkeypatch):
    settings = _settings(tmp_path)
    write(settings, _record("fs_write", ts=30), {"path": "newer"})
    write(settings, _record("fs_write", ts=10), {"path": "older"})
    write(settings, _record("shell_run", ts=20), {"command": "echo"})
    write(settings, _record("web_fetch", ts=25), {"url": "https://example.test"})
    _app, client, auth = _client(settings, monkeypatch)
    files = client.get("/api/audit", params={"kind": "files"}, headers=auth).json()["records"]
    assert [r["tool"] for r in files] == ["fs_write", "fs_write"]
    assert [r["ts"] for r in files] == [30, 10]
    programs = client.get("/api/audit", params={"kind": "programs"}, headers=auth).json()["records"]
    assert [r["tool"] for r in programs] == ["shell_run"]
    bad = client.get("/api/audit", params={"kind": "payroll"}, headers=auth)
    assert bad.status_code == 400
    assert "kind" in bad.json()["detail"].lower() or "action" in bad.json()["detail"].lower()
    assert "_" not in bad.json()["detail"]
    page = client.get("/api/audit", params={"kind": "files", "before": 20}, headers=auth).json()["records"]
    assert [r["ts"] for r in page] == [10]


def test_export_and_filter_stay_fast_on_a_long_log(tmp_path, fastest):
    from atlas.audit_export import build_export, select_kind

    settings = _settings(tmp_path)
    records = [_record("fs_write" if i % 2 == 0 else "shell_run", ts=i) for i in range(10_000)]
    for row in records:
        write(settings, row, {"path": "x" * 40})

    def run():
        chosen = select_kind(records, "files")
        assert len(chosen) == 5_000
        _name, body = build_export(settings, records=records)
        assert b"Kind of action" in body

    assert fastest(run, tries=3) < 1.0
