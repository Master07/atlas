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


def test_a_scheduled_job_is_named_in_the_export(tmp_path):
    from atlas.audit_export import build_export

    settings = _settings(tmp_path)
    _name, body = build_export(settings, records=[
        _record("shell_run", surface="job", reason="policy: confirm", duration_ms=5, ts=1),
    ], known_tools={"shell_run"})
    rows = list(csv.reader(io.StringIO(body.decode("utf-8"))))
    assert rows[1][5] == "A scheduled job"


def test_a_damaged_log_does_not_stop_the_export_or_the_filter(tmp_path, monkeypatch):
    """A bad timestamp, duration, tool or value is skipped, and the rest is still exported."""
    from atlas.audit_export import build_export

    settings = _settings(tmp_path)
    damaged = [
        {"ts": 1e309, "tool": "fs_write", "verdict": "allow", "surface": "web", "duration_ms": 10},
        {"ts": 1e20, "tool": "fs_write", "verdict": "allow", "surface": "web", "duration_ms": 10},
        {"ts": 5, "tool": 123, "verdict": "allow", "surface": "web", "duration_ms": 10},
        {"ts": 4, "tool": "fs_write", "verdict": [], "surface": {}, "duration_ms": -1e309},
        {"ts": 2, "tool": "fs_write", "verdict": "allow", "surface": "web", "duration_ms": 12,
         "reason": "policy: confirm"},
    ]
    log = settings.state_dir / "audit.jsonl"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("\n".join(json.dumps(row) for row in damaged) + "\n", encoding="utf-8")
    _app, client, auth = _client(settings, monkeypatch)
    listed = client.get("/api/audit", headers=auth, params={"kind": "files"})
    assert listed.status_code == 200, listed.text
    exported = client.get("/api/audit/export", headers=auth)
    assert exported.status_code == 200, exported.text
    assert "12 ms" in exported.text
    assert "not recorded" in exported.text

    _name, body = build_export(settings, records=[
        {"ts": float("inf"), "tool": "fs_write", "verdict": "allow", "surface": "web", "duration_ms": 1},
        {"ts": 1e20, "tool": "fs_write", "verdict": "allow", "surface": "web", "duration_ms": 1},
        {"ts": 1, "tool": 123, "verdict": "allow", "surface": "web", "duration_ms": 1},
        {"ts": 1, "tool": "fs_write", "verdict": [], "surface": "web", "duration_ms": 1},
        {"ts": 1, "tool": "fs_write", "verdict": "allow", "surface": {}, "duration_ms": 1},
        {"ts": 1, "tool": "fs_write", "verdict": "allow", "surface": "web", "duration_ms": float("nan")},
        {"ts": 1, "tool": "fs_write", "verdict": "allow", "surface": "web", "duration_ms": float("-inf")},
    ], known_tools={"fs_write"})
    text = body.decode("utf-8")
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[1][0] == "not recorded"  # infinite timestamp
    assert rows[2][0] == "not recorded"  # timestamp the clock cannot hold
    assert rows[3][2] == "an unknown tool"  # tool is not text
    assert rows[4][3] == "not recorded"  # decision is not text
    assert rows[5][5] == "not recorded"  # where from is not text
    assert rows[6][6] == "not recorded"  # duration is not a number
    assert rows[7][6] == "not recorded"


def test_an_oversized_json_integer_duration_is_not_recorded(tmp_path, monkeypatch):
    """A duration parsed from JSON as a huge integer must not stop the export."""
    settings = _settings(tmp_path)
    huge = -(10 ** 400)
    rows = [
        {"ts": 3, "tool": "fs_write", "verdict": "allow", "surface": "web",
         "reason": "policy: confirm", "duration_ms": 12},
        {"ts": 2, "tool": "fs_write", "verdict": "allow", "surface": "web",
         "reason": "policy: confirm", "duration_ms": huge},
    ]
    log = settings.state_dir / "audit.jsonl"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    loaded = json.loads(log.read_text(encoding="utf-8").splitlines()[1])
    assert type(loaded["duration_ms"]) is int
    assert loaded["duration_ms"] == huge
    _app, client, auth = _client(settings, monkeypatch)
    exported = client.get("/api/audit/export", headers=auth)
    assert exported.status_code == 200, exported.text
    text = exported.text
    assert str(huge) not in text
    parsed = list(csv.reader(io.StringIO(text)))
    durations = [row[-1] for row in parsed[1:]]
    assert "12 ms" in durations
    assert "not recorded" in durations


def test_a_nested_non_finite_number_still_lists_the_activity(tmp_path, monkeypatch):
    """A NaN or an infinity nested inside a record must not stop the activity list."""
    settings = _settings(tmp_path)
    log = settings.state_dir / "audit.jsonl"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text(
        '{"ts": 10, "tool": "fs_write", "verdict": "allow", "args": {"x": NaN, "n": 1.5},'
        ' "bag": [1, NaN, {"y": Infinity}]}\n',
        encoding="utf-8",
    )
    _app, client, auth = _client(settings, monkeypatch)
    listed = client.get("/api/audit", headers=auth)
    assert listed.status_code == 200, listed.text
    assert "NaN" not in listed.text
    assert "Infinity" not in listed.text
    record = listed.json()["records"][0]
    assert record["tool"] == "fs_write"
    assert "x" not in record["args"]
    assert record["args"]["n"] == 1.5
    assert record["bag"] == [1, {}]
