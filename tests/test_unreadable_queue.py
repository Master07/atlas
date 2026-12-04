"""A damaged scheduled-approval file must not take down anything else.

The file stays as it was. Readers carry on and say so in one plain sentence.
A change to the list still refuses, so nothing overwrites the file.
"""
from __future__ import annotations

import json
import os
from datetime import date
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from atlas.approvals import Approval, ApprovalBroker, Confirmation
from atlas.config import JobConfig, Settings
from atlas.interfaces.web import build_app
from atlas.job_approvals import complete_pending, request, resolve

NOTE = "The scheduled-job approvals could not be read."
MARKER = "pinecone-marker"


def _settings(tmp_path: Path) -> Settings:
    workspace = tmp_path / "ws"
    workspace.mkdir(parents=True, exist_ok=True)
    return Settings(
        workspace=workspace,
        state_dir=tmp_path / "state",
        jobs=[JobConfig(name="Morning notes", cron="0 9 * * *", instruction="Summarise the day")],
    )


def _damage(path: Path, kind: str) -> bytes:
    """Leave a bad file in place. Returns the bytes that must survive."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if kind == "damaged":
        raw = f'NOT JSON {MARKER}'.encode()
    else:
        raw = json.dumps([{"id": "kept", "note": MARKER}]).encode()
    path.write_bytes(raw)
    os.chmod(path, 0o600)
    if kind == "unreadable":
        os.chmod(path, 0o000)
        with pytest.raises(OSError):
            path.read_bytes()
    return raw


def _unchanged(path: Path, original: bytes, kind: str) -> None:
    if kind == "unreadable":
        os.chmod(path, 0o600)
    assert path.read_bytes() == original


def _client(monkeypatch, settings: Settings, broker: ApprovalBroker) -> tuple[TestClient, dict]:
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    app = build_app(settings, broker=broker)
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    return client, {"Authorization": "Bearer " + app.state.auth.token}


def _live_broker() -> tuple[ApprovalBroker, str]:
    broker = ApprovalBroker(timeout=60)
    approval = Approval(
        id="livecard1",
        surface="web",
        confirmation=Confirmation(
            tool="fs_write",
            question="Save the notes?",
            args={"path": "notes.txt", "content": "likes tea"},
        ),
    )
    broker._pending[approval.id] = approval
    return broker, approval.id


@pytest.mark.parametrize("kind", ["damaged", "unreadable"])
def test_readers_carry_on_and_a_live_card_stays_decidable(tmp_path, monkeypatch, kind) -> None:
    settings = _settings(tmp_path)
    settings.memory_file.write_text("likes tea\n", encoding="utf-8")
    path = settings.state_dir / "job_approvals.json"
    original = _damage(path, kind)
    broker, live_id = _live_broker()
    client, auth = _client(monkeypatch, settings, broker)
    try:
        listed = client.get("/api/approvals", headers=auth)
        assert listed.status_code == 200, listed.text
        body = listed.json()
        assert body["note"] == NOTE
        assert MARKER not in listed.text
        assert "Traceback" not in listed.text
        assert any(card["id"] == live_id for card in body["live"])
        assert body["jobs"] == []
        assert body["memory"] == []

        decided = client.post(
            f"/api/approvals/{live_id}", json={"decision": "allow"}, headers=auth)
        assert decided.status_code == 200, decided.text
        assert broker._pending[live_id].decision == "allow"

        missing = client.post(
            "/api/approvals/not-live", json={"decision": "deny"}, headers=auth)
        assert missing.status_code == 503, missing.text
        assert missing.json()["detail"] == NOTE
        assert MARKER not in missing.text

        memory = client.get("/api/memory", headers=auth)
        assert memory.status_code == 200, memory.text
        remembered = memory.json()
        assert remembered["text"] == "likes tea\n"
        assert remembered["proposal_pending"] is False
        assert remembered["note"] == NOTE
        assert MARKER not in memory.text

        jobs = client.get("/api/jobs", headers=auth)
        assert jobs.status_code == 200, jobs.text
        listed_jobs = jobs.json()
        assert listed_jobs["note"] == NOTE
        assert listed_jobs["jobs"][0]["name"] == "Morning notes"
        assert listed_jobs["jobs"][0]["waiting"] == []
        assert MARKER not in jobs.text
    finally:
        if kind == "unreadable" and path.exists():
            os.chmod(path, 0o600)
    _unchanged(path, original, kind)


@pytest.mark.parametrize("kind", ["damaged", "unreadable"])
def test_notifier_still_checks_the_budget_and_a_suspension(tmp_path, kind) -> None:
    from atlas.notifier import DesktopNotifier
    from atlas.tasks.store import TaskStore

    settings = _settings(tmp_path)
    path = settings.state_dir / "job_approvals.json"
    original = _damage(path, kind)
    sent: list[tuple[str, str]] = []
    seen: list[str] = []

    def budget(_settings):
        seen.append("budget")
        return {"warn": True}

    notifier = DesktopNotifier(
        settings, TaskStore(settings),
        notify_fn=lambda title, body: sent.append((title, body)) or True,
        budget_status_fn=budget,
    )
    try:
        assert notifier.tick() == 1
        assert seen == ["budget"]
        assert any("budget" in title.lower() for title, _body in sent)
        record = {
            "suspended": True, "since": 1.0, "reason": "checking", "by": "cockpit",
            "trigger": "", "history": [], "count": 1,
        }
        (settings.state_dir / "suspension.json").write_text(json.dumps(record), encoding="utf-8")
        assert notifier.tick() == 1
        assert any("suspended" in title.lower() for title, _body in sent)
    finally:
        if kind == "unreadable" and path.exists():
            os.chmod(path, 0o600)
    _unchanged(path, original, kind)


def _isolate(monkeypatch, tmp_path: Path) -> tuple[Path, Path]:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("APPDATA", str(home / "appdata"))
    monkeypatch.setenv("LOCALAPPDATA", str(home / "localappdata"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / ".local" / "state"))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / ".local" / "share"))
    workspace, state = tmp_path / "ws", tmp_path / "st"
    workspace.mkdir(parents=True, exist_ok=True)
    config = tmp_path / "config.toml"
    config.write_text(
        f'workspace = "{workspace.as_posix()}"\nstate_dir = "{state.as_posix()}"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("ATLAS_CONFIG", str(config))
    return workspace, state


@pytest.mark.parametrize("kind", ["damaged", "unreadable"])
@pytest.mark.parametrize("args", [
    ["approvals", "list"],
    ["approvals", "show", "missing"],
    ["approvals", "allow", "missing"],
    ["approvals", "deny", "missing"],
])
def test_approvals_command_says_the_queue_could_not_be_read(tmp_path, monkeypatch, kind, args) -> None:
    from atlas import cli

    _workspace, state = _isolate(monkeypatch, tmp_path)
    path = state / "job_approvals.json"
    original = _damage(path, kind)
    try:
        result = CliRunner().invoke(cli.app, args)
    finally:
        if kind == "unreadable" and path.exists():
            os.chmod(path, 0o600)
    assert result.exit_code != 0
    assert NOTE in result.output
    assert "Traceback" not in result.output
    assert MARKER not in result.output
    _unchanged(path, original, kind)


@pytest.mark.parametrize("kind", ["damaged", "unreadable"])
def test_unattended_memory_says_the_queue_could_not_be_read(tmp_path, monkeypatch, kind) -> None:
    from atlas import cli
    from atlas.memory_maintenance import HEADER
    from atlas.providers.base import LLMResponse

    class FakeClient:
        def chat(self, messages, tools):
            return LLMResponse(text=f"{HEADER}\n- likes tea\n", tool_calls=[])

    workspace, state = _isolate(monkeypatch, tmp_path)
    (workspace / "memory").mkdir(parents=True, exist_ok=True)
    (workspace / "memory" / f"{date.today().isoformat()}.md").write_text(
        "- a note from today\n", encoding="utf-8")
    (workspace / "MEMORY.md").write_text(f"{HEADER}\n- old\n", encoding="utf-8")
    path = state / "job_approvals.json"
    original = _damage(path, kind)
    monkeypatch.setattr(cli, "build_client", lambda *args, **kwargs: FakeClient())
    try:
        result = CliRunner().invoke(cli.app, ["maintain-memory", "--unattended"])
    finally:
        if kind == "unreadable" and path.exists():
            os.chmod(path, 0o600)
    assert result.exit_code != 0
    assert NOTE in result.output
    assert "Traceback" not in result.output
    assert MARKER not in result.output
    _unchanged(path, original, kind)


@pytest.mark.parametrize("kind", ["damaged", "unreadable"])
def test_a_change_still_refuses_and_leaves_the_file(tmp_path, kind) -> None:
    settings = _settings(tmp_path)
    path = settings.state_dir / "job_approvals.json"
    original = _damage(path, kind)
    try:
        with pytest.raises(ValueError, match="could not be read"):
            request(settings, "fs_write", {"path": "notes.txt"}, "confirm", 30)
        with pytest.raises(ValueError, match="could not be read"):
            resolve(settings, "missing", "deny")
        with pytest.raises(ValueError, match="could not be read"):
            complete_pending(settings, "missing", "allow")
    finally:
        if kind == "unreadable" and path.exists():
            os.chmod(path, 0o600)
    _unchanged(path, original, kind)
