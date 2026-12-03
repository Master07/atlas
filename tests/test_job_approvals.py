from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from atlas.approvals import Confirmation
from atlas.config import Settings
from atlas.job_approvals import list_pending, request, resolve, status, wait


def make_settings(tmp_path: Path) -> Settings:
    return Settings(workspace=tmp_path, state_dir=tmp_path / "state")


def test_request_is_pending_and_redacts_args(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    secret = "sk-" + ("d" * 24)
    approval_id = request(
        settings, "fs_write", {"path": "notes.txt", "content": secret}, "confirm", 30
    )
    pending = list_pending(settings)
    assert [r["id"] for r in pending] == [approval_id]
    assert pending[0]["tool"] == "fs_write"
    assert pending[0]["args"]["path"] == "notes.txt"
    stored = (settings.state_dir / "job_approvals.json").read_text()
    assert secret not in stored
    assert "*" * len(secret) in stored
    assert "notes.txt" in stored


def test_resolve_allows_and_is_idempotent(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    approval_id = request(settings, "fs_write", {}, "r", 30)
    assert resolve(settings, approval_id, "allow") is True
    assert status(settings, approval_id) == "allow"
    assert resolve(settings, approval_id, "allow") is False
    assert list_pending(settings) == []


def test_resolve_unknown_is_false(tmp_path: Path) -> None:
    assert resolve(make_settings(tmp_path), "missing", "deny") is False


def test_invalid_decision_raises(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        resolve(make_settings(tmp_path), "x", "maybe")


def test_wait_returns_when_resolved(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    approval_id = request(settings, "fs_write", {}, "r", 5)

    def approve() -> None:
        time.sleep(0.05)
        resolve(settings, approval_id, "allow")

    thread = threading.Thread(target=approve)
    thread.start()
    assert wait(settings, approval_id, 2, poll=0.02) == "allow"
    thread.join(timeout=5)


def test_wait_expires(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    approval_id = request(settings, "fs_write", {}, "r", 0.2)
    assert wait(settings, approval_id, 0.3, poll=0.05) == "expired"
    assert status(settings, approval_id) == "expired"


def test_job_confirm_true_when_approved(monkeypatch, tmp_path: Path) -> None:
    from atlas import scheduler

    settings = Settings(workspace=tmp_path, state_dir=tmp_path / "state", approval_timeout=5)
    monkeypatch.setattr(scheduler, "queue_wait", lambda *args, **kwargs: "allow")
    confirmation = Confirmation(tool="fs_write", question="q", args={"path": "x"}, reason="r")
    assert scheduler.job_confirm(settings, confirmation) is True


def test_job_confirm_false_when_denied(monkeypatch, tmp_path: Path) -> None:
    from atlas import scheduler

    settings = Settings(workspace=tmp_path, state_dir=tmp_path / "state", approval_timeout=5)
    monkeypatch.setattr(scheduler, "queue_wait", lambda *args, **kwargs: "deny")
    confirmation = Confirmation(tool="fs_write", question="q", args={}, reason="r")
    assert scheduler.job_confirm(settings, confirmation) is False


def test_a_scheduled_write_and_a_message_show_every_value(monkeypatch, tmp_path: Path) -> None:
    """The job card carries each argument. The activity log still stores shapes only."""
    import json

    from atlas import scheduler
    from atlas.audit import read
    from atlas.job_approvals import get, list_pending

    monkeypatch.setattr(scheduler, "build_client", lambda *a, **k: None)
    monkeypatch.setattr(scheduler, "deliver", lambda *_a, **_k: False)
    monkeypatch.setattr(scheduler, "queue_wait", lambda *_a, **_k: "deny")
    workspace = tmp_path / "ws"
    workspace.mkdir()
    settings = Settings(workspace=workspace, state_dir=tmp_path / "state", job_approvals=True)
    settings.approval_timeout = 30
    settings.policy.include_cwd = False
    target = workspace / "report.txt"
    content = "the quarterly numbers"
    scheduler._job_agent(settings, "Morning notes")._execute("fs_write", {
        "path": str(target), "content": content, "overwrite": False,
    })
    write = list_pending(settings)[-1]
    assert write["args"]["path"] == str(target)
    assert write["args"]["content"] == content
    assert write["args"]["overwrite"] is False

    scheduler.job_confirm(settings, Confirmation(
        tool="imessage_send",
        question="Send a Messages text to Ada?",
        args={"to": "Ada", "text": "meet at the station\nbring the notes", "service": "auto"},
        reason="requires confirmation",
    ))
    message = list_pending(settings)[-1]
    assert message["tool"] == "imessage_send"
    assert message["args"]["to"] == "Ada"
    assert message["args"]["text"] == "meet at the station\nbring the notes"
    assert message["args"]["service"] == "auto"

    secret = "sk-" + ("c" * 24)
    scheduler.job_confirm(settings, Confirmation(
        tool="fs_write",
        question="Save this text?",
        args={"path": str(target), "content": secret, "overwrite": True},
        reason="requires confirmation",
    ))
    masked = get(settings, list_pending(settings)[-1]["id"])
    dumped = json.dumps(masked["args"])
    assert secret not in dumped
    assert masked["args"]["content"] == "*" * len(secret)
    assert masked["args"]["path"] == str(target)
    assert masked["args"]["overwrite"] is True

    log = (settings.state_dir / "audit.jsonl").read_text(encoding="utf-8")
    assert content not in log
    assert secret not in log
    assert "<str:" in log
    logged = [row for row in read(settings, limit=20) if row.get("tool") == "fs_write"]
    assert logged
    assert all(isinstance(value, str) and value.startswith("<") for value in logged[0]["args"].values())
