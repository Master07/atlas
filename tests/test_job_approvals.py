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
    approval_id = request(
        settings, "fs_write", {"path": "secret.txt", "content": "TOP SECRET"}, "confirm", 30
    )
    pending = list_pending(settings)
    assert [r["id"] for r in pending] == [approval_id]
    assert pending[0]["tool"] == "fs_write"
    stored = (settings.state_dir / "job_approvals.json").read_text()
    assert "TOP SECRET" not in stored
    assert "secret.txt" not in stored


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
