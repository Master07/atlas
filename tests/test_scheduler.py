from __future__ import annotations

import json
from pathlib import Path

import httpx

from atlas.config import HeartbeatConfig, JobConfig, Settings, TelegramConfig
from atlas.scheduler import (
    DEFAULT_HEARTBEAT_PROMPT,
    deliver,
    heartbeat_prompt,
    job_specs,
    run_heartbeat,
    run_job,
    should_surface,
)


class _FakeRunner:
    def __init__(self, reply: str = "done") -> None:
        self.calls: list[str] = []
        self.resets = 0
        self.reply = reply

    def run(self, text: str) -> str:
        self.calls.append(text)
        return self.reply

    def reset(self) -> None:
        self.resets += 1


def test_should_surface() -> None:
    assert should_surface("HEARTBEAT_OK") is False
    assert should_surface("something happened") is True
    assert should_surface(None) is False
    assert should_surface("   ") is False


def test_heartbeat_prompt_default_and_override() -> None:
    assert heartbeat_prompt(Settings()) == DEFAULT_HEARTBEAT_PROMPT
    assert heartbeat_prompt(Settings(heartbeat=HeartbeatConfig(prompt="custom"))) == "custom"


def test_job_specs_includes_enabled_jobs_and_heartbeat() -> None:
    settings = Settings(
        jobs=[
            JobConfig(name="a", cron="0 8 * * *", instruction="do a"),
            JobConfig(name="b", cron="0 9 * * *", instruction="do b", enabled=False),
        ],
        heartbeat=HeartbeatConfig(enabled=True, every_minutes=15),
    )
    specs = job_specs(settings)
    assert [s.id for s in specs] == ["job:a", "heartbeat"]
    assert specs[1].kind == "interval" and specs[1].spec == "15"


def test_run_job_resets_logs_and_returns(tmp_path: Path) -> None:
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    runner = _FakeRunner()
    assert run_job(runner, settings, "test", "do it") == "done"
    assert runner.calls == ["do it"]
    assert runner.resets == 1  # fresh context per scheduled run
    assert "[test] done" in (tmp_path / "state" / "jobs.log").read_text()
    assert not (settings.workspace / "jobs.log").exists()


def test_run_heartbeat_suppresses_ok(tmp_path: Path) -> None:
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    runner = _FakeRunner(reply="HEARTBEAT_OK")
    assert run_heartbeat(runner, settings) == "HEARTBEAT_OK"
    assert runner.resets == 1
    assert not (tmp_path / "state" / "heartbeat.log").exists()


def test_run_heartbeat_logs_when_noteworthy(tmp_path: Path) -> None:
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    runner = _FakeRunner(reply="urgent: server down")
    run_heartbeat(runner, settings)
    assert "urgent" in (tmp_path / "state" / "heartbeat.log").read_text()


def test_deliver_noop_when_telegram_disabled() -> None:
    assert deliver(Settings(), "hi") is False


def test_deliver_noop_without_token(monkeypatch) -> None:
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    settings = Settings(telegram=TelegramConfig(enabled=True, allow_users=[1]))
    assert deliver(settings, "hi") is False


def test_deliver_posts_to_allowed_users(monkeypatch) -> None:
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "tok")
    settings = Settings(telegram=TelegramConfig(enabled=True, allow_users=[111, 222]))
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert "/bottok/sendMessage" in str(request.url)
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    assert deliver(settings, "job result", client=client) is True
    assert [body["chat_id"] for body in seen] == [111, 222]
    assert seen[0]["text"] == "job result"


def test_invalid_cron_reports_job_name() -> None:
    import pytest

    from atlas.scheduler import build_scheduler

    settings = Settings(jobs=[JobConfig(name="bad", cron="x y z", instruction="i")])
    with pytest.raises(ValueError) as excinfo:
        build_scheduler(settings, agent=object())
    assert "bad" in str(excinfo.value)


# --- C5: a confirm-level tool in a job queues a job approval -------------------


def _job_settings(tmp_path: Path) -> Settings:
    ws = tmp_path / "ws"
    ws.mkdir()
    settings = Settings(workspace=ws, state_dir=tmp_path / "state", job_approvals=True)
    settings.approval_timeout = 30.0
    settings.policy.include_cwd = False
    return settings


def test_c5_job_agent_queues_pending_approval_for_confirm_tool(tmp_path: Path, monkeypatch) -> None:
    import atlas.scheduler as scheduler
    from atlas import job_approvals

    monkeypatch.setattr(scheduler, "build_client", lambda *a, **k: None)
    delivered: list[str] = []
    monkeypatch.setattr(scheduler, "deliver", lambda _s, text: delivered.append(text))
    waited: list[str] = []
    monkeypatch.setattr(
        scheduler, "queue_wait", lambda _s, approval_id, _t, **kw: (waited.append(approval_id), "deny")[1]
    )
    settings = _job_settings(tmp_path)

    agent = scheduler._job_agent(settings)
    result = agent._execute("shell_run", {"command": "echo hi"})

    pending = job_approvals.list_pending(settings)
    assert len(pending) == 1, result
    assert pending[0]["tool"] == "shell_run"
    assert waited == [pending[0]["id"]]
    assert any(pending[0]["id"] in text for text in delivered)
    assert "not approved" in result.lower()


def test_c5_job_agent_without_job_approvals_declines_without_queueing(
    tmp_path: Path, monkeypatch
) -> None:
    import atlas.scheduler as scheduler
    from atlas import job_approvals

    monkeypatch.setattr(scheduler, "build_client", lambda *a, **k: None)
    settings = _job_settings(tmp_path)
    settings.job_approvals = False

    result = scheduler._job_agent(settings)._execute("shell_run", {"command": "echo hi"})

    assert job_approvals.list_pending(settings) == []
    assert "not approved" in result.lower()
