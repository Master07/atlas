"""L1 section 5: suspend and resume from the terminal, the cockpit and Telegram."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from atlas.config import Settings
from atlas.interfaces.web import build_app
from atlas.lifecycle import suspension as sus
from atlas.providers.base import LLMResponse


class Client:
    model, base_url = "test-model", "http://127.0.0.1:11434"

    def __init__(self):
        self.chats = 0

    def chat(self, messages, tools):
        self.chats += 1
        return LLMResponse(text="hi", tool_calls=[])


@pytest.fixture
def settings(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    return Settings(workspace=ws, state_dir=tmp_path / "state")


def test_terminal_suspend_status_resume(settings, monkeypatch):
    import atlas.cli as cli

    monkeypatch.setattr(cli, "load_settings", lambda: settings)
    run = CliRunner()
    monkeypatch.setattr(cli, "_at_terminal", lambda: True)  # a person at a terminal
    out = run.invoke(cli.app, ["suspend", "--reason", "lunch"])
    assert out.exit_code == 0 and "Atlas is suspended" in out.output and sus.status(settings).by == "terminal"
    assert "Suspended" in run.invoke(cli.app, ["status"]).output
    assert run.invoke(cli.app, ["resume", "--reason", " "]).exit_code == 1  # a reason is required
    assert run.invoke(cli.app, ["resume", "--reason", "back"]).exit_code == 0 and not sus.is_suspended(settings)
    assert "Running" in run.invoke(cli.app, ["status"]).output


def test_telegram_can_suspend_but_never_resume(settings):
    from atlas.interfaces.telegram import RESUME_REFUSAL, suspend_reply

    assert "Atlas is suspended: on the bus" in suspend_reply(settings, ["on", "the", "bus"])
    assert sus.status(settings).by == "telegram"
    assert "can't be resumed from Telegram" in RESUME_REFUSAL
    with pytest.raises(sus.SuspensionError):
        sus.resume(settings, "ok", by="telegram")


@pytest.fixture
def cockpit(settings, monkeypatch):
    client = Client()
    monkeypatch.setattr("atlas.interfaces.web.build_client", lambda *a, **k: client)
    app = build_app(settings)
    with TestClient(app, base_url="http://127.0.0.1:8765",
                    headers={"Authorization": "Bearer " + app.state.auth.token}) as c:
        yield app, c, client


def test_cockpit_suspend_refuses_runs_and_resumes_with_a_reason(cockpit, settings):
    app, c, client = cockpit
    sid = c.post("/api/sessions").json()["id"]
    r = c.post("/api/lifecycle/suspend", json={"reason": "checking something"})
    assert r.status_code == 200 and r.json()["suspended"] and r.json()["by"] == "cockpit"
    run = c.post(f"/api/sessions/{sid}/run", json={"text": "hello"})
    assert run.status_code == 423 and "Atlas is suspended (checking something)" in run.json()["detail"]
    t = c.post("/api/tasks", json={"title": "T", "goal": "g"}).json()
    assert c.post(f"/api/tasks/{t['id']}/start").status_code == 423
    assert c.get(f"/api/sessions/{sid}").status_code == 200  # reading still works
    assert c.post("/api/lifecycle/resume", json={}).status_code == 400
    assert c.post("/api/lifecycle/resume", json={"reason": "all good"}).json()["suspended"] is False
    assert c.post(f"/api/sessions/{sid}/run", json={"text": "hello"}).status_code == 202
    assert any(e["kind"] == "lifecycle" for e in app.state.bus.ring)


def test_cockpit_lifecycle_needs_the_login(cockpit):
    app, c, client = cockpit
    anon = TestClient(app, base_url="http://127.0.0.1:8765")
    assert anon.post("/api/lifecycle/suspend", json={"reason": "x"}).status_code == 401
    assert anon.post("/api/lifecycle/resume", json={"reason": "x"}).status_code == 401
    assert c.get("/api/lifecycle").json()["budget"]["budget_usd"] == 20


def test_atlas_resume_without_a_terminal_is_refused(settings, monkeypatch):
    import atlas.cli as cli

    monkeypatch.setattr(cli, "load_settings", lambda: settings)
    sus.suspend(settings, "stop", by="cockpit")
    out = CliRunner().invoke(cli.app, ["resume", "--reason", "a script says so"])
    assert out.exit_code == 1 and "needs a person at a terminal" in out.output and sus.is_suspended(settings)


def test_a_command_atlas_runs_cant_resume_it(settings):
    import sys

    from atlas.browser.actions import using_settings
    from atlas.tools.shell import shell_run

    settings.policy.shell_sandbox = "off"  # even with the sandbox off
    sus.suspend(settings, "stop", by="cockpit")
    script = ("from atlas.config import Settings; from atlas.lifecycle import suspension as s; "
              f"s.resume(Settings(workspace={str(settings.workspace)!r}, state_dir={str(settings.state_dir)!r}), "
              "'the model says so', by='terminal')")
    import os
    env_path = os.pathsep.join([os.path.abspath("src"), os.environ.get("PYTHONPATH", "")])
    with using_settings(settings):
        out = shell_run(f"PYTHONPATH={env_path} {sys.executable} -c \"{script}\"", cwd=str(settings.workspace))
    assert "can't resume it" in out and sus.is_suspended(settings)


def test_voice_records_transcribes_and_speaks_nothing_while_suspended(settings, monkeypatch):
    import atlas.interfaces.voice as voice

    calls = []
    answers = iter(["", ""])

    def fake_input(_prompt):
        try:
            return next(answers)
        except StopIteration:
            raise EOFError

    monkeypatch.setattr("builtins.input", fake_input)
    monkeypatch.setattr(voice, "record_until_silence", lambda *a, **k: calls.append("record"))
    monkeypatch.setattr(voice, "transcribe_file", lambda *a, **k: calls.append("transcribe") or "hello")
    monkeypatch.setattr(voice, "speak_text", lambda *a, **k: calls.append("speak"))
    monkeypatch.setattr(voice, "build_client", lambda *a, **k: Client(), raising=False)
    monkeypatch.setattr(voice, "check_voice", lambda s: None)  # no microphone tools needed (Linux CI has no ffmpeg)
    sus.suspend(settings, "quiet please", by="cockpit")
    voice.run_voice(settings)
    assert calls == []


def test_a_scheduled_jobs_waiting_approval_is_withdrawn_on_suspension(settings):
    import threading as _t
    import time as _time

    from atlas import job_approvals

    approval_id = job_approvals.request(settings, "fs_write", {"path": "x"}, "asks", 60)
    out = []
    t = _t.Thread(target=lambda: out.append(job_approvals.wait(
        settings, approval_id, 60, poll=0.05, cancelled=lambda: sus.is_suspended(settings))))
    t.start()
    _time.sleep(0.2)
    sus.suspend(settings, "stop the job", by="cockpit")
    t.join(3)
    assert out == ["withdrawn"] and job_approvals.status(settings, approval_id) == "withdrawn"


def test_telegram_handles_suspend_while_a_message_is_still_running(settings, monkeypatch):
    from types import SimpleNamespace

    import atlas.interfaces.telegram as telegram
    from atlas.config import TelegramConfig

    s = settings.model_copy(update={"telegram": TelegramConfig(enabled=True, allow_users=[111])})
    monkeypatch.setattr(telegram, "get_secret", lambda *a, **k: "dummy")
    monkeypatch.setattr(telegram, "_build_agent", lambda settings: SimpleNamespace(new_session=lambda: None))
    app = telegram.build_application(s)
    messages = [h for group in app.handlers.values() for h in group if type(h).__name__ == "MessageHandler"]
    assert messages and all(h.block is False for h in messages)
