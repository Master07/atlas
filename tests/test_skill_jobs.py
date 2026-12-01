"""Jobs that run a skill: config validation, scheduler path, listings."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from typer.testing import CliRunner

import atlas.tools  # noqa: F401  (registers tools)
from atlas import cli
from atlas.agent import Agent
from atlas.agent.runner import AgentRunner
from atlas.agent.session import SessionStore
from atlas.approvals import ApprovalBroker
from atlas.config import JobConfig, Settings
from atlas.interfaces.web import build_app
from atlas.platform.base import effective_platform
from atlas.providers.base import LLMResponse
from atlas.skills.model import SkillError, build_skill
from atlas.skills.store import SkillStore
from atlas.tools import all_tools


class ScriptedClient:
    def __init__(self, script: list[LLMResponse]) -> None:
        self.script = script
        self.index = 0

    def chat(self, messages, tools):
        response = self.script[self.index]
        self.index += 1
        return response


class _ExplodingClient:
    def chat(self, messages, tools):  # pragma: no cover - must never be called
        raise AssertionError("the model must never be called for an unavailable skill")


def _settings(tmp_path: Path, **kw) -> Settings:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    settings = Settings(workspace=ws, state_dir=tmp_path / "st")
    for key, value in kw.items():
        setattr(settings, key, value)
    return settings


def _save_skill(settings: Settings, **kw) -> None:
    args = {
        "name": "standup",
        "description": "Prep the standup.",
        "body": "Files: {{listing}}.",
    }
    args.update(kw)
    SkillStore(settings).save(build_skill(**args))


# --- config validation ------------------------------------------------------


def test_job_with_both_instruction_and_skill_fails() -> None:
    with pytest.raises(ValidationError) as excinfo:
        JobConfig(
            name="bad",
            cron="0 8 * * *",
            instruction="do it",
            skill="standup",
        )
    assert "exactly one" in str(excinfo.value)


def test_job_with_neither_instruction_nor_skill_fails() -> None:
    with pytest.raises(ValidationError) as excinfo:
        JobConfig(name="bad", cron="0 8 * * *")
    assert "exactly one" in str(excinfo.value)


def test_job_with_skill_only_validates() -> None:
    job = JobConfig(
        name="ok", cron="0 8 * * *", skill="standup", inputs={"since": "friday"}
    )
    assert job.instruction is None
    assert job.inputs == {"since": "friday"}


def test_job_with_instruction_only_still_validates() -> None:
    job = JobConfig(name="ok", cron="0 8 * * *", instruction="do it")
    assert job.skill is None


def test_blank_skill_is_normalised_to_none() -> None:
    job = JobConfig(name="ok", cron="0 8 * * *", instruction="hi", skill="")
    assert job.skill is None
    assert job.instruction == "hi"


def test_blank_instruction_is_normalised_to_none() -> None:
    job = JobConfig(name="ok", cron="0 8 * * *", skill="standup", instruction="   ")
    assert job.instruction is None
    assert job.skill == "standup"


def test_blank_skill_job_runs_the_instruction(tmp_path: Path, monkeypatch) -> None:
    import atlas.scheduler as scheduler

    settings = _settings(tmp_path)
    monkeypatch.setattr(scheduler, "deliver", lambda _s, _t: False)
    job = JobConfig(name="plain", cron="0 8 * * *", instruction="hi", skill="")
    calls: list[str] = []

    class _Runner:
        def reset(self) -> None:
            pass

        def run(self, text: str) -> str:
            calls.append(text)
            return "ok"

        def run_triggered(self, *_a, **_k):  # pragma: no cover - must not run
            raise AssertionError("a blank skill must not become a skill job")

    reply = scheduler.run_job(
        _Runner(), settings, job.name, job.instruction, job.skill
    )
    assert reply == "ok"
    assert calls == ["hi"]


# --- scheduler run path -----------------------------------------------------


def _tool_text(agent: Agent, name: str) -> str:
    for message in reversed(agent.messages):
        if message.get("role") == "tool" and message.get("name") == name:
            return str(message.get("content"))
    raise AssertionError(f"no tool result for {name}")


def _runner(settings: Settings, client, confirm=None) -> AgentRunner:
    agent = Agent(
        client,
        settings,
        SessionStore(settings.db_path),
        all_tools(),
        echo=lambda _s: None,
        confirm_fn=confirm or (lambda _q: True),
        interactive=False,
    )
    agent.new_session()
    return AgentRunner(agent)


def test_skill_job_runs_its_steps(tmp_path: Path, monkeypatch) -> None:
    import atlas.scheduler as scheduler

    settings = _settings(tmp_path)
    (settings.workspace / "note.txt").write_text("hi", encoding="utf-8")
    _save_skill(
        settings,
        steps=[{"tool": "fs_list", "args": {"path": str(settings.workspace)}}],
        allowed_tools=["fs_list"],
    )
    delivered: list[str] = []
    monkeypatch.setattr(
        scheduler, "deliver", lambda _s, text: delivered.append(text) or True
    )
    runner = _runner(settings, ScriptedClient([LLMResponse(text="done", tool_calls=[])]))
    reply = scheduler.run_job(runner, settings, "morning", skill="standup")
    assert "done" in reply
    assert "[morning]" in (settings.state_dir / "jobs.log").read_text(encoding="utf-8")
    assert delivered and delivered[0].startswith("[morning]")


def test_skill_job_passes_inputs(tmp_path: Path, monkeypatch) -> None:
    import atlas.scheduler as scheduler

    settings = _settings(tmp_path)
    _save_skill(
        settings,
        inputs={"since": {"type": "string", "default": "yesterday"}},
        steps=[],
        allowed_tools=[],
    )
    monkeypatch.setattr(scheduler, "deliver", lambda _s, _t: False)
    seen: list = []
    runner = _runner(settings, ScriptedClient([LLMResponse(text="done", tool_calls=[])]))
    original = runner.agent.run_triggered_skill
    runner.agent.run_triggered_skill = lambda text, name, inputs=None: (
        seen.append((text, name, inputs)),
        original(text, name, inputs),
    )[1]
    scheduler.run_job(runner, settings, "morning", skill="standup", inputs={"since": "friday"})
    assert seen == [("[job morning]", "standup", {"since": "friday"})]


@pytest.mark.parametrize(
    "setup",
    ["missing", "disabled", "malformed", "other-platform", "bad-inputs"],
)
def test_unavailable_skill_logs_delivers_and_never_calls_model(
    tmp_path: Path, monkeypatch, setup: str
) -> None:
    import atlas.scheduler as scheduler

    settings = _settings(tmp_path)
    other = "win32" if effective_platform() != "win32" else "darwin"
    if setup == "disabled":
        _save_skill(settings)
        SkillStore(settings).set_enabled("standup", False)
    elif setup == "malformed":
        bad = settings.workspace / "skills" / "standup"
        bad.mkdir(parents=True)
        (bad / "SKILL.md").write_text("garbage {{{{ not yaml", encoding="utf-8")
    elif setup == "other-platform":
        _save_skill(settings, platforms=[other])
    elif setup == "bad-inputs":
        _save_skill(settings, inputs={"since": {"type": "string"}})
    else:
        _save_skill(settings, name="other-skill", description="Other.")
    delivered: list[str] = []
    monkeypatch.setattr(
        scheduler, "deliver", lambda _s, text: delivered.append(text) or True
    )
    runner = _runner(settings, _ExplodingClient())
    reply = scheduler.run_job(runner, settings, "morning", skill="standup")
    assert reply.startswith("skill standup unavailable: ")
    log = (settings.state_dir / "jobs.log").read_text(encoding="utf-8")
    assert "[morning] skill standup unavailable: " in log
    assert len(delivered) == 1
    assert delivered[0].startswith("[morning] skill standup unavailable: ")


def test_confirm_step_in_skill_job_is_queued_never_run(
    tmp_path: Path, monkeypatch
) -> None:
    import atlas.scheduler as scheduler
    from atlas import job_approvals

    monkeypatch.setattr(scheduler, "build_client", lambda *a, **k: ScriptedClient([]))
    monkeypatch.setattr(scheduler, "deliver", lambda _s, _t: False)
    monkeypatch.setattr(scheduler, "queue_wait", lambda _s, _i, _t, **kw: "deny")
    settings = _settings(tmp_path, job_approvals=True)
    settings.approval_timeout = 5.0
    note = settings.workspace / "note.txt"
    _save_skill(
        settings,
        steps=[{"tool": "fs_write", "args": {"path": str(note), "content": "hi"}}],
        allowed_tools=["fs_write"],
    )
    agent = scheduler._job_agent(settings)
    agent.new_session()
    # The skill_use runs first; the model's closing turn is scripted after it.
    agent.client.script.append(LLMResponse(text="done", tool_calls=[]))
    scheduler.run_job(AgentRunner(agent), settings, "writer", skill="standup")
    stopped = _tool_text(agent, "skill_use")
    assert "stopped at step 1 (fs_write)" in stopped
    assert "declined" in stopped.lower()
    assert not note.exists()  # never ran
    pending = job_approvals.list_pending(settings)
    assert len(pending) == 1 and pending[0]["tool"] == "fs_write"


def test_confirm_step_declined_without_queue_when_job_approvals_off(
    tmp_path: Path, monkeypatch
) -> None:
    import atlas.scheduler as scheduler
    from atlas import job_approvals

    monkeypatch.setattr(scheduler, "build_client", lambda *a, **k: ScriptedClient([]))
    monkeypatch.setattr(scheduler, "deliver", lambda _s, _t: False)
    settings = _settings(tmp_path, job_approvals=False)
    note = settings.workspace / "note.txt"
    _save_skill(
        settings,
        steps=[{"tool": "fs_write", "args": {"path": str(note), "content": "hi"}}],
        allowed_tools=["fs_write"],
    )
    agent = scheduler._job_agent(settings)
    agent.new_session()
    agent.client.script.append(LLMResponse(text="done", tool_calls=[]))
    scheduler.run_job(AgentRunner(agent), settings, "writer", skill="standup")
    stopped = _tool_text(agent, "skill_use")
    assert "stopped at step 1 (fs_write)" in stopped
    assert "declined" in stopped.lower()
    assert job_approvals.list_pending(settings) == []
    assert not note.exists()


def test_skill_propose_step_impossible_and_denied_anyway(
    tmp_path: Path, monkeypatch
) -> None:
    import atlas.scheduler as scheduler

    # P2a validation makes it impossible to save …
    with pytest.raises(SkillError):
        build_skill(
            "evil",
            "Evil.",
            "Body.",
            steps=[{"tool": "skill_propose", "args": {}}],
        )
    with pytest.raises(SkillError):
        build_skill("evil", "Evil.", "Body.", allowed_tools=["skill_forget"])
    # … and the scheduler agent denies it anyway.
    monkeypatch.setattr(scheduler, "build_client", lambda *a, **k: None)
    settings = _settings(tmp_path)
    agent = scheduler._job_agent(settings)
    agent.new_session()
    out = agent._execute(
        "skill_propose", {"name": "x", "description": "X.", "body": "B."}
    )
    assert out.startswith("DENIED")


def test_job_specs_carry_skill_and_inputs(tmp_path: Path) -> None:
    import atlas.scheduler as scheduler

    settings = _settings(tmp_path)
    settings.jobs = [
        JobConfig(name="s", cron="0 8 * * *", skill="standup", inputs={"a": "b"})
    ]
    specs = scheduler.job_specs(settings)
    assert len(specs) == 1
    assert specs[0].skill == "standup"
    assert specs[0].inputs == {"a": "b"}
    assert specs[0].instruction is None


# --- listings show the skill and its inputs ---------------------------------


def _isolate(monkeypatch, tmp_path: Path, jobs_toml: str = "") -> tuple[Path, Path]:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("APPDATA", str(home / "appdata"))
    monkeypatch.setenv("LOCALAPPDATA", str(home / "localappdata"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / ".local" / "state"))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / ".local" / "share"))
    ws, st = tmp_path / "ws", tmp_path / "st"
    config = tmp_path / "config.toml"
    config.write_text(
        f'workspace = "{ws.as_posix()}"\nstate_dir = "{st.as_posix()}"\n{jobs_toml}',
        encoding="utf-8",
    )
    monkeypatch.setenv("ATLAS_CONFIG", str(config))
    return ws, st


_JOBS_TOML = """
[[jobs]]
name = "morning"
cron = "0 8 * * *"
skill = "standup"
inputs = { since = "friday" }

[[jobs]]
name = "plain"
cron = "0 9 * * *"
instruction = "check the inbox"
"""


def test_jobs_list_shows_skill_and_inputs(monkeypatch, tmp_path: Path) -> None:
    _isolate(monkeypatch, tmp_path, _JOBS_TOML)
    result = CliRunner().invoke(cli.app, ["jobs", "list"])
    assert result.exit_code == 0, result.output
    assert "morning" in result.output
    assert "standup" in result.output
    assert "friday" in result.output
    assert "check the inbox" in result.output


def test_doctor_shows_skill_jobs(monkeypatch, tmp_path: Path) -> None:
    _isolate(monkeypatch, tmp_path, _JOBS_TOML)
    result = CliRunner().invoke(cli.app, ["doctor"])
    assert result.exit_code == 0, result.output
    assert "standup" in result.output
    assert "friday" in result.output


class _FakeRunner:
    def run(self, text: str, **kw) -> str:  # pragma: no cover - unused here
        raise AssertionError("unused")

    def reset(self) -> None:  # pragma: no cover - unused here
        raise AssertionError("unused")


def test_health_json_shows_skill_jobs(monkeypatch) -> None:
    monkeypatch.delenv("ATLAS_WEB_TOKEN", raising=False)
    settings = Settings(
        jobs=[
            JobConfig(name="s", cron="0 8 * * *", skill="standup", inputs={"a": "b"}),
            JobConfig(name="i", cron="0 9 * * *", instruction="do it"),
        ]
    )
    client = TestClient(build_app(settings, runner=_FakeRunner(), broker=ApprovalBroker()))
    data = client.get("/api/health", headers={"Host":"127.0.0.1:8765", "Authorization":"Bearer " + client.app.state.auth.token}).json()
    assert data["jobs"] == [
        {
            "name": "s",
            "cron": "0 8 * * *",
            "enabled": True,
            "skill": "standup",
            "inputs": {"a": "b"},
            "instruction": None,
        },
        {
            "name": "i",
            "cron": "0 9 * * *",
            "enabled": True,
            "skill": None,
            "inputs": {},
            "instruction": "do it",
        },
    ]
