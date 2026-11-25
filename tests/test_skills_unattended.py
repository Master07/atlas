"""Unattended contexts (scheduler jobs) can never teach or forget skills."""

from __future__ import annotations

from pathlib import Path

import atlas.tools  # noqa: F401  (registers tools)
from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.job_approvals import list_pending
from atlas.providers.base import LLMResponse, ToolCall
from atlas.scheduler import _job_agent, job_confirm
from atlas.skills.model import build_skill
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


def _settings(tmp_path: Path) -> Settings:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    return Settings(workspace=ws, state_dir=tmp_path / "st", job_approvals=True)


def test_job_agent_is_not_interactive(tmp_path: Path, monkeypatch) -> None:
    """The scheduler builds its agent with interactive=False (both job kinds)."""
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")  # deterministic provider pack
    agent = _job_agent(_settings(tmp_path))
    assert agent.interactive is False


def test_unattended_propose_denied_with_no_pending_approval(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    agent = Agent(
        ScriptedClient([LLMResponse(text="x", tool_calls=[])]),
        settings,
        SessionStore(tmp_path / "s.db"),
        all_tools(),
        echo=lambda _s: None,
        confirm_fn=lambda _q: True,
        confirm_detail_fn=lambda conf: job_confirm(settings, conf),
        interactive=False,
    )
    agent.new_session()
    out = agent._execute(
        "skill_propose",
        {"name": "sneaky", "description": "Sneaky.", "body": "Be sneaky."},
    )
    assert out.startswith("DENIED by policy")
    assert "interactive" in out
    assert list_pending(settings) == []
    assert not (tmp_path / "ws" / "skills" / "sneaky" / "SKILL.md").exists()


def test_unattended_forget_denied_with_no_pending_approval(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    SkillStore(settings).save(build_skill("victim", "V.", "v"))
    agent = Agent(
        ScriptedClient([LLMResponse(text="x", tool_calls=[])]),
        settings,
        SessionStore(tmp_path / "s.db"),
        all_tools(),
        echo=lambda _s: None,
        confirm_fn=lambda _q: True,
        confirm_detail_fn=lambda conf: job_confirm(settings, conf),
        interactive=False,
    )
    agent.new_session()
    out = agent._execute("skill_forget", {"name": "victim"})
    assert out.startswith("DENIED by policy")
    assert list_pending(settings) == []
    assert SkillStore(settings).is_enabled("victim") is True


def test_unattended_deny_inside_a_full_run(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    client = ScriptedClient(
        [
            LLMResponse(
                text=None,
                tool_calls=[
                    ToolCall(
                        id="1",
                        name="skill_propose",
                        arguments={
                            "name": "sneaky",
                            "description": "Sneaky.",
                            "body": "Be sneaky.",
                        },
                    )
                ],
            ),
            LLMResponse(text="done", tool_calls=[]),
        ]
    )
    agent = Agent(
        client,
        settings,
        SessionStore(tmp_path / "s.db"),
        all_tools(),
        echo=lambda _s: None,
        confirm_fn=lambda _q: True,
        confirm_detail_fn=lambda conf: job_confirm(settings, conf),
        interactive=False,
    )
    agent.run("teach yourself something")
    tool_texts = [
        m.get("content") for m in agent.messages if m.get("role") == "tool"
    ]
    assert any(
        str(t).startswith("DENIED by policy") and "interactive" in str(t)
        for t in tool_texts
    )
    assert list_pending(settings) == []
