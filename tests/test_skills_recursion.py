"""F6: skill recursion is refused, tool exceptions become ERROR results."""

from __future__ import annotations

from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.providers.base import LLMResponse
from atlas.skills.model import build_skill
from atlas.skills.store import SkillStore
from atlas.tools import get_tool
from atlas.tools.base import Tool


class ScriptedClient:
    def __init__(self, script: list[LLMResponse]) -> None:
        self.script = script
        self.index = 0

    def chat(self, messages, tools):
        response = self.script[self.index]
        self.index += 1
        return response


@pytest.fixture()
def chain_tool():
    """Register a fake re-entrant tool (removed again after the test)."""
    from atlas.tools.base import _REGISTRY

    box: dict = {}

    def run(name: str) -> str:
        return box["agent"]._execute("skill_use", {"name": name})

    tool = Tool(
        name="chain",
        description="fake re-entrant tool (offline)",
        parameters={"type": "object", "properties": {"name": {"type": "string"}}},
        risk="safe",
        func=run,
    )
    _REGISTRY["chain"] = tool
    try:
        yield box, tool
    finally:
        _REGISTRY.pop("chain", None)


def _agent(tmp_path: Path, extra: list[Tool] | None = None) -> Agent:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    settings = Settings(workspace=ws, state_dir=tmp_path / "st")
    tools = [
        get_tool("skill_use"),
        get_tool("skill_propose"),
        get_tool("skill_forget"),
    ]
    agent = Agent(
        ScriptedClient([LLMResponse(text="x", tool_calls=[])]),
        settings,
        SessionStore(tmp_path / "s.db"),
        tools + (extra or []),
        echo=lambda _s: None,
        confirm_fn=lambda _q: True,
    )
    agent.new_session()
    return agent


def _chained_agent(tmp_path: Path, chain_tool) -> Agent:
    box, tool = chain_tool
    agent = _agent(tmp_path, extra=[tool])
    box["agent"] = agent
    return agent


def _save(agent: Agent, name: str, target: str | None) -> None:
    steps = [{"tool": "chain", "args": {"name": target}}] if target else []
    SkillStore(agent.settings).save(
        build_skill(name, f"{name}.", f"body of {name}", steps=steps)
    )


def test_self_recursive_skill_use_is_refused(tmp_path: Path, chain_tool) -> None:
    agent = _chained_agent(tmp_path, chain_tool)
    _save(agent, "loopy", "loopy")
    out = agent._execute("skill_use", {"name": "loopy"})
    assert "ERROR skill recursion" in out
    assert agent._skill_stack == []


def test_mutual_recursion_is_refused(tmp_path: Path, chain_tool) -> None:
    agent = _chained_agent(tmp_path, chain_tool)
    _save(agent, "aaa", "bbb")
    _save(agent, "bbb", "aaa")
    out = agent._execute("skill_use", {"name": "aaa"})
    assert "ERROR skill recursion" in out
    assert agent._skill_stack == []


def test_three_deep_succeeds_but_four_deep_is_refused(
    tmp_path: Path, chain_tool
) -> None:
    agent = _chained_agent(tmp_path, chain_tool)
    _save(agent, "s1", "s2")
    _save(agent, "s2", "s3")
    _save(agent, "s3", None)  # terminal
    out = agent._execute("skill_use", {"name": "s1"})
    assert "skill recursion" not in out
    assert out == "body of s1"
    # All three levels really ran.
    assert agent._turn_tools == [
        "skill_use",
        "chain",
        "skill_use",
        "chain",
        "skill_use",
    ]

    _save(agent, "s3", "s4")
    _save(agent, "s4", None)
    out = agent._execute("skill_use", {"name": "s1"})
    assert "ERROR skill recursion" in out
    assert agent._skill_stack == []


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (OSError("disk full"), "ERROR OSError: disk full"),
        (RecursionError("boom"), "ERROR RecursionError: boom"),
    ],
)
def test_unexpected_tool_exception_becomes_error_result(
    tmp_path: Path, monkeypatch, error: Exception, expected: str
) -> None:
    from atlas.skills.store import SkillStore as Store

    agent = _agent(tmp_path)

    def boom(self, skill) -> int:
        raise error

    monkeypatch.setattr(Store, "save", boom)
    out = agent._execute(
        "skill_propose", {"name": "x", "description": "d.", "body": "b"}
    )
    assert out == expected


def test_keyboard_interrupt_still_propagates(tmp_path: Path) -> None:
    def run() -> str:
        raise KeyboardInterrupt

    boom = Tool(
        name="boom",
        description="fake interrupting tool",
        parameters={"type": "object", "properties": {}},
        risk="safe",
        func=run,
    )
    agent = _agent(tmp_path, extra=[boom])
    with pytest.raises(KeyboardInterrupt):
        agent._execute("boom", {})


def test_stack_and_narrowing_reset_when_run_raises(tmp_path: Path) -> None:
    class ExplodingClient:
        def chat(self, messages, tools):
            raise RuntimeError("boom")

    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    settings = Settings(workspace=ws, state_dir=tmp_path / "st")
    agent = Agent(
        ExplodingClient(),
        settings,
        SessionStore(tmp_path / "s.db"),
        [get_tool("skill_use")],
        echo=lambda _s: None,
        confirm_fn=lambda _q: True,
    )
    SkillStore(settings).save(
        build_skill("demo", "Demo.", "Do it.", allowed_tools=["fs_read"])
    )
    agent.new_session()
    agent._execute("skill_use", {"name": "demo"})
    assert agent._narrowed is not None
    with pytest.raises(RuntimeError):
        agent.run("go")
    assert agent._narrowed is None
    assert agent._active_skill is None
    assert agent._skill_stack == []
