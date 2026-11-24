"""Tool narrowing while a skill is active."""

from __future__ import annotations

from pathlib import Path

import atlas.tools  # noqa: F401  (registers tools)
from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.providers.base import LLMResponse, ToolCall
from atlas.skills.model import build_skill
from atlas.skills.store import SkillStore
from atlas.tools import all_tools


class ScriptedClient:
    def __init__(self, script: list[LLMResponse]) -> None:
        self.script = script
        self.index = 0
        self.seen_specs: list[list] = []

    def chat(self, messages, tools):
        self.seen_specs.append(list(tools))
        response = self.script[self.index]
        self.index += 1
        return response


def _agent(tmp_path: Path, client) -> Agent:
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    (tmp_path / "ws").mkdir(parents=True, exist_ok=True)
    return Agent(
        client,
        settings,
        SessionStore(tmp_path / "s.db"),
        all_tools(),
        echo=lambda _s: None,
        confirm_fn=lambda _q: True,
    )


def _save(agent: Agent, **kw) -> str:
    args = {"name": "demo", "description": "Demo.", "body": "Do it."}
    args.update(kw)
    SkillStore(agent.settings).save(build_skill(**args))
    return args["name"]


def test_specs_only_contain_allowed_tools_while_active(tmp_path: Path) -> None:
    client = ScriptedClient(
        [
            LLMResponse(
                text=None,
                tool_calls=[
                    ToolCall(id="1", name="skill_use", arguments={"name": "demo"})
                ],
            ),
            LLMResponse(text="done", tool_calls=[]),
        ]
    )
    agent = _agent(tmp_path, client)
    _save(agent, allowed_tools=["fs_read", "fs_list"])
    agent.run("go")
    # First turn: full set. Second turn (skill active): narrowed to allowed + skill_use.
    assert len(client.seen_specs) == 2
    full = {s.name for s in client.seen_specs[0]}
    narrowed = {s.name for s in client.seen_specs[1]}
    assert "shell_run" in full
    assert narrowed == {"fs_read", "fs_list", "skill_use"}


def test_execute_refuses_hidden_tool_by_name(tmp_path: Path) -> None:
    agent = _agent(tmp_path, ScriptedClient([LLMResponse(text="x", tool_calls=[])]))
    _save(agent, allowed_tools=["fs_read"])
    agent.new_session()
    out = agent._execute("skill_use", {"name": "demo"})
    assert "ERROR" not in out
    refused = agent._execute("shell_run", {"command": "echo hi"})
    assert refused.startswith("DENIED")
    assert "outside allowed_tools" in refused
    # ... but an allowed tool still passes the narrowing check.
    allowed = agent._execute("fs_read", {"path": str(tmp_path / "ws" / "nope.txt")})
    assert not allowed.startswith("DENIED by skill")


def test_full_set_returns_on_next_run(tmp_path: Path) -> None:
    client = ScriptedClient(
        [
            LLMResponse(
                text=None,
                tool_calls=[
                    ToolCall(id="1", name="skill_use", arguments={"name": "demo"})
                ],
            ),
            LLMResponse(text="first", tool_calls=[]),
            LLMResponse(text="second", tool_calls=[]),
        ]
    )
    agent = _agent(tmp_path, client)
    _save(agent, allowed_tools=["fs_read"])
    agent.run("go")
    assert {s.name for s in client.seen_specs[1]} == {"fs_read", "skill_use"}
    agent.run("again")
    assert {s.name for s in client.seen_specs[2]} == {
        s.name for s in client.seen_specs[0]
    }
    assert "shell_run" in {s.name for s in client.seen_specs[2]}


def test_skill_without_allowed_tools_does_not_narrow(tmp_path: Path) -> None:
    client = ScriptedClient(
        [
            LLMResponse(
                text=None,
                tool_calls=[
                    ToolCall(id="1", name="skill_use", arguments={"name": "demo"})
                ],
            ),
            LLMResponse(text="done", tool_calls=[]),
        ]
    )
    agent = _agent(tmp_path, client)
    _save(agent)  # no allowed_tools
    agent.run("go")
    assert {s.name for s in client.seen_specs[1]} == {
        s.name for s in client.seen_specs[0]
    }


def test_nested_skill_use_only_narrows_further(tmp_path: Path) -> None:
    agent = _agent(tmp_path, ScriptedClient([LLMResponse(text="x", tool_calls=[])]))
    _save(agent, name="outer", allowed_tools=["fs_read", "fs_list"])
    _save(agent, name="inner", allowed_tools=["fs_list", "fs_search"])
    agent.new_session()
    agent._execute("skill_use", {"name": "outer"})
    assert agent._narrowed == frozenset({"fs_read", "fs_list"})
    # skill_use itself stays callable while narrowed.
    out = agent._execute("skill_use", {"name": "inner"})
    assert "ERROR" not in out and "DENIED" not in out
    assert agent._narrowed == frozenset({"fs_list"})


def test_stale_narrowing_is_cleared_at_turn_start(tmp_path: Path) -> None:
    client = ScriptedClient([LLMResponse(text="hi", tool_calls=[])])
    agent = _agent(tmp_path, client)
    _save(agent, allowed_tools=["fs_read"])
    agent.new_session()
    agent._execute("skill_use", {"name": "demo"})
    assert agent._narrowed is not None
    agent.run("fresh turn")
    assert {s.name for s in client.seen_specs[0]} != {"fs_read", "skill_use"}
    assert "shell_run" in {s.name for s in client.seen_specs[0]}


def test_narrowing_ends_even_when_model_loop_raises(tmp_path: Path) -> None:
    class ExplodingClient:
        def chat(self, messages, tools):
            raise RuntimeError("boom")

    agent = _agent(tmp_path, ExplodingClient())
    _save(agent, allowed_tools=["fs_read"])
    agent.new_session()
    try:
        agent.run("go")
    except RuntimeError:
        pass
    assert agent._narrowed is None
