"""N2: tool arguments that are not an object must not crash the loop."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import atlas.tools  # noqa: F401  (registers tools)
from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.providers.base import LLMResponse, ToolCall
from atlas.tools import get_tool


class ScriptedClient:
    def __init__(self, script: list[LLMResponse]) -> None:
        self.script = script
        self.index = 0

    def chat(self, messages, tools):
        response = self.script[self.index]
        self.index += 1
        return response


def _agent(tmp_path: Path, client, **kwargs) -> Agent:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    settings = Settings(workspace=ws, state_dir=tmp_path / "st")
    agent = Agent(
        client,
        settings,
        SessionStore(tmp_path / "s.db"),
        [get_tool("fs_list"), get_tool("shell_run"), get_tool("skill_propose")],
        echo=lambda _s: None,
        confirm_fn=kwargs.get("confirm_fn", lambda _q: True),
    )
    agent.new_session()
    return agent


def _tool_text(agent: Agent, call_id: str) -> str:
    for message in agent.messages:
        if message.get("role") == "tool" and message.get("tool_call_id") == call_id:
            return str(message.get("content"))
    raise AssertionError(f"no tool result for {call_id}")


def _run_one(tmp_path: Path, arguments: Any, **kwargs) -> tuple[Agent, str]:
    client = ScriptedClient(
        [
            LLMResponse(
                text=None,
                tool_calls=[
                    ToolCall(id="c1", name="fs_list", arguments=arguments)
                ],
            ),
            LLMResponse(text="done", tool_calls=[]),
        ]
    )
    agent = _agent(tmp_path, client, **kwargs)
    agent.run("list it")
    return agent, _tool_text(agent, "c1")


def test_n2_list_arguments_are_an_error_not_a_crash(tmp_path: Path) -> None:
    _, result = _run_one(tmp_path, ["a"])
    assert result == "ERROR invalid arguments: expected an object"


def test_n2_int_arguments_are_an_error_not_a_crash(tmp_path: Path) -> None:
    _, result = _run_one(tmp_path, 7)
    assert result == "ERROR invalid arguments: expected an object"


def test_n2_none_arguments_behave_like_empty_object(tmp_path: Path) -> None:
    _, from_none = _run_one(tmp_path, None)
    _, from_empty = _run_one(tmp_path / "b", {})
    assert from_none == from_empty


def test_n2_confirm_exception_is_an_error_not_a_crash(tmp_path: Path) -> None:
    def boom(_question: str) -> bool:
        raise RuntimeError("broker blew up")

    client = ScriptedClient(
        [
            LLMResponse(
                text=None,
                tool_calls=[
                    ToolCall(
                        id="c1",
                        name="shell_run",
                        arguments={"command": "echo hi"},
                    )
                ],
            ),
            LLMResponse(text="done", tool_calls=[]),
        ]
    )
    agent = _agent(tmp_path, client, confirm_fn=boom)
    agent.run("say hi")
    result = _tool_text(agent, "c1")
    assert result == "ERROR RuntimeError: broker blew up"


def test_n2_proposal_preparation_exception_is_an_error(
    tmp_path: Path, monkeypatch
) -> None:
    import atlas.agent.loop as loop_mod

    def boom(*args, **kwargs):
        raise RuntimeError("store blew up")

    monkeypatch.setattr(loop_mod, "build_skill", boom)
    client = ScriptedClient(
        [
            LLMResponse(
                text=None,
                tool_calls=[
                    ToolCall(
                        id="c1",
                        name="skill_propose",
                        arguments={
                            "name": "x",
                            "description": "d",
                            "body": "b",
                        },
                    )
                ],
            ),
            LLMResponse(text="done", tool_calls=[]),
        ]
    )
    agent = _agent(tmp_path, client)
    agent.run("teach x")
    assert _tool_text(agent, "c1") == "ERROR RuntimeError: store blew up"


def test_n2_policy_exception_is_an_error_not_a_crash(
    tmp_path: Path, monkeypatch
) -> None:
    import atlas.agent.loop as loop_mod

    def boom(*args, **kwargs):
        raise RuntimeError("policy blew up")

    monkeypatch.setattr(loop_mod, "decide", boom)
    _, result = _run_one(tmp_path, {"path": "."})
    assert result == "ERROR RuntimeError: policy blew up"
