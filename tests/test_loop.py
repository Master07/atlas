from __future__ import annotations

from pathlib import Path

from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.providers.base import LLMResponse, ToolCall
from atlas.tools.base import Tool


class ScriptedClient:
    def __init__(self, script: list[LLMResponse]) -> None:
        self.script = script
        self.index = 0
        self.sent: list[list[dict]] = []

    def chat(self, messages: list[dict], tools) -> LLMResponse:
        self.sent.append(list(messages))
        response = self.script[self.index]
        self.index += 1
        return response


def make_echo_tool(record: list[str], risk: str = "safe") -> Tool:
    def run(text: str) -> str:
        record.append(text)
        return f"echoed {text}"

    return Tool(
        name="echoer",
        description="echo text",
        parameters={"type": "object", "properties": {"text": {"type": "string"}}},
        risk=risk,
        func=run,
    )


def test_loop_executes_tool_then_returns_answer(tmp_path: Path) -> None:
    recorded: list[str] = []
    client = ScriptedClient(
        [
            LLMResponse(text=None, tool_calls=[ToolCall(id="1", name="echoer", arguments={"text": "hi"})]),
            LLMResponse(text="all done", tool_calls=[]),
        ]
    )
    settings = Settings(workspace=tmp_path, max_turns=5, state_dir=tmp_path / "state")
    store = SessionStore(tmp_path / "s.db")
    agent = Agent(
        client, settings, store, [make_echo_tool(recorded)], echo=lambda _s: None, confirm_fn=lambda _q: True
    )

    out = agent.run("please echo hi")

    assert out == "all done"
    assert recorded == ["hi"]
    # the tool result was fed back to the model before the final answer
    assert any(m.get("role") == "tool" and m.get("content") == "echoed hi" for m in client.sent[1])


def test_loop_respects_declined_confirmation(tmp_path: Path) -> None:
    recorded: list[str] = []
    client = ScriptedClient(
        [
            LLMResponse(text=None, tool_calls=[ToolCall(id="1", name="echoer", arguments={"text": "hi"})]),
            LLMResponse(text="understood", tool_calls=[]),
        ]
    )
    settings = Settings(workspace=tmp_path, max_turns=5, state_dir=tmp_path / "state")
    store = SessionStore(tmp_path / "s.db")
    agent = Agent(
        client,
        settings,
        store,
        [make_echo_tool(recorded, risk="confirm")],
        echo=lambda _s: None,
        confirm_fn=lambda _q: False,
    )

    out = agent.run("please echo hi")

    assert out == "understood"
    assert recorded == []  # never ran


def test_loop_stops_at_max_turns(tmp_path: Path) -> None:
    client = ScriptedClient(
        [LLMResponse(text=None, tool_calls=[ToolCall(id=str(i), name="echoer", arguments={"text": "x"})]) for i in range(10)]
    )
    settings = Settings(workspace=tmp_path, max_turns=3, state_dir=tmp_path / "state")
    store = SessionStore(tmp_path / "s.db")
    agent = Agent(
        client, settings, store, [make_echo_tool([])], echo=lambda _s: None, confirm_fn=lambda _q: True
    )
    out = agent.run("loop forever")
    assert "maximum number of turns" in out
