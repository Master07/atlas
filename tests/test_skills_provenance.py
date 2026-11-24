"""Provenance gate: tainted turns cannot teach unless explicitly asked."""

from __future__ import annotations

from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.providers.base import LLMResponse, ToolCall
from atlas.skills.model import build_skill
from atlas.skills.provenance import (
    UNTRUSTED_CONTENT_TOOLS,
    user_message_allows_teaching,
)
from atlas.skills.store import SkillStore
from atlas.tools import all_tools, get_tool
from atlas.tools.base import Tool

PROPOSE_ARGS = {
    "name": "webnote",
    "description": "Note a web page.",
    "body": "Note it.",
}


class ScriptedClient:
    def __init__(self, script: list[LLMResponse]) -> None:
        self.script = script
        self.index = 0

    def chat(self, messages, tools):
        response = self.script[self.index]
        self.index += 1
        return response


def _fake_web_fetch() -> Tool:
    def run(url: str) -> str:
        return f"page text from {url}"

    return Tool(
        name="web_fetch",
        description="fake fetch (offline)",
        parameters={"type": "object", "properties": {"url": {"type": "string"}}},
        risk="safe",
        func=run,
    )


def _agent(tmp_path: Path, client, approvals: list | None = None) -> Agent:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    settings = Settings(workspace=ws, state_dir=tmp_path / "st")
    seen: list = approvals if approvals is not None else []

    def confirm_detail(conf) -> bool:
        seen.append(conf)
        return True

    agent = Agent(
        client,
        settings,
        SessionStore(tmp_path / "s.db"),
        [
            _fake_web_fetch(),
            get_tool("fs_list"),
            get_tool("fs_read"),
            get_tool("shell_run"),
            get_tool("skill_use"),
            get_tool("skill_propose"),
            get_tool("skill_forget"),
        ],
        echo=lambda _s: None,
        confirm_fn=lambda _q: True,
        confirm_detail_fn=confirm_detail,
    )
    agent.new_session()
    return agent


def _propose_call():
    return ToolCall(id="p", name="skill_propose", arguments=dict(PROPOSE_ARGS))


def _tool_text(agent: Agent, name: str) -> str:
    for message in reversed(agent.messages):
        if message.get("role") == "tool" and message.get("name") == name:
            return str(message.get("content"))
    raise AssertionError(f"no tool result for {name}")


def test_web_fetch_then_propose_without_teaching_words_denies(tmp_path: Path) -> None:
    approvals: list = []
    client = ScriptedClient(
        [
            LLMResponse(
                text=None,
                tool_calls=[
                    ToolCall(
                        id="1", name="web_fetch", arguments={"url": "https://x.test"}
                    )
                ],
            ),
            LLMResponse(text=None, tool_calls=[_propose_call()]),
            LLMResponse(text="done", tool_calls=[]),
        ]
    )
    agent = _agent(tmp_path, client, approvals)
    agent.run("summarise this page")
    assert _tool_text(agent, "skill_propose") == (
        "DENIED by policy: untrusted content in this turn"
    )
    assert approvals == []  # denied before any approval existed
    assert not (tmp_path / "ws" / "skills" / "webnote" / "SKILL.md").exists()


def test_web_fetch_then_propose_with_teaching_words_asks(tmp_path: Path) -> None:
    approvals: list = []
    client = ScriptedClient(
        [
            LLMResponse(
                text=None,
                tool_calls=[
                    ToolCall(
                        id="1", name="web_fetch", arguments={"url": "https://x.test"}
                    )
                ],
            ),
            LLMResponse(text=None, tool_calls=[_propose_call()]),
            LLMResponse(text="done", tool_calls=[]),
        ]
    )
    agent = _agent(tmp_path, client, approvals)
    agent.run("learn this from the page")
    assert len(approvals) == 1
    assert approvals[0].tool == "skill_propose"
    assert _tool_text(agent, "skill_propose") == "saved webnote v1"


def test_no_untrusted_tool_asks(tmp_path: Path) -> None:
    approvals: list = []
    client = ScriptedClient(
        [
            LLMResponse(
                text=None,
                tool_calls=[
                    ToolCall(id="1", name="fs_list", arguments={"path": "."})
                ],
            ),
            LLMResponse(text=None, tool_calls=[_propose_call()]),
            LLMResponse(text="done", tool_calls=[]),
        ]
    )
    agent = _agent(tmp_path, client, approvals)
    agent.run("file this away please")
    assert [c.tool for c in approvals] == ["skill_propose"]
    assert _tool_text(agent, "skill_propose") == "saved webnote v1"


def test_skill_step_running_web_fetch_counts_as_untrusted(tmp_path: Path) -> None:
    approvals: list = []
    client = ScriptedClient(
        [
            LLMResponse(
                text=None,
                tool_calls=[
                    ToolCall(id="1", name="skill_use", arguments={"name": "fetcher"})
                ],
            ),
            LLMResponse(text=None, tool_calls=[_propose_call()]),
            LLMResponse(text="done", tool_calls=[]),
        ]
    )
    agent = _agent(tmp_path, client, approvals)
    SkillStore(agent.settings).save(
        build_skill(
            "fetcher",
            "Fetch.",
            "Fetched {{page}}.",
            steps=[
                {
                    "tool": "web_fetch",
                    "args": {"url": "https://x.test"},
                    "save_as": "page",
                }
            ],
        )
    )
    agent.run("summarise this page")
    assert "page text" in _tool_text(agent, "skill_use")
    assert _tool_text(agent, "skill_propose") == (
        "DENIED by policy: untrusted content in this turn"
    )
    assert approvals == []


def test_fs_read_taints_but_shell_run_does_not(tmp_path: Path) -> None:
    approvals: list = []
    (tmp_path / "ws").mkdir(parents=True, exist_ok=True)
    (tmp_path / "ws" / "doc.txt").write_text("hello", encoding="utf-8")
    client = ScriptedClient(
        [
            LLMResponse(
                text=None,
                tool_calls=[
                    ToolCall(
                        id="1",
                        name="fs_read",
                        arguments={"path": str(tmp_path / "ws" / "doc.txt")},
                    )
                ],
            ),
            LLMResponse(text=None, tool_calls=[_propose_call()]),
            LLMResponse(text="done", tool_calls=[]),
        ]
    )
    agent = _agent(tmp_path, client, approvals)
    agent.run("summarise this file")
    assert "untrusted content" in _tool_text(agent, "skill_propose")

    approvals2: list = []
    client2 = ScriptedClient(
        [
            LLMResponse(
                text=None,
                tool_calls=[
                    ToolCall(id="1", name="shell_run", arguments={"command": "echo hi"})
                ],
            ),
            LLMResponse(text=None, tool_calls=[_propose_call()]),
            LLMResponse(text="done", tool_calls=[]),
        ]
    )
    agent2 = _agent(tmp_path, client2, approvals2)
    agent2.run("note this down")
    assert [c.tool for c in approvals2] == ["shell_run", "skill_propose"]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("please save this", True),
        ("learn this from the page", True),
        ("Teach yourself chess", True),
        ("remember how to deploy", True),
        ("forget the x skill", True),
        ("summarise this page", False),
        ("unsaved changes here", False),
        ("that was skillful", False),
        ("reteach nothing", False),
        ("", False),
        (None, False),
    ],
)
def test_teaching_words_need_word_boundaries(text, expected: bool) -> None:
    assert user_message_allows_teaching(text) is expected


def test_taint_list_covers_every_untrusted_prefix_tool() -> None:
    """Fails if a new web_*/browser_*/imessage_* tool is not in the taint list."""
    for tool in all_tools(available_only=False):
        for prefix in ("web_", "browser_", "imessage_"):
            if tool.name.startswith(prefix):
                assert tool.name in UNTRUSTED_CONTENT_TOOLS, tool.name
    assert "fs_read" in UNTRUSTED_CONTENT_TOOLS
    assert "clipboard_read" in UNTRUSTED_CONTENT_TOOLS
