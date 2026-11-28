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
    TRUSTED_OUTPUT_TOOLS,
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


def _fake_reminder_list() -> Tool:
    def run() -> str:
        return "buy milk (from my reminders)"

    return Tool(
        name="reminder_list",
        description="fake reminders reader (offline)",
        parameters={"type": "object", "properties": {}},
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
            _fake_reminder_list(),
            get_tool("fs_list"),
            get_tool("fs_read"),
            get_tool("fs_search"),
            get_tool("fs_write"),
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
        "DENIED by policy: untrusted content in this turn "
        "(ask the user to confirm teaching it, then retry)"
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


def test_fs_list_taints_the_turn(tmp_path: Path) -> None:
    """File names are third-party text: fs_list taints (fail-closed rule)."""
    approvals: list = []
    # Absolute path: a bare "." never matches allowed roots under the
    # ATLAS_PLATFORM=win32 override's lexical normpath (pre-existing artifact).
    client = ScriptedClient(
        [
            LLMResponse(
                text=None,
                tool_calls=[
                    ToolCall(
                        id="1",
                        name="fs_list",
                        arguments={"path": str(tmp_path / "ws")},
                    )
                ],
            ),
            LLMResponse(text=None, tool_calls=[_propose_call()]),
            LLMResponse(text="done", tool_calls=[]),
        ]
    )
    agent = _agent(tmp_path, client, approvals)
    agent.run("file this away please")
    assert "untrusted content" in _tool_text(agent, "skill_propose")
    assert approvals == []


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
        "DENIED by policy: untrusted content in this turn "
        "(ask the user to confirm teaching it, then retry)"
    )
    assert approvals == []


def test_fs_read_and_shell_run_both_taint(tmp_path: Path) -> None:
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

    # shell_run output can be page text piped through curl: it taints too.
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
    assert "untrusted content" in _tool_text(agent2, "skill_propose")
    assert [c.tool for c in approvals2] == ["shell_run"]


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


def _run_two_calls(tmp_path: Path, user_text: str, first: ToolCall) -> tuple:
    """Run a turn of [first, skill_propose]; return (agent, approvals)."""
    approvals: list = []
    client = ScriptedClient(
        [
            LLMResponse(text=None, tool_calls=[first]),
            LLMResponse(text=None, tool_calls=[_propose_call()]),
            LLMResponse(text="done", tool_calls=[]),
        ]
    )
    agent = _agent(tmp_path, client, approvals)
    agent.run(user_text)
    return agent, approvals


def test_shell_run_then_propose_without_teaching_words_denies(tmp_path: Path) -> None:
    agent, approvals = _run_two_calls(
        tmp_path,
        "summarise this",
        ToolCall(id="1", name="shell_run", arguments={"command": "echo hi"}),
    )
    assert _tool_text(agent, "skill_propose") == (
        "DENIED by policy: untrusted content in this turn "
        "(ask the user to confirm teaching it, then retry)"
    )
    assert [c.tool for c in approvals] == ["shell_run"]  # propose never asked
    assert not (tmp_path / "ws" / "skills" / "webnote" / "SKILL.md").exists()


def test_fs_search_then_propose_without_teaching_words_denies(tmp_path: Path) -> None:
    (tmp_path / "ws").mkdir(parents=True, exist_ok=True)
    agent, _approvals = _run_two_calls(
        tmp_path,
        "summarise this",
        ToolCall(
            id="1",
            name="fs_search",
            arguments={"pattern": "*.txt", "root": str(tmp_path / "ws")},
        ),
    )
    assert "untrusted content" in _tool_text(agent, "skill_propose")


def test_reminders_reader_then_propose_without_teaching_words_denies(
    tmp_path: Path,
) -> None:
    agent, _approvals = _run_two_calls(
        tmp_path,
        "summarise this",
        ToolCall(id="1", name="reminder_list", arguments={}),
    )
    assert "untrusted content" in _tool_text(agent, "skill_propose")
    # The real registry readers are untrusted too (not just the fake above).
    for name in ("reminder_list", "things_search", "things_add", "reminder_add"):
        assert name not in TRUSTED_OUTPUT_TOOLS, name


def test_only_trusted_tools_still_asks(tmp_path: Path) -> None:
    """N4: fs_write echoes a caller-chosen path, so it taints the turn now."""
    (tmp_path / "ws").mkdir(parents=True, exist_ok=True)
    agent, approvals = _run_two_calls(
        tmp_path,
        "file this away please",
        ToolCall(
            id="1",
            name="fs_write",
            arguments={
                "path": str(tmp_path / "ws" / "note.txt"),
                "content": "hi",
            },
        ),
    )
    assert _tool_text(agent, "skill_propose") == (
        "DENIED by policy: untrusted content in this turn "
        "(ask the user to confirm teaching it, then retry)"
    )
    assert [c.tool for c in approvals] == ["fs_write"]  # propose never asked


def test_n4_write_then_save_with_teaching_words_still_asks(
    tmp_path: Path,
) -> None:
    """N4 UX: 'write notes.txt, then save that as a skill called x' still asks."""
    (tmp_path / "ws").mkdir(parents=True, exist_ok=True)
    agent, approvals = _run_two_calls(
        tmp_path,
        "write notes.txt, then save that as a skill called x",
        ToolCall(
            id="1",
            name="fs_write",
            arguments={
                "path": str(tmp_path / "ws" / "notes.txt"),
                "content": "hi",
            },
        ),
    )
    assert [c.tool for c in approvals] == ["fs_write", "skill_propose"]
    assert _tool_text(agent, "skill_propose") == "saved webnote v1"


def test_n4_trusted_list_holds_only_skill_tools() -> None:
    assert TRUSTED_OUTPUT_TOOLS == {"skill_use", "skill_propose", "skill_forget", "tool_propose"}


@pytest.mark.parametrize("text", ["that was skillful", "I saved the page"])
def test_near_teaching_words_still_deny(tmp_path: Path, text: str) -> None:
    agent, _approvals = _run_two_calls(
        tmp_path,
        text,
        ToolCall(
            id="1", name="web_fetch", arguments={"url": "https://x.test"}
        ),
    )
    assert "untrusted content" in _tool_text(agent, "skill_propose")


def test_teaching_word_in_earlier_message_only_still_denies(tmp_path: Path) -> None:
    approvals: list = []
    client = ScriptedClient(
        [
            LLMResponse(text="noted", tool_calls=[]),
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
    agent.run("please learn this")
    agent.run("summarise this page")
    assert "untrusted content" in _tool_text(agent, "skill_propose")
    assert approvals == []


def test_trusted_list_fails_closed_and_holds_no_readers() -> None:
    """Every registered tool (even unavailable ones and aliases) is untrusted
    unless explicitly trusted — and a trusted tool must not look like a reader."""
    names = {t.name for t in all_tools(available_only=False)}
    assert "peekaboo_screenshot" in names  # aliases are iterated too
    assert TRUSTED_OUTPUT_TOOLS <= names
    # Fragments match underscore-delimited segments, not raw substrings: a raw
    # "get" would false-positive on "forget", and skill_forget must stay
    # trusted (it is Atlas's own status text). Every real reader in the
    # registry joins its fragment with underscores, so nothing is missed.
    for name in sorted(names):
        if name in TRUSTED_OUTPUT_TOOLS:
            segments = name.lower().split("_")
            for fragment in (
                "read",
                "list",
                "search",
                "get",
                "fetch",
                "history",
                "text",
                "open",
                "transcribe",
            ):
                assert fragment not in segments, name
    # Spot-check the realistic injection vectors from the finding.
    for name in ("shell_run", "fs_search", "fs_read", "fs_list", "web_fetch"):
        assert name not in TRUSTED_OUTPUT_TOOLS, name
