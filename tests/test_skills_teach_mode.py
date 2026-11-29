"""Teach mode: a "Teach me a skill:" message is never saved on its first turn.

In session e59b6ac7c30f the cockpit's teach button sent "Teach me a skill: Open
Lovable and ...", and Atlas called skill_propose on that same turn. It saved
`lovable-portfolio-analyze` v1, which searched the workspace for a "Lovable
project": a guess (Lovable is an app), never revised. Atlas should first ask what
it needs to know, do the routine with the user once, and only then save the steps
that worked.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.agent import Agent
from atlas.agent.prompts import build_system_prompt
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.providers.base import LLMResponse, ToolCall
from atlas.skills.provenance import is_teach_request
from atlas.skills.store import SkillStore
from atlas.tools import all_tools, get_tool
from atlas.tools.base import Tool

TEACH = (
    "Teach me a skill: Open Lovable and start thinking of building a portfolio "
    "website for me. First understand what lovable and its component are"
)
PROPOSE_ARGS = {
    "name": "lovable-portfolio-analyze",
    "description": "Locate and inspect a Lovable project.",
    "body": "Find the Lovable project directory.",
}


class ScriptedClient:
    def __init__(self, script: list[LLMResponse]) -> None:
        self.script = script
        self.index = 0

    def chat(self, messages, tools):
        response = self.script[self.index]
        self.index += 1
        return response


def _fake_apps() -> Tool:
    return Tool(
        name="apps_list",
        description="fake app list (offline)",
        parameters={"type": "object", "properties": {}},
        risk="safe",
        func=lambda: "Finder\nLovable",
    )


def _fake_web_fetch() -> Tool:
    return Tool(
        name="web_fetch",
        description="fake fetch (offline)",
        parameters={"type": "object", "properties": {"url": {"type": "string"}}},
        risk="safe",
        func=lambda url: f"page text from {url}",
    )


def _agent(tmp_path: Path, client, approvals: list, **settings_kwargs) -> Agent:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    settings = Settings(workspace=ws, state_dir=tmp_path / "st", **settings_kwargs)

    def confirm_detail(conf) -> bool:
        approvals.append(conf)
        return True

    agent = Agent(
        client,
        settings,
        SessionStore(tmp_path / "s.db"),
        [
            _fake_apps(),
            _fake_web_fetch(),
            get_tool("fs_search"),
            get_tool("skill_use"),
            get_tool("skill_propose"),
            get_tool("skill_forget"),
            get_tool("tool_propose"),
        ],
        echo=lambda _s: None,
        confirm_fn=lambda _q: True,
        confirm_detail_fn=confirm_detail,
    )
    agent.new_session()
    return agent


def _call(name: str, args: dict, call_id: str = "p") -> LLMResponse:
    return LLMResponse(text=None, tool_calls=[ToolCall(id=call_id, name=name, arguments=dict(args))])


def _results(agent: Agent, name: str) -> list[str]:
    return [
        str(m.get("content"))
        for m in agent.messages
        if m.get("role") == "tool" and m.get("name") == name
    ]


@pytest.mark.parametrize(
    "text, expected",
    [
        ("Teach me a skill: open Lovable", True),
        ("  teach me a skill:open Lovable", True),
        ("TEACH ME A SKILL to open Lovable", True),
        ("Save that as a skill called lovable", False),
        ("Can you teach me a skill later?", False),
        ("Teach me a skillet recipe", False),
        ("", False),
        (None, False),
    ],
)
def test_teach_request_is_the_teach_prefix(text, expected) -> None:
    assert is_teach_request(text) is expected


def test_first_teach_turn_cannot_save_a_skill(tmp_path: Path) -> None:
    approvals: list = []
    client = ScriptedClient([
        _call("fs_search", {"pattern": "**/*Lovable*", "root": str(tmp_path / "ws")}, "s"),
        _call("skill_propose", PROPOSE_ARGS),
        LLMResponse(text="What is Lovable: an app, a website or a folder?"),
    ])
    agent = _agent(tmp_path, client, approvals)
    reply = agent.run(TEACH)
    assert reply == "What is Lovable: an app, a website or a folder?"
    [result] = _results(agent, "skill_propose")
    assert result.startswith("DENIED by policy:")
    assert "first turn of teaching" in result
    assert "ask the user what you need to know" in result
    assert "do the routine with them once" in result
    # Refused before any approval card, and nothing was saved.
    assert approvals == []
    assert not SkillStore(agent.settings).skill_path("lovable-portfolio-analyze").exists()


def test_first_teach_turn_cannot_save_a_tool_either(tmp_path: Path) -> None:
    approvals: list = []
    client = ScriptedClient([
        _call("tool_propose", {"name": "lovable", "description": "d", "inputs": {}, "code": "",
                               "manifest": "", "when_to_use": "w"}),
        LLMResponse(text="ok"),
    ])
    agent = _agent(tmp_path, client, approvals)
    agent.run(TEACH)
    [result] = _results(agent, "tool_propose")
    assert result.startswith("DENIED by policy:") and "first turn of teaching" in result
    assert approvals == []


def test_teach_flow_saves_the_recorded_steps_after_doing_it_once(tmp_path: Path) -> None:
    approvals: list = []
    client = ScriptedClient([
        LLMResponse(text="Is Lovable the app on your Mac? Shall we open it together once?"),
        _call("apps_list", {}, "a"),
        LLMResponse(text="Lovable is running. Did that work as you wanted?"),
        _call("skill_propose", {**PROPOSE_ARGS, "name": "lovable-check", "record": True}),
        LLMResponse(text="Saved."),
    ])
    agent = _agent(tmp_path, client, approvals)
    agent.run(TEACH)
    agent.run("Yes, it's the app. Check that it is running.")
    agent.run("Yes, that worked. Save it as a skill.")
    [result] = _results(agent, "skill_propose")
    assert result.startswith("saved lovable-check v1")
    assert [a.tool for a in approvals] == ["skill_propose"]
    skill = SkillStore(agent.settings).load("lovable-check")
    assert [step.tool for step in skill.steps] == ["apps_list"]


def test_a_bare_yes_after_the_demo_cannot_save_but_save_it_as_a_skill_can(tmp_path: Path) -> None:
    # Doing the routine always runs tools whose output is untrusted, so the save
    # turn needs the user's own teaching words. The gate is unchanged: "yes" is refused.
    approvals: list = []
    record = {**PROPOSE_ARGS, "name": "lovable-check", "record": True}
    client = ScriptedClient([
        LLMResponse(text="Is Lovable the app on your Mac?", tool_calls=[]),
        _call("apps_list", {}, "a"),
        LLMResponse(text='It worked. Say "save it as a skill" to keep it.', tool_calls=[]),
        _call("skill_propose", record, "p1"),
        LLMResponse(text='Please say "save it as a skill".', tool_calls=[]),
        _call("skill_propose", record, "p2"),
        LLMResponse(text="Saved.", tool_calls=[]),
    ])
    agent = _agent(tmp_path, client, approvals)
    agent.run(TEACH)
    agent.run("It's the app. Check that it is running.")
    agent.run("Yes")
    agent.run("Save it as a skill")
    first, second = _results(agent, "skill_propose")
    assert first.startswith("DENIED by policy: untrusted content")
    assert second.startswith("saved lovable-check v1")
    assert [a.tool for a in approvals] == ["skill_propose"]


def test_later_teach_turns_keep_the_provenance_gate(tmp_path: Path) -> None:
    approvals: list = []
    client = ScriptedClient([
        LLMResponse(text="What should it do?"),
        _call("web_fetch", {"url": "https://example.test"}, "w"),
        _call("skill_propose", PROPOSE_ARGS),
        LLMResponse(text="done"),
    ])
    agent = _agent(tmp_path, client, approvals)
    agent.run(TEACH)
    # No teaching words, and a web page was read this turn: still refused.
    agent.run("Go ahead with that page")
    [result] = _results(agent, "skill_propose")
    assert result.startswith("DENIED by policy: untrusted content")
    assert approvals == []


def test_later_teach_turns_keep_readonly_mode(tmp_path: Path) -> None:
    approvals: list = []
    client = ScriptedClient([
        LLMResponse(text="What should it do?"),
        _call("skill_propose", PROPOSE_ARGS),
        LLMResponse(text="done"),
    ])
    agent = _agent(tmp_path, client, approvals)
    agent.settings.policy.mode = "readonly"
    agent.run(TEACH)
    agent.run("Save it as a skill now")
    [result] = _results(agent, "skill_propose")
    assert result == "DENIED by policy: policy mode is read-only"
    assert approvals == []


def test_other_messages_can_still_save_a_skill_on_their_first_turn(tmp_path: Path) -> None:
    approvals: list = []
    client = ScriptedClient([
        _call("skill_propose", {**PROPOSE_ARGS, "name": "plain-note"}),
        LLMResponse(text="Saved."),
    ])
    agent = _agent(tmp_path, client, approvals)
    agent.run("Learn this: when I say note, write a note.")
    [result] = _results(agent, "skill_propose")
    assert result.startswith("saved plain-note v1")


def test_prompt_explains_the_teach_flow(tmp_path: Path) -> None:
    prompt = build_system_prompt(Settings(workspace=tmp_path), all_tools())
    assert 'When a message starts with "Teach me a skill:"' in prompt
    lower = prompt.lower()
    assert "don't save anything on that turn" in lower
    assert "ask what you need to know" in lower
    assert "do the routine with the user once" in lower
    assert "record=true" in lower
    # The save turn needs the user's own words (the provenance gate), so say which.
    assert 'ask the user to say "save it as a skill"' in lower
    assert "never guess what an app, site or name is" in lower
