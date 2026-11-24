"""Skill steps: gating, stops, save_as chaining, template errors."""

from __future__ import annotations

from pathlib import Path

import atlas.tools  # noqa: F401  (registers tools)
from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.providers.base import LLMResponse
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


def _agent(tmp_path: Path, confirm: bool = True) -> Agent:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    settings = Settings(workspace=ws, state_dir=tmp_path / "st")
    return Agent(
        ScriptedClient([LLMResponse(text="x", tool_calls=[])]),
        settings,
        SessionStore(tmp_path / "s.db"),
        all_tools(),
        echo=lambda _s: None,
        confirm_fn=lambda _q: confirm,
    )


def _save(agent: Agent, **kw) -> str:
    args = {"name": "demo", "description": "Demo.", "body": "Body: {{back}}."}
    args.update(kw)
    skill = build_skill(**args)
    SkillStore(agent.settings).save(skill)
    return skill.name


def test_each_step_calls_decide(tmp_path: Path, monkeypatch) -> None:
    import atlas.agent.loop as loop_mod

    gated: list[str] = []
    real_decide = loop_mod.decide

    def spy(tool, args, settings):
        gated.append(tool.name)
        return real_decide(tool, args, settings)

    monkeypatch.setattr(loop_mod, "decide", spy)
    agent = _agent(tmp_path)
    agent.new_session()
    path = str(tmp_path / "ws" / "note.txt")
    _save(
        agent,
        steps=[
            {"tool": "fs_write", "args": {"path": path, "content": "hi"}},
            {"tool": "fs_read", "args": {"path": path}, "save_as": "back"},
        ],
    )
    out = agent._execute("skill_use", {"name": "demo"})
    assert "Body: hi." in out
    assert gated == ["skill_use", "fs_write", "fs_read"]


def test_denied_step_stops_the_skill(tmp_path: Path) -> None:
    agent = _agent(tmp_path)
    agent.new_session()
    denied_path = str(tmp_path / "ws" / "MEMORY.md")  # protected: always denied
    _save(
        agent,
        body="done",
        steps=[{"tool": "fs_write", "args": {"path": denied_path, "content": "x"}}],
    )
    out = agent._execute("skill_use", {"name": "demo"})
    assert "stopped at step 1 (fs_write)" in out
    assert "denied" in out.lower()


def test_declined_step_stops_the_skill(tmp_path: Path) -> None:
    agent = _agent(tmp_path, confirm=False)
    agent.new_session()
    path = str(tmp_path / "ws" / "note.txt")
    _save(
        agent,
        body="done",
        steps=[{"tool": "fs_write", "args": {"path": path, "content": "x"}}],
    )
    out = agent._execute("skill_use", {"name": "demo"})
    assert "stopped at step 1 (fs_write)" in out
    assert "declined" in out.lower()
    assert not (tmp_path / "ws" / "note.txt").exists()


def test_error_step_stops_the_skill(tmp_path: Path) -> None:
    agent = _agent(tmp_path)
    agent.new_session()
    _save(
        agent,
        body="done",
        steps=[{"tool": "fs_read", "args": {"path": str(tmp_path / "ws" / "nope.txt")}}],
    )
    out = agent._execute("skill_use", {"name": "demo"})
    assert "stopped at step 1 (fs_read)" in out
    assert "ERROR" in out


def test_second_step_runs_only_when_first_succeeds(tmp_path: Path) -> None:
    agent = _agent(tmp_path)
    agent.new_session()
    marker = tmp_path / "ws" / "marker.txt"
    _save(
        agent,
        body="done",
        steps=[
            {"tool": "fs_read", "args": {"path": str(tmp_path / "ws" / "nope.txt")}},
            {
                "tool": "fs_write",
                "args": {"path": str(marker), "content": "x"},
            },
        ],
    )
    out = agent._execute("skill_use", {"name": "demo"})
    assert "stopped at step 1" in out
    assert not marker.exists()


def test_save_as_chaining_into_later_step_and_body(tmp_path: Path) -> None:
    agent = _agent(tmp_path)
    agent.new_session()
    src = tmp_path / "ws" / "src.txt"
    src.write_text("payload-42", encoding="utf-8")
    dst = str(tmp_path / "ws" / "dst.txt")
    _save(
        agent,
        steps=[
            {"tool": "fs_read", "args": {"path": str(src)}, "save_as": "first"},
            {
                "tool": "fs_write",
                "args": {"path": dst, "content": "copy of {{first}}"},
                "save_as": "back",
            },
        ],
    )
    out = agent._execute("skill_use", {"name": "demo"})
    assert "Body: wrote" in out
    assert (tmp_path / "ws" / "dst.txt").read_text(encoding="utf-8") == "copy of payload-42"
    assert "Step outputs:" in out
    assert "payload-42" in out


def test_unknown_placeholder_in_step_is_an_error(tmp_path: Path) -> None:
    agent = _agent(tmp_path)
    agent.new_session()
    _save(
        agent,
        body="done",
        steps=[{"tool": "fs_read", "args": {"path": "{{nope}}.txt"}}],
    )
    out = agent._execute("skill_use", {"name": "demo"})
    assert "stopped at step 1 (fs_read)" in out
    assert "unknown placeholder '{{nope}}'" in out


def test_unknown_placeholder_in_body_is_an_error(tmp_path: Path) -> None:
    agent = _agent(tmp_path)
    agent.new_session()
    _save(agent, body="hello {{nope}}")
    out = agent._execute("skill_use", {"name": "demo"})
    assert "failed" in out
    assert "unknown placeholder '{{nope}}'" in out


def test_skill_use_caps_huge_output_with_marker() -> None:
    from atlas.skills.model import MAX_SKILL_FILE_BYTES, Skill
    from atlas.skills.runtime import execute_skill

    skill = Skill(name="big", description="d", body="y" * 70000)
    out = execute_skill(skill, {}, lambda n, a: "ok", platform_name="linux")
    assert len(out) == MAX_SKILL_FILE_BYTES + len(
        "\n\n[truncated: skill output exceeded 64 KB]"
    )
    assert out.startswith("y" * 100)
    assert "[truncated: skill output exceeded 64 KB]" in out


def test_skill_use_leaves_small_output_untouched() -> None:
    from atlas.skills.model import Skill
    from atlas.skills.runtime import execute_skill

    skill = Skill(name="small", description="d", body="just right")
    out = execute_skill(skill, {}, lambda n, a: "ok", platform_name="linux")
    assert out == "just right"


def test_result_prefixes_match_real_loop_output(tmp_path: Path) -> None:
    """Pin runtime._classify against the strings the loop actually returns."""
    from atlas.skills.runtime import _classify

    agent = _agent(tmp_path, confirm=False)
    agent.new_session()
    denied = agent._execute(
        "fs_write",
        {"path": str(tmp_path / "ws" / "MEMORY.md"), "content": "x"},
    )
    declined = agent._execute(
        "fs_write", {"path": str(tmp_path / "ws" / "ok.txt"), "content": "x"}
    )
    error = agent._execute("fs_read", {"path": str(tmp_path / "ws" / "nope.txt")})
    assert _classify(denied) == "denied"
    assert _classify(declined) == "declined"
    assert _classify(error) == "error"
    assert _classify("exit=0\nok") == "ok"
