"""Skills CLI: teach, list, rollback, enable/disable (CliRunner + fake client)."""

from __future__ import annotations

import sys
from pathlib import Path

from typer.testing import CliRunner

from atlas import cli
from atlas.config import load_settings
from atlas.providers.base import LLMResponse, ToolCall
from atlas.skills.model import build_skill
from atlas.skills.store import SkillStore


class ScriptedClient:
    def __init__(self, script: list[LLMResponse]) -> None:
        self.script = script
        self.index = 0

    def chat(self, messages, tools):
        response = self.script[self.index]
        self.index += 1
        return response


def _isolate(monkeypatch, tmp_path: Path) -> tuple[Path, Path]:
    """Point every config/state/home dir at tmp_path; never the real ones."""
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
        f'workspace = "{ws.as_posix()}"\nstate_dir = "{st.as_posix()}"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("ATLAS_CONFIG", str(config))
    return ws, st


def _teach_client(body: str = "ORIG-BODY") -> ScriptedClient:
    return ScriptedClient(
        [
            LLMResponse(
                text=None,
                tool_calls=[
                    ToolCall(
                        id="1",
                        name="skill_propose",
                        arguments={
                            "name": "day",
                            "description": "Summarize the day.",
                            "body": body,
                        },
                    )
                ],
            ),
            LLMResponse(text="taught the day skill", tool_calls=[]),
        ]
    )


def test_teach_saves_approved_skill(monkeypatch, tmp_path: Path) -> None:
    ws, _st = _isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(cli, "build_client", lambda *a, **k: _teach_client())
    result = CliRunner().invoke(cli.app, ["teach"], input="Summarize my day\ny\n")
    assert result.exit_code == 0, result.output
    assert (ws / "skills" / "day" / "SKILL.md").exists()
    assert "Describe the skill in plain English" in result.output
    assert "ORIG-BODY" in result.output  # preview shown


def test_teach_decline_saves_nothing(monkeypatch, tmp_path: Path) -> None:
    ws, _st = _isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(cli, "build_client", lambda *a, **k: _teach_client())
    result = CliRunner().invoke(cli.app, ["teach"], input="Summarize my day\nn\n")
    assert result.exit_code == 0, result.output
    assert not (ws / "skills" / "day").exists()


def test_teach_edit_revalidates_and_saves(monkeypatch, tmp_path: Path) -> None:
    ws, _st = _isolate(monkeypatch, tmp_path)
    editor = tmp_path / "editor.py"
    editor.write_text(
        "import sys\n"
        "p = sys.argv[1]\n"
        "s = open(p, encoding='utf-8').read()\n"
        "open(p, 'w', encoding='utf-8').write(s.replace('ORIG-BODY', 'EDITED-BODY'))\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("EDITOR", f"{sys.executable} {editor}")
    monkeypatch.setattr(cli, "build_client", lambda *a, **k: _teach_client())
    result = CliRunner().invoke(cli.app, ["teach"], input="Summarize my day\nedit\ny\n")
    assert result.exit_code == 0, result.output
    assert "re-validated" in result.output
    assert "EDITED-BODY" in (ws / "skills" / "day" / "SKILL.md").read_text(
        encoding="utf-8"
    )


def test_teach_edit_on_update_edits_full_render_and_reshows_diff(
    monkeypatch, tmp_path: Path
) -> None:
    ws, _st = _isolate(monkeypatch, tmp_path)
    SkillStore(load_settings()).save(build_skill("day", "Summarize the day.", "OLD-BODY"))
    side = tmp_path / "editor-input.md"
    editor = tmp_path / "editor.py"
    editor.write_text(
        "import sys\n"
        "p = sys.argv[1]\n"
        "s = open(p, encoding='utf-8').read()\n"
        f"open({str(side)!r}, 'w', encoding='utf-8').write(s)\n"
        "open(p, 'w', encoding='utf-8').write(s.replace('ORIG-BODY', 'EDITED-BODY'))\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("EDITOR", f"{sys.executable} {editor}")
    monkeypatch.setattr(cli, "build_client", lambda *a, **k: _teach_client())
    result = CliRunner().invoke(cli.app, ["teach"], input="Summarize my day\nedit\ny\n")
    assert result.exit_code == 0, result.output
    # The editor got the full SKILL.md, not the unified diff...
    editor_input = side.read_text(encoding="utf-8")
    assert "ORIG-BODY" in editor_input
    assert "@@" not in editor_input
    assert editor_input.startswith("---\n")
    # ... and after re-validation the diff is shown again with the edit in it.
    assert "re-validated" in result.output
    assert "@@" in result.output
    assert "EDITED-BODY" in result.output
    saved = SkillStore(load_settings()).load("day")
    assert saved.version == 2
    assert "EDITED-BODY" in saved.body


def test_skills_list_shows_skills_and_malformed(
    monkeypatch, tmp_path: Path
) -> None:
    ws, _st = _isolate(monkeypatch, tmp_path)
    store = SkillStore(load_settings())
    store.save(
        build_skill("standup", "Prep.", "Body.", triggers=["morning-briefing"])
    )
    bad = ws / "skills" / "broken"
    bad.mkdir(parents=True)
    (bad / "SKILL.md").write_text("not frontmatter", encoding="utf-8")
    result = CliRunner().invoke(cli.app, ["skills", "list"])
    assert result.exit_code == 0, result.output
    assert "standup" in result.output  # name column
    # The trigger column shows the trigger, which differs from the name here
    # (previously name == trigger, so the assertion below proved nothing).
    assert "morning-briefing" in result.output
    assert "broken" in result.output
    assert "malformed" in result.output


def test_skills_list_empty(monkeypatch, tmp_path: Path) -> None:
    _isolate(monkeypatch, tmp_path)
    result = CliRunner().invoke(cli.app, ["skills", "list"])
    assert result.exit_code == 0, result.output
    assert "No skills yet" in result.output


def test_skills_show_current_and_past(monkeypatch, tmp_path: Path) -> None:
    _isolate(monkeypatch, tmp_path)
    store = SkillStore(load_settings())
    store.save(build_skill("demo", "D.", "first"))
    store.save(build_skill("demo", "D.", "second"))
    result = CliRunner().invoke(cli.app, ["skills", "show", "demo"])
    assert result.exit_code == 0, result.output
    assert "second" in result.output
    result = CliRunner().invoke(cli.app, ["skills", "show", "demo", "--version", "1"])
    assert result.exit_code == 0, result.output
    assert "first" in result.output


def test_skills_rollback_confirms_and_saves(monkeypatch, tmp_path: Path) -> None:
    _isolate(monkeypatch, tmp_path)
    store = SkillStore(load_settings())
    store.save(build_skill("demo", "D.", "first"))
    store.save(build_skill("demo", "D.", "second"))
    result = CliRunner().invoke(cli.app, ["skills", "rollback", "demo", "1"], input="y\n")
    assert result.exit_code == 0, result.output
    assert "rolled back" in result.output
    assert store.load("demo").body == "first"
    assert store.load("demo").version == 3


def test_skills_rollback_decline_keeps_version(monkeypatch, tmp_path: Path) -> None:
    _isolate(monkeypatch, tmp_path)
    store = SkillStore(load_settings())
    store.save(build_skill("demo", "D.", "first"))
    store.save(build_skill("demo", "D.", "second"))
    result = CliRunner().invoke(cli.app, ["skills", "rollback", "demo", "1"], input="n\n")
    assert result.exit_code == 0, result.output
    assert "Not rolled back" in result.output
    assert store.load("demo").body == "second"


def test_skills_enable_and_disable(monkeypatch, tmp_path: Path) -> None:
    _isolate(monkeypatch, tmp_path)
    store = SkillStore(load_settings())
    store.save(build_skill("demo", "D.", "body"))
    result = CliRunner().invoke(cli.app, ["skills", "disable", "demo"])
    assert result.exit_code == 0, result.output
    assert "disabled" in result.output
    assert store.is_enabled("demo") is False
    assert store.load("demo").version == 1  # no version bump
    result = CliRunner().invoke(cli.app, ["skills", "enable", "demo"])
    assert result.exit_code == 0, result.output
    assert "enabled" in result.output
    assert store.is_enabled("demo") is True


def test_skills_enable_unknown_fails(monkeypatch, tmp_path: Path) -> None:
    _isolate(monkeypatch, tmp_path)
    result = CliRunner().invoke(cli.app, ["skills", "enable", "nope"])
    assert result.exit_code == 1
    assert "no such skill" in result.output


def test_triggered_skill_runs_then_model_answers(
    monkeypatch, tmp_path: Path
) -> None:
    """Agent.run_triggered_skill: skill_use first (gated), then the model."""
    import atlas.tools
    from atlas.agent import Agent
    from atlas.agent.session import SessionStore

    ws, st = _isolate(monkeypatch, tmp_path)
    ws.mkdir(parents=True, exist_ok=True)
    settings = load_settings()
    assert settings.workspace == ws.resolve()
    assert settings.state_dir == st.resolve()
    SkillStore(settings).save(
        build_skill("standup", "Prep.", "Do the standup.", triggers=["standup"])
    )
    client = ScriptedClient([LLMResponse(text="standup done", tool_calls=[])])
    agent = Agent(
        client,
        settings,
        SessionStore(st / "s.db"),
        atlas.tools.all_tools(),
        echo=lambda _s: None,
        confirm_fn=lambda _q: True,
    )
    reply = agent.run_triggered_skill("standup", "standup")
    assert reply == "standup done"
    assert any(
        m.get("role") == "tool"
        and m.get("name") == "skill_use"
        and "Do the standup." in str(m.get("content"))
        for m in agent.messages
    )


import pytest


@pytest.mark.parametrize('action', ['enable', 'disable'])
def test_missing_skill_toggle_cli_writes_nothing(monkeypatch, tmp_path, action):
    _isolate(monkeypatch, tmp_path)
    settings = load_settings()
    before = {p.relative_to(settings.state_dir): p.read_bytes()
              for p in settings.state_dir.rglob('*') if p.is_file()}
    result = CliRunner().invoke(cli.app, ['skills', action, 'well-formed-missing'])
    assert result.exit_code == 1
    assert 'no such skill' in result.output
    assert {p.relative_to(settings.state_dir): p.read_bytes()
            for p in settings.state_dir.rglob('*') if p.is_file()} == before
