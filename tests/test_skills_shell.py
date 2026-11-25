"""Shell quoting for values substituted into ``shell_run.command``."""

from __future__ import annotations

import shlex
from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.platform.base import effective_platform
from atlas.skills.model import SkillError, build_skill
from atlas.skills.runtime import execute_skill, quote_shell_value
from atlas.skills.store import SkillStore


def test_posix_quotes_dangerous_value() -> None:
    assert quote_shell_value("x; rm -rf ~", "darwin") == shlex.quote("x; rm -rf ~")
    assert quote_shell_value("x; rm -rf ~", "linux") == "'x; rm -rf ~'"


def test_win32_single_quotes_with_doubling() -> None:
    assert quote_shell_value("x; rm -rf ~", "win32") == "'x; rm -rf ~'"
    assert quote_shell_value("don't", "win32") == "'don''t'"
    assert quote_shell_value("a'b'c", "win32") == "'a''b''c'"


@pytest.mark.parametrize("platform", ["darwin", "win32", "linux"])
@pytest.mark.parametrize("bad", ["a\nb", "a\rb", "a\0b", "\n"])
def test_newline_and_nul_rejected(platform: str, bad: str) -> None:
    with pytest.raises(SkillError, match="newline or NUL"):
        quote_shell_value(bad, platform)


@pytest.mark.parametrize(
    "char",
    [
        "\u2018",
        "\u2019",
        "\u201a",
        "\u201b",
        "\u201c",
        "\u201d",
        "\u201e",
        "\u201f",
    ],
)
def test_win32_rejects_unicode_quotes(char: str) -> None:
    """PowerShell treats U+2018-U+201F as quotes, so the string would close early."""
    with pytest.raises(SkillError, match="Unicode quote"):
        quote_shell_value(f"a{char}b", "win32")


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_posix_accepts_unicode_quotes(platform: str) -> None:
    """POSIX shells give these no special meaning, so shlex quoting is safe."""
    assert quote_shell_value("a\u2019b", platform) == shlex.quote("a\u2019b")


def _skill():
    return build_skill(
        "echoer",
        "Echo.",
        "said {{back}}",
        inputs={"since": {"type": "string"}},
        steps=[
            {
                "tool": "shell_run",
                "args": {"command": "echo {{since}}"},
                "save_as": "back",
            }
        ],
    )


def test_command_value_quoted_posix() -> None:
    captured: dict = {}

    def fake(name: str, args: dict) -> str:
        captured.update(args)
        return "ok"

    out = execute_skill(
        _skill(), {"since": "x; rm -rf ~"}, fake, platform_name="darwin"
    )
    assert captured["command"] == "echo 'x; rm -rf ~'"
    assert "said ok" in out


def test_command_value_quoted_win32() -> None:
    captured: dict = {}

    def fake(name: str, args: dict) -> str:
        captured.update(args)
        return "ok"

    execute_skill(_skill(), {"since": "don't"}, fake, platform_name="win32")
    assert captured["command"] == "echo 'don''t'"


def test_newline_value_stops_the_skill() -> None:
    def fake(name: str, args: dict) -> str:  # pragma: no cover - never reached
        raise AssertionError("executor must not run")

    out = execute_skill(_skill(), {"since": "a\nb"}, fake, platform_name="darwin")
    assert "stopped at step 1 (shell_run)" in out
    assert "newline or NUL" in out


def test_non_command_args_get_raw_values() -> None:
    captured: dict = {}

    def fake(name: str, args: dict) -> str:
        captured.update(args)
        return "ok"

    skill = build_skill(
        "writer",
        "Write.",
        "done",
        inputs={"since": {"type": "string"}},
        steps=[
            {
                "tool": "fs_write",
                "args": {"path": "f.txt", "content": "raw: {{since}}"},
            }
        ],
    )
    execute_skill(skill, {"since": "x; rm -rf ~"}, fake, platform_name="darwin")
    assert captured["content"] == "raw: x; rm -rf ~"


def test_shell_cwd_and_timeout_get_raw_values() -> None:
    captured: dict = {}

    def fake(name: str, args: dict) -> str:
        captured.update(args)
        return "ok"

    skill = build_skill(
        "runner",
        "Run.",
        "done",
        inputs={"loc": {"type": "string"}},
        steps=[
            {
                "tool": "shell_run",
                "args": {"command": "pwd", "cwd": "{{loc}}"},
            }
        ],
    )
    execute_skill(skill, {"loc": "/tmp/some dir"}, fake, platform_name="win32")
    assert captured["command"] == "pwd"
    assert captured["cwd"] == "/tmp/some dir"


def test_effective_platform_override_selects_quoting(
    tmp_path: Path, monkeypatch
) -> None:
    """End to end through the loop: ATLAS_PLATFORM=win32 quotes PowerShell-style."""
    from atlas.agent import Agent
    from atlas.agent.session import SessionStore
    from atlas.config import Settings
    from atlas.tools import all_tools

    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    assert effective_platform() == "win32"

    class Client:
        def chat(self, messages, tools):
            raise AssertionError("no model calls expected")

    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    settings = Settings(workspace=ws, state_dir=tmp_path / "st")
    agent = Agent(
        Client(),
        settings,
        SessionStore(tmp_path / "s.db"),
        all_tools(),
        echo=lambda _s: None,
        confirm_fn=lambda _q: True,
    )
    SkillStore(settings).save(_skill())
    captured: dict = {}
    real_execute = agent._execute

    def spy(name: str, args: dict) -> str:
        if name == "shell_run":
            captured.update(args)
            return "ok"
        return real_execute(name, args)

    monkeypatch.setattr(agent, "_execute", spy)
    agent.new_session()
    out = agent._execute("skill_use", {"name": "echoer", "inputs": {"since": "a'b"}})
    assert "said ok" in out
    assert captured["command"] == "echo 'a''b'"
