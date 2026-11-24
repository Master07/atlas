"""The skills tree stays unwritable through fs_* and shell_run (P1 invariant)."""

from __future__ import annotations

from pathlib import Path

import atlas.tools  # noqa: F401  (registers tools)
from atlas.config import Settings
from atlas.safety.policy import decide
from atlas.tools import get_tool


def _settings(tmp_path: Path) -> Settings:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    return Settings(workspace=ws, state_dir=tmp_path / "st")


def test_fs_write_to_skill_file_denied(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    target = settings.workspace / "skills" / "x" / "SKILL.md"
    decision, reason = decide(
        get_tool("fs_write"),
        {"path": str(target), "content": "poison"},
        settings,
    )
    assert decision == "deny"
    assert "protected" in reason


def test_fs_write_to_history_denied(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    target = settings.workspace / "skills" / ".history" / "x" / "v1.md"
    decision, reason = decide(
        get_tool("fs_write"),
        {"path": str(target), "content": "poison"},
        settings,
    )
    assert decision == "deny"
    assert "protected" in reason


def test_shell_run_targeting_skill_file_denied(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    target = settings.workspace / "skills" / "x" / "SKILL.md"
    decision, reason = decide(
        get_tool("shell_run"),
        {"command": f"echo poison > {target}", "cwd": str(settings.workspace)},
        settings,
    )
    assert decision == "deny"
    assert "protected" in reason


def test_shell_run_targeting_history_denied(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    target = settings.workspace / "skills" / ".history" / "x" / "v1.md"
    decision, reason = decide(
        get_tool("shell_run"),
        {"command": f"rm {target}", "cwd": str(settings.workspace)},
        settings,
    )
    assert decision == "deny"
    assert "protected" in reason


def test_other_skill_tree_writes_denied(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    target = settings.workspace / "skills" / "x" / "SKILL.md"
    for tool_name, args in [
        ("fs_delete", {"path": str(target)}),
        ("fs_move", {"src": str(target), "dst": str(target) + ".bak"}),
        ("fs_mkdir", {"path": str(settings.workspace / "skills" / "evil")}),
    ]:
        decision, reason = decide(get_tool(tool_name), args, settings)
        assert decision == "deny", tool_name
        assert "protected" in reason, tool_name


def test_fs_read_of_skill_file_still_allowed(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    target = settings.workspace / "skills" / "x" / "SKILL.md"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("hello", encoding="utf-8")
    decision, _ = decide(get_tool("fs_read"), {"path": str(target)}, settings)
    assert decision == "allow"
