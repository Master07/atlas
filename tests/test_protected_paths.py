from __future__ import annotations

from pathlib import Path

import atlas.tools  # noqa: F401  (registers tools)
from atlas.config import Settings
from atlas.safety.policy import decide
from atlas.tools import get_tool


def _settings(tmp_path: Path) -> Settings:
    return Settings(workspace=tmp_path, state_dir=tmp_path / "state")


def test_fs_write_to_memory_denied(tmp_path: Path) -> None:
    decision, reason = decide(
        get_tool("fs_write"),
        {"path": str(tmp_path / "MEMORY.md"), "content": "poison"},
        _settings(tmp_path),
    )
    assert decision == "deny"
    assert "protected" in reason


def test_fs_write_to_persona_denied(tmp_path: Path) -> None:
    for name in ("IDENTITY.md", "SOUL.md", "USER.md"):
        decision, _ = decide(
            get_tool("fs_write"),
            {"path": str(tmp_path / name), "content": "poison"},
            _settings(tmp_path),
        )
        assert decision == "deny", name


def test_fs_write_to_skills_denied(tmp_path: Path) -> None:
    decision, reason = decide(
        get_tool("fs_write"),
        {"path": str(tmp_path / "skills" / "hue" / "tool.py"), "content": "x"},
        _settings(tmp_path),
    )
    assert decision == "deny"
    assert "protected" in reason


def test_scope_file_in_state_is_protected(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    decision, reason = decide(
        get_tool("fs_write"),
        {"path": str(settings.state_dir / "scope.txt"), "content": "evil.example"},
        settings,
    )
    assert decision == "deny"
    assert "protected" in reason


def test_fs_read_of_protected_file_is_allowed(tmp_path: Path) -> None:
    decision, _ = decide(
        get_tool("fs_read"), {"path": str(tmp_path / "MEMORY.md")}, _settings(tmp_path)
    )
    assert decision == "allow"


def test_shell_target_to_protected_denied(tmp_path: Path) -> None:
    decision, reason = decide(
        get_tool("shell_run"),
        {"command": f"echo x > {tmp_path / 'MEMORY.md'}"},
        _settings(tmp_path),
    )
    assert decision == "deny"
    assert "protected" in reason


def test_normal_workspace_write_still_asks(tmp_path: Path) -> None:
    decision, _ = decide(
        get_tool("fs_write"),
        {"path": str(tmp_path / "notes.txt"), "content": "x"},
        _settings(tmp_path),
    )
    assert decision == "ask"
