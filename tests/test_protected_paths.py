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


def test_screenshot_tools_cannot_overwrite_memory(tmp_path: Path) -> None:
    target = str(tmp_path / "MEMORY.md")
    for name in ("screen_capture", "peekaboo_screenshot", "browser_screenshot"):
        decision, reason = decide(get_tool(name), {"path": target}, _settings(tmp_path))
        assert decision == "deny", name
        assert "protected" in reason, name


def test_screenshot_tool_cannot_overwrite_persona(tmp_path: Path) -> None:
    decision, _ = decide(
        get_tool("screen_capture"), {"path": str(tmp_path / "IDENTITY.md")}, _settings(tmp_path)
    )
    assert decision == "deny"


def test_move_into_protected_denied(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    decision, _ = decide(
        get_tool("fs_move"),
        {"src": str(tmp_path / "payload.md"), "dst": str(tmp_path / "MEMORY.md")},
        settings,
    )
    assert decision == "deny"


def test_move_out_of_protected_denied(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    decision, _ = decide(
        get_tool("fs_move"),
        {"src": str(tmp_path / "MEMORY.md"), "dst": str(tmp_path / "stolen.md")},
        settings,
    )
    assert decision == "deny"


def test_legacy_workspace_scope_is_protected(tmp_path: Path) -> None:
    decision, reason = decide(
        get_tool("fs_write"),
        {"path": str(tmp_path / "scope.txt"), "content": "evil.example"},
        _settings(tmp_path),
    )
    assert decision == "deny"
    assert "protected" in reason


def test_scheduler_logs_are_protected(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    for name in ("jobs.log", "heartbeat.log"):
        decision, _ = decide(
            get_tool("fs_write"),
            {"path": str(settings.state_dir / name), "content": "x"},
            settings,
        )
        assert decision == "deny", name
