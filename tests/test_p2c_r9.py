"""R9: the unknown-token reason distinguishes unresolvable from cwd-unknown."""

from __future__ import annotations

from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.config import Settings
from atlas.safety.policy import decide
from atlas.tools import get_tool


@pytest.fixture
def bws(tmp_path: Path) -> Settings:
    ws = (tmp_path / "ws").resolve()
    (ws / "notes").mkdir(parents=True)
    (ws / "MEMORY.md").write_text("m", encoding="utf-8")
    (ws / "README.md").write_text("r", encoding="utf-8")
    return Settings(workspace=ws, state_dir=tmp_path / "st")


def _decide(settings: Settings, command: str) -> tuple[str, str]:
    settings.policy.mode = "full-auto"
    settings.policy.shell_allowlist = ["echo", "cat", "cd", "sh", "bash"]
    return decide(
        get_tool("shell_run"),
        {"command": command, "cwd": str(settings.workspace)},
        settings,
    )


# --- R9: reason text distinguishes unresolvable from cwd-unknown ----------


def test_win32_short_name_reason_is_not_cd(
    bws: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    decision, reason = _decide(bws, "echo x > MEMORY~1.MD")
    assert decision == "deny", reason
    assert "cwd unknown after cd" not in reason, reason
    assert "unresolvable path token" in reason, reason


def test_win32_stream_reason_is_not_cd(
    bws: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    decision, reason = _decide(bws, "cat notes.txt:secret")
    assert decision == "ask", reason
    assert "cwd unknown after cd" not in reason, reason
    assert "unresolvable path token" in reason, reason


def test_cd_unknown_reason_keeps_cd(
    bws: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    decision, reason = _decide(bws, "cd $X && echo x > MEMORY.md")
    assert decision == "deny", reason
    assert "cwd unknown after cd" in reason, reason
