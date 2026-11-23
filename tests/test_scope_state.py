from __future__ import annotations

from pathlib import Path

import pytest

from atlas.config import Settings
from atlas.safety.scope import load_scope, scope_file


def test_reads_state_dir(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    (state / "scope.txt").write_text("a.example\n# comment\n\nB.Example\n")
    settings = Settings(workspace=tmp_path / "ws", state_dir=state)
    assert scope_file(settings) == state / "scope.txt"
    assert load_scope(settings) == ["a.example", "b.example"]


def test_legacy_workspace_fallback_warns_on_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "scope.txt").write_text("legacy.example\n")
    settings = Settings(workspace=workspace, state_dir=tmp_path / "state")
    assert load_scope(settings) == ["legacy.example"]
    err = capsys.readouterr().err
    assert "legacy scope file" in err
    assert "deprecated" in err


def test_state_file_wins_over_legacy(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "scope.txt").write_text("legacy.example\n")
    state = tmp_path / "state"
    state.mkdir()
    (state / "scope.txt").write_text("state.example\n")
    settings = Settings(workspace=workspace, state_dir=state)
    assert load_scope(settings) == ["state.example"]


def test_missing_scope_returns_empty(tmp_path: Path) -> None:
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    assert load_scope(settings) == []
