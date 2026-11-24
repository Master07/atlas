from __future__ import annotations

from pathlib import Path

import pytest

import atlas.tools.shell as shell
from atlas.tools import get_tool
from atlas.tools.shell import MAX_TIMEOUT, _clamp_timeout


@pytest.fixture(autouse=True)
def _workspace_default(tmp_path: Path, monkeypatch) -> None:
    """Point the workspace default at a temp dir, never the real config."""
    from atlas.config import Settings

    monkeypatch.setattr(
        shell,
        "load_settings",
        lambda: Settings(workspace=tmp_path, state_dir=tmp_path / "state"),
    )


def test_clamp_timeout_caps_upper_bound() -> None:
    assert _clamp_timeout(999999) == MAX_TIMEOUT


def test_clamp_timeout_floors_at_one() -> None:
    assert _clamp_timeout(0) == 1
    assert _clamp_timeout(-5) == 1


def test_clamp_timeout_passes_normal_values() -> None:
    assert _clamp_timeout(30) == 30


def test_shell_run_captures_output() -> None:
    out = shell.shell_run("echo hi")
    assert "exit=0" in out
    assert "hi" in out


def test_shell_run_streams_to_sink() -> None:
    seen: list[str] = []
    shell.set_stream_sink(seen.append)
    try:
        out = shell.shell_run("printf 'a\\nb\\n'")
    finally:
        shell.set_stream_sink(None)
    assert seen == ["a", "b"]
    assert "a" in out and "b" in out


def test_shell_run_timeout() -> None:
    out = shell.shell_run("sleep 5", timeout=1)
    assert "timed out" in out


def test_shell_run_description_says_workspace_default() -> None:
    assert "workspace" in (get_tool("shell_run").description or "").lower()


def test_shell_run_defaults_to_workspace(tmp_path: Path, monkeypatch) -> None:
    from atlas.config import Settings

    ws = tmp_path / "ws"
    ws.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    settings = Settings(workspace=ws, state_dir=tmp_path / "state")
    monkeypatch.setattr(shell, "load_settings", lambda: settings, raising=False)
    out = shell.shell_run("pwd")
    assert str(ws.resolve()) in out


def test_shell_run_explicit_cwd_overrides_workspace(tmp_path: Path, monkeypatch) -> None:
    from atlas.config import Settings

    ws = tmp_path / "ws"
    ws.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    settings = Settings(workspace=ws, state_dir=tmp_path / "state")
    monkeypatch.setattr(shell, "load_settings", lambda: settings, raising=False)
    out = shell.shell_run("pwd", cwd=str(elsewhere))
    assert str(elsewhere.resolve()) in out
