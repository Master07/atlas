from __future__ import annotations

"""R1: the loop, the policy gate, the approval card and execution must share one
default cwd — the loop's own ``settings.workspace`` — never a re-read from disk."""

import os
from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
import atlas.tools.shell as shell
from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.approvals import Confirmation
from atlas.config import Settings
from atlas.safety.policy import decide
from atlas.tools import get_tool
from atlas.tools.base import Tool


@pytest.fixture(autouse=True)
def _sandbox_home(tmp_path: Path, monkeypatch) -> Path:
    """Never let config resolution see the real HOME/XDG dirs in these tests.

    `default_config_dir` is patched too, so even the pre-fix `load_settings()`
    path inside `shell_run` can only read this fixture's config.
    """
    import atlas.config as config_mod

    home = tmp_path / "home"
    fake_config_dir = home / ".config" / "atlas"
    fake_config_dir.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    for var in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(config_mod, "default_config_dir", lambda: fake_config_dir)
    disk_ws = tmp_path / "disk-ws"
    disk_ws.mkdir(exist_ok=True)
    disk_state = tmp_path / "disk-state"
    disk_state.mkdir(exist_ok=True)
    cfg = fake_config_dir / "config.toml"
    cfg.write_text(f'workspace = "{disk_ws}"\nstate_dir = "{disk_state}"\n')
    monkeypatch.setenv("ATLAS_CONFIG", str(cfg))
    return home


@pytest.fixture
def loop_ws(tmp_path: Path) -> Path:
    ws = tmp_path / "ws"
    ws.mkdir()
    return ws


def _settings(ws: Path, state: Path) -> Settings:
    settings = Settings(workspace=ws, state_dir=state)
    settings.policy.include_cwd = False
    settings.policy.allow_roots = [ws]
    return settings


def _agent(settings: Settings, seen: list[Confirmation]) -> Agent:
    tool = get_tool("shell_run")
    assert tool is not None

    def confirm_detail(conf: Confirmation) -> bool:
        seen.append(conf)
        return True

    return Agent(
        None,  # type: ignore[arg-type]  (_execute never touches the client)
        settings,
        SessionStore(settings.state_dir / "s.db"),
        [tool],
        echo=lambda _s: None,
        confirm_detail_fn=confirm_detail,
    )


def _disk_config_with_other_workspace(tmp_path: Path, monkeypatch) -> Path:
    """The on-disk config workspace (written by the sandbox fixture); it differs
    from the loop's injected Settings by construction."""
    assert Path(os.environ["ATLAS_CONFIG"]).exists()
    return tmp_path / "disk-ws"


def test_missing_cwd_uses_loop_workspace_end_to_end(
    tmp_path: Path, loop_ws: Path, monkeypatch
) -> None:
    """Gate, approval card and execution all see the loop's workspace.

    Exact R1 repro: an AgentLoop built with injected Settings, a *different*
    workspace on disk, and `shell_run` without `cwd`.
    """
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    disk_ws = _disk_config_with_other_workspace(tmp_path, monkeypatch)

    settings = _settings(loop_ws, tmp_path / "state")
    seen: list[Confirmation] = []
    agent = _agent(settings, seen)

    args = {"command": "pwd"}
    result = agent._execute("shell_run", args)

    # The on-disk workspace is outside the loop's allowed roots: had execution
    # used it, it would run somewhere the gate itself would deny.
    gated, _ = decide(get_tool("shell_run"), {"command": "pwd", "cwd": str(disk_ws)}, settings)
    assert gated == "deny"

    assert len(seen) == 1
    assert seen[0].args.get("cwd") == str(loop_ws)
    # The card shows repr() of the args, which doubles every backslash on Windows (B3).
    assert repr(str(loop_ws)) in seen[0].question
    assert str(loop_ws.resolve()) in result
    assert "cwd" not in args  # the caller's dict is never mutated


def test_none_cwd_is_filled_like_missing_cwd(
    tmp_path: Path, loop_ws: Path, monkeypatch
) -> None:
    """Sibling variant: an explicit `"cwd": None` is filled the same way."""
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    _disk_config_with_other_workspace(tmp_path, monkeypatch)

    settings = _settings(loop_ws, tmp_path / "state")
    seen: list[Confirmation] = []
    agent = _agent(settings, seen)

    args: dict = {"command": "pwd", "cwd": None}
    result = agent._execute("shell_run", args)

    assert len(seen) == 1
    assert seen[0].args.get("cwd") == str(loop_ws)
    # The card shows repr() of the args, which doubles every backslash on Windows (B3).
    assert repr(str(loop_ws)) in seen[0].question
    assert str(loop_ws.resolve()) in result
    assert args == {"command": "pwd", "cwd": None}


def test_explicit_cwd_is_unchanged(tmp_path: Path, loop_ws: Path, monkeypatch) -> None:
    """Benign control: an explicit in-roots cwd passes through untouched."""
    inner = loop_ws / "sub"
    inner.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    settings = _settings(loop_ws, tmp_path / "state")
    seen: list[Confirmation] = []
    agent = _agent(settings, seen)

    result = agent._execute("shell_run", {"command": "pwd", "cwd": str(inner)})

    assert len(seen) == 1
    assert seen[0].args["cwd"] == str(inner)
    assert str(inner.resolve()) in result


def test_explicit_cwd_outside_roots_still_denied(
    tmp_path: Path, loop_ws: Path, monkeypatch
) -> None:
    """The fill-in must not weaken the existing cwd gate."""
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()

    settings = _settings(loop_ws, tmp_path / "state")
    seen: list[Confirmation] = []
    agent = _agent(settings, seen)

    result = agent._execute("shell_run", {"command": "pwd", "cwd": str(elsewhere)})

    assert result.startswith("DENIED")
    assert seen == []


def test_other_tools_are_not_touched(tmp_path: Path, loop_ws: Path) -> None:
    """Benign control: only `shell_run` gets a cwd; other tools pass through."""
    recorded: list[dict] = []

    def run(text: str) -> str:
        recorded.append({"text": text})
        return f"echoed {text}"

    echoer = Tool(
        name="echoer",
        description="echo text",
        parameters={"type": "object", "properties": {"text": {"type": "string"}}},
        risk="confirm",
        func=run,
    )
    settings = _settings(loop_ws, tmp_path / "state")
    seen: list[Confirmation] = []
    agent = Agent(
        None,  # type: ignore[arg-type]
        settings,
        SessionStore(settings.state_dir / "s.db"),
        [echoer],
        echo=lambda _s: None,
        confirm_detail_fn=lambda c: (seen.append(c), True)[1],
    )

    result = agent._execute("echoer", {"text": "hi"})

    assert result == "echoed hi"
    assert seen[0].args == {"text": "hi"}


def test_shell_tool_never_calls_load_settings(
    tmp_path: Path, loop_ws: Path, monkeypatch
) -> None:
    """`shell_run` must not re-read config from disk on every call."""

    def _boom() -> Settings:
        raise AssertionError("shell_run called load_settings")

    monkeypatch.setattr(shell, "load_settings", _boom, raising=False)

    settings = _settings(loop_ws, tmp_path / "state")
    seen: list[Confirmation] = []
    agent = _agent(settings, seen)

    result = agent._execute("shell_run", {"command": "pwd"})

    assert "exit=0" in result
    assert str(loop_ws.resolve()) in result


def test_direct_shell_run_without_cwd_uses_process_cwd(
    tmp_path: Path, monkeypatch
) -> None:
    """Outside the loop there is no Settings to fill from: plain subprocess
    semantics (process cwd), no config re-read."""
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    out = shell.shell_run("pwd")

    assert str(elsewhere.resolve()) in out


def test_c2_empty_cwd_is_filled_like_missing_cwd(
    tmp_path: Path, loop_ws: Path, monkeypatch
) -> None:
    """C2: `"cwd": ""` is treated as missing, not as "the process cwd"."""
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    settings = _settings(loop_ws, tmp_path / "state")
    seen: list[Confirmation] = []
    agent = _agent(settings, seen)

    args: dict = {"command": "pwd", "cwd": ""}
    result = agent._execute("shell_run", args)

    assert len(seen) == 1
    assert seen[0].args.get("cwd") == str(loop_ws)
    assert str(loop_ws.resolve()) in result
    assert str(elsewhere.resolve()) not in result
    assert args == {"command": "pwd", "cwd": ""}
