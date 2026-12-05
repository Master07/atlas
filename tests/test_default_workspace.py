"""The default workspace must never sit inside a denied folder.

docs/reviews/P1_DEFAULT_WORKSPACE_PROPOSAL.md: on Windows and macOS the old
default, <platformdirs.user_data_dir("atlas")>/workspace, was inside the
config/state folder on the deny list, so fs_read/fs_list/fs_write/shell_run in
the default workspace were all denied. Option A (approved) moves it to
~/Atlas/workspace on Windows and macOS and keeps XDG on Linux.

Every test sets a temp HOME/USERPROFILE/LOCALAPPDATA/APPDATA and picks the
platform with ATLAS_PLATFORM, so the paths must come from the effective
platform and env vars, never from host platformdirs.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx
import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.config import Settings
from atlas.safety.policy import _protected_paths, decide
from atlas.tools import get_tool

PLATFORMS = ["win32", "darwin", "linux"]


@pytest.fixture(autouse=True)
def _reset_workspace_notice():
    import atlas.config as config_mod

    noticed = getattr(config_mod, "_noticed_old_workspaces", set())
    noticed.clear()
    yield
    noticed.clear()


def _home(tmp_path: Path, monkeypatch, platform: str) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    for var in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(var, str(home))
    monkeypatch.setenv("LOCALAPPDATA", str(home / "AppData" / "Local"))
    monkeypatch.setenv("APPDATA", str(home / "AppData" / "Roaming"))
    for var in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "ATLAS_CONFIG"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("ATLAS_PLATFORM", platform)
    monkeypatch.chdir(tmp_path)  # no ./atlas.toml in scope
    return home


def _expected_default(home: Path, platform: str) -> Path:
    if platform == "linux":
        return home / ".local" / "share" / "atlas" / "workspace"
    return home / "Atlas" / "workspace"


def _old_default(home: Path, platform: str) -> Path:
    """What <platformdirs.user_data_dir("atlas")>/workspace was before option A."""
    if platform == "win32":
        return home / "AppData" / "Local" / "atlas" / "atlas" / "workspace"
    if platform == "darwin":
        return home / "Library" / "Application Support" / "atlas" / "workspace"
    return home / ".local" / "share" / "atlas" / "workspace"


def _within(path: Path, root: Path) -> bool:
    """Host-path containment, case-insensitive like the filesystems involved."""
    p = os.path.normcase(os.path.abspath(path))
    r = os.path.normcase(os.path.abspath(root))
    return p == r or p.startswith(r.rstrip("\\/") + os.sep)


# --- location ------------------------------------------------------------------


@pytest.mark.parametrize("platform", PLATFORMS)
def test_default_workspace_location(tmp_path: Path, monkeypatch, platform: str) -> None:
    home = _home(tmp_path, monkeypatch, platform)
    assert Settings().workspace == _expected_default(home, platform)


def test_linux_default_workspace_follows_xdg_data_home(tmp_path: Path, monkeypatch) -> None:
    _home(tmp_path, monkeypatch, "linux")
    data = tmp_path / "xdg-data"
    monkeypatch.setenv("XDG_DATA_HOME", str(data))
    assert Settings().workspace == data / "atlas" / "workspace"


@pytest.mark.parametrize("platform", PLATFORMS)
def test_default_workspace_is_not_created(tmp_path: Path, monkeypatch, platform: str) -> None:
    home = _home(tmp_path, monkeypatch, platform)
    Settings()
    assert not _expected_default(home, platform).exists()
    assert not (home / "Atlas").exists()


# --- the invariant ---------------------------------------------------------------


@pytest.mark.parametrize("platform", PLATFORMS)
def test_default_workspace_is_outside_every_deny_and_protected_path(
    tmp_path: Path, monkeypatch, platform: str
) -> None:
    _home(tmp_path, monkeypatch, platform)
    settings = Settings()
    ws = settings.workspace

    for denied in settings.policy.effective_deny_paths():
        assert not _within(ws, denied), f"workspace {ws} is inside deny path {denied}"
        assert not _within(denied, ws), f"workspace {ws} contains deny path {denied}"

    protected = _protected_paths(settings)
    for path in protected:
        assert not _within(ws, path), f"workspace {ws} is inside protected path {path}"
    # Inside the workspace, only the control files stay protected
    # (MEMORY.proposed.md joined in P2b; memory/ daily notes joined in A4 §8.3).
    inside = {p.name for p in protected if _within(p, ws)}
    assert inside == {
        "IDENTITY.md",
        "SOUL.md",
        "USER.md",
        "MEMORY.md",
        "MEMORY.proposed.md",
        "memory",
        "HEARTBEAT.md",
        "skills",
        "scope.txt",
    }


# --- the original repros ---------------------------------------------------------

_POSIX_EMULATION_ON_WINDOWS = (
    "posix emulation on a Windows host: normpath() builds a PurePosixPath from a "
    "backslash path (one segment), so containment can't be decided. The path "
    "invariant above covers this platform on every host."
)


def _skip_if_unrepresentable(platform: str) -> None:
    if sys.platform == "win32" and platform != "win32":
        pytest.skip(_POSIX_EMULATION_ON_WINDOWS)


@pytest.mark.parametrize("platform", ["win32", "darwin"])
@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("fs_read", {"path": "{ws}/notes.txt"}),
        ("fs_list", {"path": "{ws}"}),
        ("fs_write", {"path": "{ws}/notes.txt", "content": "x"}),
        ("shell_run", {"command": "dir"}),
    ],
    ids=["fs_read", "fs_list", "fs_write", "shell_run"],
)
def test_proposal_repro_default_workspace_tools_not_denied(
    tmp_path: Path, monkeypatch, platform: str, tool: str, args: dict
) -> None:
    """The proposal's Windows repro and the reviewer's macOS repro: with default
    Settings(), these were all `deny: path is on the deny list`."""
    _skip_if_unrepresentable(platform)
    _home(tmp_path, monkeypatch, platform)
    settings = Settings()
    settings.policy.include_cwd = False
    ws = str(settings.workspace)
    filled = {k: v.replace("{ws}", ws) if isinstance(v, str) else v for k, v in args.items()}

    decision, reason = decide(get_tool(tool), filled, settings)
    assert decision in ("allow", "ask"), f"{tool}: {decision} ({reason})"


# --- unchanged cases -------------------------------------------------------------


@pytest.mark.parametrize("platform", PLATFORMS)
def test_commandcode_legacy_workspace_still_wins(
    tmp_path: Path, monkeypatch, platform: str
) -> None:
    home = _home(tmp_path, monkeypatch, platform)
    legacy = home / "CommandCode" / "atlas" / "workspace"
    legacy.mkdir(parents=True)
    assert Settings().workspace == legacy


@pytest.mark.parametrize("platform", PLATFORMS)
def test_source_checkout_workspace_does_not_win(
    tmp_path: Path, monkeypatch, platform: str
) -> None:
    # ~/CommandCode/atlas can be the Atlas repo itself. Its workspace/ holds tracked
    # templates, so it always exists; using it would write the user's notes and logs
    # into the repo. The platform default wins instead.
    home = _home(tmp_path, monkeypatch, platform)
    checkout = home / "CommandCode" / "atlas"
    (checkout / "workspace").mkdir(parents=True)
    (checkout / "src" / "atlas").mkdir(parents=True)
    (checkout / "pyproject.toml").write_text('[project]\nname = "atlas"\n', encoding="utf-8")
    workspace = Settings().workspace
    assert workspace != checkout / "workspace"
    assert checkout not in workspace.parents


@pytest.mark.parametrize("platform", PLATFORMS)
def test_explicit_workspace_in_config_is_used_as_is(
    tmp_path: Path, monkeypatch, platform: str
) -> None:
    _home(tmp_path, monkeypatch, platform)
    mine = tmp_path / "my-ws"
    cfg = tmp_path / "atlas.toml"
    cfg.write_text(f'workspace = "{mine.as_posix()}"\n', encoding="utf-8")
    monkeypatch.setenv("ATLAS_CONFIG", str(cfg))

    from atlas.config import load_settings

    assert load_settings().workspace == mine.resolve()


# --- the old default: notice only ------------------------------------------------


@pytest.mark.parametrize("platform", ["win32", "darwin"])
def test_old_default_workspace_with_files_gets_one_notice(
    tmp_path: Path, monkeypatch, capsys, platform: str
) -> None:
    home = _home(tmp_path, monkeypatch, platform)
    old = _old_default(home, platform)
    old.mkdir(parents=True)
    (old / "MEMORY.md").write_text("notes\n", encoding="utf-8")

    first = Settings().workspace
    second = Settings().workspace

    assert first == second == _expected_default(home, platform)  # not the old one
    err = capsys.readouterr().err
    assert err.count("atlas: your old workspace") == 1, err
    assert str(old) in err and str(_expected_default(home, platform)) in err
    assert (old / "MEMORY.md").exists()  # nothing moved or deleted


@pytest.mark.parametrize("platform", ["win32", "darwin"])
def test_empty_old_default_workspace_gets_no_notice(
    tmp_path: Path, monkeypatch, capsys, platform: str
) -> None:
    home = _home(tmp_path, monkeypatch, platform)
    _old_default(home, platform).mkdir(parents=True)
    Settings()
    assert "old workspace" not in capsys.readouterr().err


def test_linux_never_gets_an_old_workspace_notice(tmp_path: Path, monkeypatch, capsys) -> None:
    home = _home(tmp_path, monkeypatch, "linux")
    ws = _expected_default(home, "linux")
    ws.mkdir(parents=True)
    (ws / "MEMORY.md").write_text("notes\n", encoding="utf-8")
    assert Settings().workspace == ws
    assert "old workspace" not in capsys.readouterr().err


# --- atlas doctor ----------------------------------------------------------------


def _doctor(monkeypatch) -> str:
    from typer.testing import CliRunner

    import atlas.cli as cli

    def no_ollama(*_a, **_k):
        raise httpx.ConnectError("offline in tests")

    monkeypatch.setattr(cli.httpx, "get", no_ollama)
    result = CliRunner().invoke(cli.app, ["doctor"], env={"COLUMNS": "400"})
    assert result.exit_code == 0, result.output
    return " ".join(result.output.split())  # undo rich line wrapping


def test_doctor_shows_old_workspace_notice(tmp_path: Path, monkeypatch) -> None:
    home = _home(tmp_path, monkeypatch, sys.platform if sys.platform in PLATFORMS else "linux")
    platform = os.environ["ATLAS_PLATFORM"]
    if platform == "linux":
        pytest.skip("Linux keeps its old default, so there is no old workspace")
    old = _old_default(home, platform)
    old.mkdir(parents=True)
    (old / "MEMORY.md").write_text("notes\n", encoding="utf-8")

    out = _doctor(monkeypatch)
    assert "old workspace" in out and str(old) in out


def test_doctor_warns_when_configured_workspace_is_denied(tmp_path: Path, monkeypatch) -> None:
    home = _home(tmp_path, monkeypatch, sys.platform if sys.platform in PLATFORMS else "linux")
    denied_ws = home / ".ssh" / "ws"  # ~/.ssh is in every platform's deny pack
    cfg = tmp_path / "atlas.toml"
    cfg.write_text(f'workspace = "{denied_ws.as_posix()}"\n', encoding="utf-8")
    monkeypatch.setenv("ATLAS_CONFIG", str(cfg))

    out = _doctor(monkeypatch)
    assert "workspace is inside a deny path" in out, out


def test_doctor_has_no_workspace_warning_by_default(tmp_path: Path, monkeypatch) -> None:
    _home(tmp_path, monkeypatch, sys.platform if sys.platform in PLATFORMS else "linux")
    out = _doctor(monkeypatch)
    assert "deny path" not in out.split("deny paths")[0]
    assert "workspace is inside a deny path" not in out
    assert "old workspace" not in out
