from __future__ import annotations

import sys
import tomllib
from pathlib import Path

import pytest

from atlas.config import Settings

EXAMPLE = Path(__file__).resolve().parent.parent / "atlas.toml.example"


def test_example_config_parses_and_keys_are_top_level() -> None:
    data = tomllib.loads(EXAMPLE.read_text())
    settings = Settings(**data)
    # memory_autolog must be top-level, not swallowed into the [telegram] table.
    assert settings.memory_autolog is True
    assert settings.telegram.enabled is False
    assert settings.heartbeat.enabled is False
    assert settings.jobs == []


def _norm(p: Path) -> str:
    """Separator-insensitive path string: the same test runs on all CI hosts."""
    return str(p).replace("\\", "/")


def test_default_deny_paths_cover_personal_data(tmp_path: Path, monkeypatch) -> None:
    from atlas.config import PolicyConfig

    _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    names = [_norm(p) for p in PolicyConfig().effective_deny_paths()]
    assert any("Library/Messages" in n for n in names)
    assert any("openclaw" in n for n in names)


def test_default_deny_paths_on_linux(tmp_path: Path, monkeypatch) -> None:
    from atlas.config import PolicyConfig

    _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "linux")
    names = [_norm(p) for p in PolicyConfig().effective_deny_paths()]
    assert not any("Library/" in n for n in names)
    assert any(".ssh" in n for n in names)
    assert any("openclaw" in n for n in names)


def test_default_deny_paths_on_windows(tmp_path: Path, monkeypatch) -> None:
    from atlas.config import PolicyConfig

    _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    names = [_norm(p) for p in PolicyConfig().effective_deny_paths()]
    assert any("Microsoft/Credentials" in n for n in names)
    assert any("openclaw" in n for n in names)


def test_user_deny_paths_extend_the_pack(tmp_path: Path) -> None:
    from atlas.config import PolicyConfig

    policy = PolicyConfig(deny_paths=[tmp_path / "private"])
    names = [str(p) for p in policy.effective_deny_paths()]
    assert str(tmp_path / "private") in names
    assert any("openclaw" in n for n in names)  # pack still present


def test_deny_paths_replace_drops_the_pack(tmp_path: Path) -> None:
    from atlas.config import PolicyConfig

    policy = PolicyConfig(deny_paths=[tmp_path / "only"], deny_paths_replace=True)
    assert policy.effective_deny_paths() == [tmp_path / "only"]


def test_merge_keeps_pack_deny_when_user_list_set(tmp_path: Path, monkeypatch) -> None:
    """A user deny_paths entry must not drop the pack's browser-profile denies (M3)."""
    import atlas.tools  # noqa: F401
    from atlas.config import Settings
    from atlas.safety.policy import decide
    from atlas.tools import get_tool

    from pathlib import Path as _Path

    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    settings = Settings(workspace=tmp_path, state_dir=tmp_path / "state")
    settings.policy.deny_paths = [_Path("/some/user/path")]
    # A macOS browser profile from the pack is still denied.
    decision, _ = decide(
        get_tool("fs_read"),
        {"path": str(_Path.home() / "Library" / "Messages" / "chat.db")},
        settings,
    )
    assert decision == "deny"


@pytest.mark.skipif(
    sys.platform == "win32",
    reason=(
        "darwin emulation on a Windows host: normpath() builds a PurePosixPath from a "
        "backslash path, which is a single path segment, so 'home in path.parents' "
        "is always False. Not a deny_paths_replace bug; the host-native variant below "
        "covers it on Windows."
    ),
)
def test_replace_drops_pack_deny(tmp_path: Path, monkeypatch) -> None:
    import atlas.tools  # noqa: F401
    from atlas.config import Settings
    from atlas.safety.policy import decide
    from atlas.tools import get_tool

    from pathlib import Path as _Path

    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    settings = Settings(workspace=_Path.home(), state_dir=tmp_path / "state")
    settings.policy.deny_paths = [tmp_path / "only"]
    settings.policy.deny_paths_replace = True
    # With the pack dropped and home as an allowed root, the read is no longer denied.
    decision, _ = decide(
        get_tool("fs_read"),
        {"path": str(_Path.home() / "Library" / "Messages" / "chat.db")},
        settings,
    )
    assert decision == "allow"


def test_replace_drops_pack_deny_on_host_platform(tmp_path: Path, monkeypatch) -> None:
    """Same contract with the host's own pack (no ATLAS_PLATFORM override): ~/.ssh
    is in every platform's pack, so it is denied until deny_paths_replace drops it."""
    import atlas.tools  # noqa: F401
    from atlas.safety.policy import decide
    from atlas.tools import get_tool

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("ATLAS_PLATFORM", raising=False)
    key = str(home / ".ssh" / "id_ed25519")

    settings = Settings(workspace=home, state_dir=tmp_path / "state")
    assert decide(get_tool("fs_read"), {"path": key}, settings)[0] == "deny"

    settings.policy.deny_paths = [tmp_path / "only"]
    settings.policy.deny_paths_replace = True
    assert decide(get_tool("fs_read"), {"path": key}, settings)[0] == "allow"


def test_job_approvals_default_off() -> None:
    assert Settings().job_approvals is False


def test_invalid_policy_mode_rejected() -> None:
    import pytest
    from pydantic import ValidationError

    from atlas.config import PolicyConfig

    with pytest.raises(ValidationError):
        PolicyConfig(mode="readonley")


def test_invalid_folder_mode_rejected() -> None:
    import pytest
    from pydantic import ValidationError

    from atlas.config import PolicyConfig

    with pytest.raises(ValidationError):
        PolicyConfig(paths={"~/x": "automatic"})


def test_load_settings_expands_folder_paths(tmp_path: Path, monkeypatch) -> None:
    from atlas.config import load_settings

    cfg = tmp_path / "atlas.toml"
    cfg.write_text('[policy]\n[policy.paths]\n"~/scratch" = "auto"\n')
    monkeypatch.setenv("ATLAS_CONFIG", str(cfg))
    settings = load_settings()
    expected = str(Path("~/scratch").expanduser().resolve())
    assert settings.policy.paths == {expected: "auto"}


def _fake_home(tmp_path: Path, monkeypatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    # Path.home() reads USERPROFILE on Windows and ignores HOME (B2).
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.delenv("ATLAS_CONFIG", raising=False)
    monkeypatch.chdir(tmp_path)  # no ./atlas.toml in scope
    return home


def test_darwin_loads_config_from_xdg_style_dir(tmp_path: Path, monkeypatch) -> None:
    home = _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    cfg_dir = home / ".config" / "atlas"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "config.toml").write_text('provider = "openai"\n')

    from atlas.config import find_config_file, load_settings

    assert find_config_file() == cfg_dir / "config.toml"
    assert load_settings().provider == "openai"


def test_state_dir_is_xdg_style_on_darwin(tmp_path: Path, monkeypatch) -> None:
    home = _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    from atlas.platform import current

    assert current().config_dir() == home / ".config" / "atlas"
    assert current().state_dir() == home / ".local" / "state" / "atlas"


def test_xdg_env_overrides_default_base(tmp_path: Path, monkeypatch) -> None:
    _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "linux")
    cfg_base = tmp_path / "cfg"
    state_base = tmp_path / "state"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg_base))
    monkeypatch.setenv("XDG_STATE_HOME", str(state_base))
    from atlas.platform import current

    assert current().config_dir() == cfg_base / "atlas"
    assert current().state_dir() == state_base / "atlas"


def test_legacy_platformdirs_dir_wins_when_xdg_missing(tmp_path: Path, monkeypatch) -> None:
    home = _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    legacy = home / "Library" / "Application Support" / "atlas"
    legacy.mkdir(parents=True)
    (legacy / "config.toml").write_text('provider = "gemini"\n')

    from atlas.config import find_config_file, load_settings

    assert find_config_file() == legacy / "config.toml"
    assert load_settings().provider == "gemini"


def test_windows_uses_platformdirs(tmp_path: Path, monkeypatch) -> None:
    _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    from atlas.platform import current

    names = [str(p) for p in current().config_state_dirs()]
    # Both the platformdirs (primary on Windows) and XDG-style locations are denied.
    assert any("atlas" in n for n in names)
    assert len({str(p) for p in names}) == len(names)


# --- N8: prefer the dir that actually holds config/state ----------------------


def _legacy_dir(home: Path) -> Path:
    return home / "Library" / "Application Support" / "atlas"


def test_n8_empty_xdg_config_loses_to_legacy_with_config(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """Exact N8 repro: XDG dir exists but is empty while legacy holds config."""
    home = _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    (home / ".config" / "atlas").mkdir(parents=True)  # exists, but empty
    legacy = _legacy_dir(home)
    legacy.mkdir(parents=True)
    (legacy / "config.toml").write_text('provider = "openai"\n')

    from atlas.platform import current

    assert current().config_dir() == legacy
    assert "legacy" in capsys.readouterr().err


def test_n8_legacy_env_only_counts_as_config(tmp_path: Path, monkeypatch, capsys) -> None:
    home = _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    (home / ".config" / "atlas").mkdir(parents=True)
    legacy = _legacy_dir(home)
    legacy.mkdir(parents=True)
    (legacy / ".env").write_text("OPENAI_API_KEY=x\n")

    from atlas.platform import current

    assert current().config_dir() == legacy
    assert "legacy" in capsys.readouterr().err


def test_n8_primary_with_config_wins_over_legacy(tmp_path: Path, monkeypatch, capsys) -> None:
    home = _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    primary = home / ".config" / "atlas"
    primary.mkdir(parents=True)
    (primary / "config.toml").write_text('provider = "openai"\n')
    legacy = _legacy_dir(home)
    legacy.mkdir(parents=True)
    (legacy / "config.toml").write_text('provider = "gemini"\n')

    from atlas.platform import current

    assert current().config_dir() == primary
    assert "legacy" not in capsys.readouterr().err


def test_n8_empty_xdg_state_loses_to_legacy_with_files(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    home = _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    (home / ".local" / "state" / "atlas").mkdir(parents=True)
    legacy = _legacy_dir(home)
    legacy.mkdir(parents=True)
    (legacy / "approvals.log").write_text("ok\n")

    from atlas.platform import current

    assert current().state_dir() == legacy
    assert "legacy" in capsys.readouterr().err


def test_n8_fresh_home_uses_primary_without_notice(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    home = _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")

    from atlas.platform import current

    assert current().config_dir() == home / ".config" / "atlas"
    assert current().state_dir() == home / ".local" / "state" / "atlas"
    assert "legacy" not in capsys.readouterr().err


def test_deny_pack_covers_legacy_and_current_dirs(tmp_path: Path, monkeypatch) -> None:
    home = _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    from atlas.config import PolicyConfig

    names = [_norm(p) for p in PolicyConfig().effective_deny_paths()]
    assert any(n.endswith("/.config/atlas") for n in names)
    assert any(".local/state/atlas" in n for n in names)
    assert any("Application Support/atlas" in n for n in names)
    assert _norm(home) in " ".join(names)


# --- Host-independence: the darwin legacy dir is a historical constant --------
# Setting XDG_CONFIG_HOME/XDG_STATE_HOME makes host platformdirs return the XDG
# dirs (its XDGMixin); on a Linux host it returns XDG paths outright. Either way
# the pre-fix code collapsed the legacy candidate onto the XDG primary and never
# consulted ~/Library — so these fail on the pre-fix code on macOS too.


def test_darwin_legacy_config_wins_despite_xdg_env(tmp_path: Path, monkeypatch) -> None:
    home = _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-cfg"))
    legacy = _legacy_dir(home)
    legacy.mkdir(parents=True)
    (legacy / "config.toml").write_text('provider = "openai"\n')

    from atlas.platform import current

    assert current().config_dir() == legacy


def test_darwin_legacy_state_wins_despite_xdg_env(tmp_path: Path, monkeypatch) -> None:
    home = _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))
    legacy = _legacy_dir(home)
    legacy.mkdir(parents=True)
    (legacy / "approvals.log").write_text("ok\n")

    from atlas.platform import current

    assert current().state_dir() == legacy


def test_darwin_deny_pack_covers_library_despite_xdg_env(
    tmp_path: Path, monkeypatch
) -> None:
    _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-cfg"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))
    from atlas.config import PolicyConfig

    names = [_norm(p) for p in PolicyConfig().effective_deny_paths()]
    assert any("Application Support/atlas" in n for n in names)


# --- A2: Windows installs from before P1 keep their config/state ---------------
# Base used platformdirs.user_config_dir("atlas"), which adds the appname as the
# author: %LOCALAPPDATA%\atlas\atlas. DESIGN_V2 once said %APPDATA%\atlas. Both
# are legacy candidates now; the primary stays %LOCALAPPDATA%\atlas.


def _win_home(tmp_path: Path, monkeypatch) -> tuple[Path, Path]:
    home = _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    local = home / "AppData" / "Local"
    roaming = home / "AppData" / "Roaming"
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    monkeypatch.setenv("APPDATA", str(roaming))
    return local, roaming


def _windows_legacy_dirs(local: Path, roaming: Path) -> list[Path]:
    return [local / "atlas" / "atlas", roaming / "atlas"]


@pytest.mark.parametrize("which", [0, 1], ids=["localappdata-atlas-atlas", "appdata-atlas"])
def test_a2_windows_legacy_config_wins_over_empty_primary(
    tmp_path: Path, monkeypatch, capsys, which: int
) -> None:
    local, roaming = _win_home(tmp_path, monkeypatch)
    (local / "atlas").mkdir(parents=True)  # primary exists, but empty
    legacy = _windows_legacy_dirs(local, roaming)[which]
    legacy.mkdir(parents=True, exist_ok=True)
    (legacy / "config.toml").write_text('provider = "openai"\n', encoding="utf-8")

    from atlas.config import find_config_file, load_settings
    from atlas.platform import current

    assert current().config_dir() == legacy
    assert find_config_file() == legacy / "config.toml"
    assert load_settings().provider == "openai"
    assert "legacy" in capsys.readouterr().err


@pytest.mark.parametrize("which", [0, 1], ids=["localappdata-atlas-atlas", "appdata-atlas"])
def test_a2_windows_legacy_state_wins_over_empty_primary(
    tmp_path: Path, monkeypatch, which: int
) -> None:
    local, roaming = _win_home(tmp_path, monkeypatch)
    legacy = _windows_legacy_dirs(local, roaming)[which]
    legacy.mkdir(parents=True)
    (legacy / "approvals.log").write_text("ok\n", encoding="utf-8")

    from atlas.platform import current

    assert current().state_dir() == legacy


def test_a2_windows_primary_with_config_wins_over_legacy(tmp_path: Path, monkeypatch) -> None:
    local, roaming = _win_home(tmp_path, monkeypatch)
    primary = local / "atlas"
    for d in [primary, *_windows_legacy_dirs(local, roaming)]:
        d.mkdir(parents=True, exist_ok=True)
        (d / "config.toml").write_text('provider = "x"\n', encoding="utf-8")

    from atlas.platform import current

    assert current().config_dir() == primary


def test_a2_windows_fresh_home_uses_primary(tmp_path: Path, monkeypatch, capsys) -> None:
    local, _ = _win_home(tmp_path, monkeypatch)

    from atlas.platform import current

    assert current().config_dir() == local / "atlas"
    assert current().state_dir() == local / "atlas"
    assert "legacy" not in capsys.readouterr().err


def test_a2_windows_deny_pack_covers_legacy_dirs(tmp_path: Path, monkeypatch) -> None:
    local, roaming = _win_home(tmp_path, monkeypatch)
    from atlas.config import PolicyConfig

    denied = PolicyConfig().effective_deny_paths()
    for d in [local / "atlas", *_windows_legacy_dirs(local, roaming)]:
        assert d in denied, d
