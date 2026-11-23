from __future__ import annotations

import tomllib
from pathlib import Path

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


def test_default_deny_paths_cover_personal_data() -> None:
    from atlas.config import PolicyConfig

    names = [str(p) for p in PolicyConfig().deny_paths]
    assert any("Library/Messages" in n for n in names)
    assert any("openclaw" in n for n in names)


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


def test_deny_pack_covers_legacy_and_current_dirs(tmp_path: Path, monkeypatch) -> None:
    home = _fake_home(tmp_path, monkeypatch)
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    from atlas.config import PolicyConfig

    names = [str(p) for p in PolicyConfig().deny_paths]
    assert any(n.endswith("/.config/atlas") for n in names)
    assert any(".local/state/atlas" in n for n in names)
    assert any("Application Support/atlas" in n for n in names)
    assert str(home) in " ".join(names)
