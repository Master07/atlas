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


def test_invalid_policy_mode_rejected() -> None:
    import pytest
    from pydantic import ValidationError

    from atlas.config import PolicyConfig

    with pytest.raises(ValidationError):
        PolicyConfig(mode="readonley")
