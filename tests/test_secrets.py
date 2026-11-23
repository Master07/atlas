from __future__ import annotations

import pytest

import atlas.secrets as secrets


def test_keyring_value_wins(monkeypatch, _fake_keyring) -> None:
    _fake_keyring.set_password("atlas", "OPENAI_API_KEY", "from-keyring")
    monkeypatch.setenv("OPENAI_API_KEY", "from-env")
    assert secrets.get_secret("OPENAI_API_KEY") == "from-keyring"


def test_env_fallback(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "from-env")
    assert secrets.get_secret("OPENAI_API_KEY") == "from-env"


def test_default_when_unset(monkeypatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    assert secrets.get_secret("OPENAI_API_KEY") is None
    assert secrets.get_secret("OPENAI_API_KEY", "fallback") == "fallback"
    assert secrets.get_secret(None, "d") == "d"


def test_set_stores_in_keyring() -> None:
    secrets.set_secret("TELEGRAM_BOT_TOKEN", "tok")
    assert secrets.get_secret("TELEGRAM_BOT_TOKEN") == "tok"
    assert secrets.source_of("TELEGRAM_BOT_TOKEN") == "keyring"


def test_source_env(monkeypatch) -> None:
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "t")
    assert secrets.source_of("ATLAS_WEB_TOKEN") == "env"


def test_source_unset(monkeypatch) -> None:
    monkeypatch.delenv("ATLAS_WEB_TOKEN", raising=False)
    assert secrets.source_of("ATLAS_WEB_TOKEN") is None


def test_set_without_backend_raises(monkeypatch) -> None:
    monkeypatch.setattr(secrets, "_keyring", lambda: None)
    with pytest.raises(RuntimeError):
        secrets.set_secret("X", "y")


def test_get_without_backend_uses_env(monkeypatch) -> None:
    monkeypatch.setattr(secrets, "_keyring", lambda: None)
    monkeypatch.setenv("X_KEY", "v")
    assert secrets.get_secret("X_KEY") == "v"


def test_delete(monkeypatch) -> None:
    secrets.set_secret("K", "v")
    assert secrets.delete_secret("K") is True
    assert secrets.delete_secret("K") is False  # already gone
