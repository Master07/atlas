from __future__ import annotations

from atlas.config import Settings, TelegramConfig
from atlas.interfaces.telegram import AgentRunner, is_authorized, validate_telegram


def test_is_authorized_checks_allowlist() -> None:
    settings = Settings(telegram=TelegramConfig(allow_users=[111, 222]))
    assert is_authorized(111, settings)
    assert not is_authorized(999, settings)
    assert not is_authorized(None, settings)


def test_validate_disabled() -> None:
    assert "disabled" in validate_telegram(Settings()).lower()


def test_validate_missing_token(monkeypatch) -> None:
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    settings = Settings(telegram=TelegramConfig(enabled=True, allow_users=[1]))
    assert "token" in validate_telegram(settings).lower()


def test_validate_missing_users(monkeypatch) -> None:
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "dummy")
    settings = Settings(telegram=TelegramConfig(enabled=True, allow_users=[]))
    assert "allowed users" in validate_telegram(settings).lower()


def test_validate_ok(monkeypatch) -> None:
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "dummy")
    settings = Settings(telegram=TelegramConfig(enabled=True, allow_users=[1]))
    assert validate_telegram(settings) is None


class _FakeAgent:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.resets = 0

    def run(self, text: str) -> str:
        self.calls.append(text)
        return f"ok:{text}"

    def new_session(self) -> None:
        self.resets += 1


class _BoomAgent:
    def run(self, text: str) -> str:
        raise ValueError("nope")

    def new_session(self) -> None:
        raise AssertionError("should not be called")


def test_runner_returns_agent_reply() -> None:
    agent = _FakeAgent()
    assert AgentRunner(agent).run("hi") == "ok:hi"
    assert agent.calls == ["hi"]


def test_runner_catches_agent_errors() -> None:
    out = AgentRunner(_BoomAgent()).run("x")
    assert "ERROR" in out and "ValueError" in out


def test_runner_reset_delegates() -> None:
    agent = _FakeAgent()
    AgentRunner(agent).reset()
    assert agent.resets == 1
