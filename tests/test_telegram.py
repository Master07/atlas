from __future__ import annotations

import asyncio

from atlas.approvals import Confirmation
from atlas.config import Settings, TelegramConfig
from atlas.interfaces.telegram import (
    TELEGRAM_CHUNK_CHARS,
    AgentRunner,
    approval_short_card,
    is_authorized,
    send_approval,
    split_telegram_text,
    validate_telegram,
)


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
    # K2: an unexpected exception never surfaces its own text (it might
    # embed request/response content) — only a fixed, categorical message.
    out = AgentRunner(_BoomAgent()).run("x")
    import re
    assert re.fullmatch(r"Something failed in Atlas \(error id [0-9a-f]{8}\)\. The details are in the log\.", out)
    assert "ValueError" not in out and "nope" not in out


def test_runner_reset_delegates() -> None:
    agent = _FakeAgent()
    AgentRunner(agent).reset()
    assert agent.resets == 1


class _FakeBot:
    """Stands in for telegram.Bot: records send_message calls, enforces 4096."""

    def __init__(self) -> None:
        self.sent: list[dict] = []

    async def send_message(self, chat_id, text, reply_markup=None, **kwargs):
        assert len(text) <= 4096, f"send_message would fail: {len(text)} chars"
        self.sent.append({"chat_id": chat_id, "text": text, "markup": reply_markup})
        return None


def _confirmation(preview: str, tool: str = "skill_propose") -> Confirmation:
    return Confirmation(
        tool=tool,
        question="Allow?",
        args={"name": "big"},
        reason="requires confirmation",
        preview=preview,
    )


def test_split_short_text_is_unsplit() -> None:
    assert split_telegram_text("hello") == ["hello"]


def test_split_long_text_chunks_in_order() -> None:
    text = "x" * 5000
    chunks = split_telegram_text(text)
    assert len(chunks) == 2
    assert "".join(chunks) == text
    assert all(len(c) <= TELEGRAM_CHUNK_CHARS for c in chunks)


def test_split_prefers_line_breaks() -> None:
    lines = [f"line-{i:04d}-{'y' * 90}" for i in range(60)]
    text = "\n".join(lines)
    assert len(text) > TELEGRAM_CHUNK_CHARS
    chunks = split_telegram_text(text)
    assert "\n".join(chunks) == text
    assert all(len(c) <= TELEGRAM_CHUNK_CHARS for c in chunks)
    # No chunk cuts a line in half: every piece is a whole original line.
    for chunk in chunks:
        assert all(piece in lines for piece in chunk.split("\n"))


def test_send_approval_short_sends_single_message_with_buttons() -> None:
    bot = _FakeBot()
    asyncio.run(send_approval(bot, 111, _confirmation("small preview"), "abc123"))
    assert len(bot.sent) == 1
    assert "small preview" in bot.sent[0]["text"]
    labels = [b.text for row in bot.sent[0]["markup"].inline_keyboard for b in row]
    assert labels == ["✅ Allow", "❌ Deny"]  # skill tools: no session button


def test_send_approval_long_sends_chunks_then_button_card() -> None:
    bot = _FakeBot()
    preview = "---\n" + "x" * 5000
    asyncio.run(send_approval(bot, 111, _confirmation(preview), "abc123"))
    assert len(bot.sent) >= 3  # chunks + the short button card
    for call in bot.sent[:-1]:
        assert call["markup"] is None
        assert len(call["text"]) <= TELEGRAM_CHUNK_CHARS
    card = bot.sent[-1]
    assert card["markup"] is not None
    labels = [b.text for row in card["markup"].inline_keyboard for b in row]
    assert "✅ Allow" in labels and "❌ Deny" in labels
    assert len(card["text"]) <= TELEGRAM_CHUNK_CHARS
    assert "skill_propose" in card["text"]
    # Nothing lost: the chunks cover the whole approval text in order.
    from atlas.approvals import format_confirmation

    full = f"Approval needed:\n\n{format_confirmation(_confirmation(preview))}"
    pos = 0
    for call in bot.sent[:-1]:
        chunk = call["text"]
        if full.startswith("\n", pos) and not chunk.startswith("\n"):
            pos += 1  # the separator newline the splitter cut at
        assert full.startswith(chunk, pos)
        pos += len(chunk)
    assert pos == len(full)


def test_short_card_names_tool_and_reason() -> None:
    card = approval_short_card(_confirmation("p"))
    assert "skill_propose" in card
    assert "requires confirmation" in card
    assert len(card) <= TELEGRAM_CHUNK_CHARS
