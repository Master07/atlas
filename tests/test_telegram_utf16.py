"""N1: Telegram chunking is budgeted in UTF-16 code units, not chars."""

from __future__ import annotations

import asyncio
import concurrent.futures

from atlas.approvals import Confirmation
from atlas.interfaces.telegram import (
    TELEGRAM_CHUNK_CHARS,
    send_approval,
    split_telegram_text,
)


def _units(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


class _UnitEnforcingBot:
    """Stands in for telegram.Bot: enforces the real 4096-UTF-16-unit limit."""

    def __init__(self) -> None:
        self.sent: list[dict] = []

    async def send_message(self, chat_id, text, reply_markup=None, **kwargs):
        units = _units(text)
        assert units <= 4096, f"send_message would fail: {units} UTF-16 units"
        self.sent.append({"chat_id": chat_id, "text": text, "markup": reply_markup})
        return None


def _confirmation(preview: str) -> Confirmation:
    return Confirmation(
        tool="skill_propose",
        question="Allow?",
        args={"name": "big"},
        reason="requires confirmation",
        preview=preview,
    )


def _run_isolated(coro):
    """Drive ``coro`` on a worker thread, isolated from main-thread loop state.

    A crashed browser test earlier in the full run can leave a stale running
    loop behind that makes ``asyncio.run`` refuse; this test must not depend
    on that.
    """
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


def test_n1_emoji_preview_chunks_fit_telegram_limit() -> None:
    text = "😀👍🎉 " * 900
    assert _units(text) > 4096  # the repro: 3,500 chars is ~6,100 units
    chunks = split_telegram_text(text)
    assert len(chunks) > 1
    assert all(_units(c) <= TELEGRAM_CHUNK_CHARS for c in chunks)
    assert all(_units(c) <= 4096 for c in chunks)
    assert "".join(chunks) == text


def test_n1_cjk_preview_chunks_rejoin() -> None:
    text = "あいうえお漢字\n" * 600
    assert _units(text) > 4096
    chunks = split_telegram_text(text)
    assert len(chunks) > 1
    assert all(_units(c) <= 4096 for c in chunks)
    assert "\n".join(chunks) == text


def test_n1_mixed_long_line_never_splits_a_code_point() -> None:
    text = ("hello 世界 🌍🌎🌏 " * 250).strip()
    assert "\n" not in text
    assert _units(text) > 3500
    chunks = split_telegram_text(text)
    assert len(chunks) > 1
    assert all(_units(c) <= TELEGRAM_CHUNK_CHARS for c in chunks)
    assert "".join(chunks) == text
    # Every chunk is whole code points: it round-trips through UTF-16.
    for chunk in chunks:
        assert chunk.encode("utf-16-le").decode("utf-16-le") == chunk


def test_n1_emoji_approval_delivers_chunks_then_button_card() -> None:
    bot = _UnitEnforcingBot()
    preview = "😀👍🎉 " * 900
    _run_isolated(send_approval(bot, 111, _confirmation(preview), "abc123"))
    assert len(bot.sent) >= 3  # chunks + the short button card
    for call in bot.sent[:-1]:
        assert call["markup"] is None
    card = bot.sent[-1]
    assert card["markup"] is not None
    labels = [b.text for row in card["markup"].inline_keyboard for b in row]
    assert "✅ Allow" in labels and "❌ Deny" in labels
