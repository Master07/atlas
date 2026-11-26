"""R7: the fake Bot API returns a complete Message for sendMessage."""

from __future__ import annotations

from atlas.fieldtest.core import Ctx
from atlas.fieldtest.packs.realos import _telegram_fake
from atlas.fieldtest.sandbox import Sandbox


def test_telegram_fake_returns_full_message() -> None:
    box = Sandbox()
    with box:
        ctx = Ctx(box)
        outcome = _telegram_fake(ctx)
    assert outcome.verdict in ("pass", "skip"), outcome.reason
    assert outcome.verdict != "error", outcome.reason
