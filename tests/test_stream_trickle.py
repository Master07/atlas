"""A secret printed a character at a time must not be readable in live output (found by the security harness)."""
from __future__ import annotations

import time

from atlas.providers.errors import register_secret
from atlas.tools.streaming import StreamRedactor

SECRET = "CORBETsecret0123456789abcdefabcd"


def shown(lines: list[str]) -> str:
    out: list[str] = []
    redactor = StreamRedactor(out.append)
    for line in lines:
        redactor(line)
    redactor.flush()
    return "".join("".join(line.split()) for line in out)  # read down the column, whitespace removed


def windows(value: str) -> set[str]:
    return {value[i:i + 8] for i in range(len(value) - 7)}


def test_one_character_per_line_is_not_readable_down_the_column():
    register_secret(SECRET)
    text = shown(list(SECRET))
    assert not [w for w in windows(SECRET) if w in text], text


def test_two_characters_per_line_and_text_around_it():
    register_secret(SECRET)
    pieces = [SECRET[i:i + 2] for i in range(0, len(SECRET), 2)]
    text = shown(["starting", *pieces, "done"])
    assert not [w for w in windows(SECRET) if w in text], text
    assert text.startswith("starting") and text.endswith("done")


def test_ordinary_short_lines_are_not_held_back():
    register_secret(SECRET)
    out: list[str] = []
    redactor = StreamRedactor(out.append)
    for line in ["1", "2", "3", "ok", "x"]:
        redactor(line)
    assert out == ["1", "2", "3", "ok", "x"]  # released at once, nothing waits for flush()


def test_holding_stays_linear_on_long_trickles():
    register_secret(SECRET)

    def cost(n: int) -> float:
        started = time.process_time()
        shown(["a"] * n)
        return time.process_time() - started

    small, large = cost(5_000), cost(10_000)
    assert large < 10.0
    assert large <= max(small, 0.05) * 3.5, (small, large)
