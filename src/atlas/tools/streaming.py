"""Live output for one tool call at a time.

A tool that produces output while it runs (``shell_run``) reports each line to the
*current call's* stream, held in a context variable. Each session runs in its own thread,
so two sessions running commands at once never see each other's lines. The same context
carries the run's stop signal, so a Stop in the cockpit reaches whatever is running.

New threads don't inherit context variables: a tool reads :func:`current` in the thread
the agent called it from, and hands what it found to any helper threads it starts.
"""
from __future__ import annotations

import contextlib
import contextvars
import re
import threading
from dataclasses import dataclass, field
from typing import Callable, Iterator

from ..providers.errors import _known_secret_snapshot, displayed_secret_spans


@dataclass
class CallStream:
    """Where one tool call's live lines go, and the signal that asks it to stop."""

    on_line: Callable[[str, str], None] | None = None  # (stream, line): "stdout" or "stderr"
    stop: threading.Event = field(default_factory=threading.Event)

    def line(self, stream: str, line: str) -> None:
        if self.on_line is None:
            return
        try:
            self.on_line(stream, line)
        except Exception:  # noqa: BLE001 - a bad listener must not kill the tool
            pass

    def stopped(self) -> bool:
        return self.stop.is_set()


_current: contextvars.ContextVar[CallStream | None] = contextvars.ContextVar(
    "atlas_call_stream", default=None
)


def current() -> CallStream | None:
    """The calling thread's current tool call, or None outside a tool call."""
    return _current.get()


@contextlib.contextmanager
def call_stream(stream: CallStream) -> Iterator[CallStream]:
    """Make ``stream`` the current call's stream until the block ends (then restore the old one)."""
    token = _current.set(stream)
    try:
        yield stream
    finally:
        _current.reset(token)


class StreamRedactor:
    """Live command output, one line at a time, without spelling out a secret.

    Each line goes through the console's own masking, but a secret printed in pieces
    on separate lines would never be whole inside one print. So lines are held back
    while the text at the end could still be the start of a secret (a prefix of a
    registered secret, or a strong key prefix such as ``sk-``) and released, masked
    together, once it can't. Ordinary lines are never delayed. At most 16 lines are
    held; ``flush()`` releases the rest when the command ends.
    """

    MAX_HOLD = 16
    _KEY_START = re.compile(r"(?:sk-|AIza|xai-|gsk_|hf_|ghp_|gho_|eyJ)[A-Za-z0-9+/_=.-]*$")

    def __init__(self, emit) -> None:
        self.emit = emit
        self.pending: list[str] = []
        self._lock = threading.Lock()

    def __call__(self, line: str) -> None:
        with self._lock:
            self.pending.append(line)
            self._drain(final=False)

    def flush(self) -> None:
        with self._lock:
            self._drain(final=True)

    def _could_continue(self, lines: list[str]) -> bool:
        squashed = "".join("".join(line.split()) for line in lines)
        if len(squashed) < 3:
            return False
        if self._KEY_START.fullmatch(squashed):
            return True
        for secret in _known_secret_snapshot():
            target = "".join(secret.split())
            if len(target) > len(squashed) and target.startswith(squashed):
                return True
        return False

    def _drain(self, final: bool) -> None:
        if not self.pending:
            return
        text = "\n".join(self.pending)
        chars = list(text)
        for start, end in displayed_secret_spans(text):
            for i in range(start, end):
                chars[i] = "*"
        masked = "".join(chars).split("\n")
        hold = 0
        if not final and len(self.pending) < self.MAX_HOLD:
            for k in range(len(self.pending), 0, -1):
                if self._could_continue(self.pending[-k:]):
                    hold = k
                    break
        release = len(self.pending) - hold
        for line in masked[:release]:
            self.emit(line)
        self.pending = self.pending[release:]
