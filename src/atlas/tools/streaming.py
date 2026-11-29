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
    sandbox: str | None = None  # how shell_run sandboxed this call's command, for the audit log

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

    A secret can also trickle out a character or two per line. So the text released most
    recently is kept (in memory only) as context: a line that carries on a secret begun
    there is held and masked too, and at most the first two characters can go out before
    the start is recognised.
    """

    MAX_HOLD = 16
    #: How much recently released text is kept to judge what follows.
    CONTEXT = 512
    _KEY_START = re.compile(r"(?:sk-|AIza|xai-|gsk_|hf_|ghp_|gho_|eyJ)[A-Za-z0-9+/_=.-]*$")

    def __init__(self, emit) -> None:
        self.emit = emit
        self.pending: list[str] = []
        self._released = ""  # recent released lines, unmasked, never emitted again
        self._lock = threading.Lock()

    def __call__(self, line: str) -> None:
        with self._lock:
            self.pending.append(line)
            self._drain(final=False)

    def flush(self) -> None:
        with self._lock:
            self._drain(final=True)

    @staticmethod
    def _squash(text: str) -> str:
        return "".join(text.split())

    def _context_size(self) -> int:
        """Twice the longest registered secret (at most CONTEXT): enough to see one begin."""
        longest = max((len(self._squash(s)) for s in _known_secret_snapshot()), default=0)
        return min(self.CONTEXT, 2 * longest)

    def _could_continue(self, lines: list[str], context: str = "") -> bool:
        """Whether the text ending with these lines could still be the start of a secret."""
        own = "".join(self._squash(line) for line in lines)
        if not own:
            return False
        if len(own) >= 3 and self._KEY_START.fullmatch(own):
            return True
        text = context + own
        for secret in _known_secret_snapshot():
            target = self._squash(secret)
            if len(target) < 4:
                continue
            # Endings of the text that begin the secret: 3+ characters, shorter than the whole
            # secret. Every ending reaches into these lines (it includes the last character).
            i = text.find(target[0], len(text) - min(len(text), len(target) - 1))
            while i != -1:
                if len(text) - i >= 3 and target.startswith(text[i:]):
                    return True
                i = text.find(target[0], i + 1)
        return False

    def _drain(self, final: bool) -> None:
        if not self.pending:
            return
        text = "\n".join(self.pending)
        # Mask with what was just released as context, so a secret that began there is
        # masked in these lines too (the context itself was already emitted).
        context = self._released
        full = context + "\n" + text if context else text
        offset = len(full) - len(text)
        chars = list(text)
        for start, end in displayed_secret_spans(full):
            for i in range(max(start, offset), end):
                chars[i - offset] = "*"
        masked = "".join(chars).split("\n")
        hold = 0
        if not final and len(self.pending) < self.MAX_HOLD:
            squashed_context = self._squash(context)
            for k in range(len(self.pending), 0, -1):
                if self._could_continue(self.pending[-k:], squashed_context if k == len(self.pending) else ""):
                    hold = k
                    break
        release = len(self.pending) - hold
        for line in masked[:release]:
            self.emit(line)
        if release:
            size = self._context_size()
            done = "\n".join(self.pending[:release])
            self._released = ((context + "\n" + done) if context else done)[-size:] if size else ""
        self.pending = self.pending[release:]


STREAMS = ("stdout", "stderr")


class LiveOutput:
    """One tool call's live lines, sent as throttled, redacted ``tool_output`` events.

    Lines pass through one :class:`StreamRedactor` per stream (a secret printed in pieces
    on several stdout lines is held back as a whole; mixing the streams in one redactor
    would break that), then through ``redact_secrets`` line by line. Only then are they
    batched, so cutting a batch to size can never leave a recognisable piece of a key.

    A small thread sends at most one event per stream every ``INTERVAL`` seconds, each at
    most ``MAX_TEXT`` bytes: the newest lines, with the size of what was left out in
    ``skipped_bytes``. ``close()`` sends what's left; lines that arrive after it (a
    background child still writing) are dropped, so nothing follows the call's end.
    """

    INTERVAL = 0.25
    MAX_TEXT = 4096

    def __init__(self, call_id: str, send: Callable[[dict], None],
                 echo: Callable[[str, str], None] | None = None) -> None:
        self.call_id = call_id
        self._send = send
        self._echo = echo
        self._lock = threading.Lock()
        self._tick_lock = threading.Lock()
        self._pending: dict[str, list[str]] = {s: [] for s in STREAMS}
        self._pending_bytes = dict.fromkeys(STREAMS, 0)
        self._skipped = dict.fromkeys(STREAMS, 0)
        self._redactors = {s: StreamRedactor(self._releaser(s)) for s in STREAMS}
        self._seq = 0
        self._closed = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def line(self, stream: str, line: str) -> None:
        redactor = self._redactors.get(stream)
        if redactor is None:
            return
        with self._lock:
            if self._closed:
                return
            if self._thread is None:
                self._thread = threading.Thread(target=self._run, name="atlas-live-output", daemon=True)
                self._thread.start()
        redactor(line)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            thread = self._thread
        self._stop.set()
        if thread is not None:
            thread.join(timeout=2)
        for redactor in self._redactors.values():
            redactor.flush()
        self._tick()

    def _run(self) -> None:
        while not self._stop.wait(self.INTERVAL):
            self._tick()

    def _releaser(self, stream: str) -> Callable[[str], None]:
        def release(line: str) -> None:
            from ..providers.errors import redact_secrets

            line = redact_secrets(line)
            size = len(line.encode("utf-8")) + 1
            with self._lock:
                lines = self._pending[stream]
                lines.append(line)
                self._pending_bytes[stream] += size
                # Bound memory between ticks: only the newest MAX_TEXT bytes can be sent.
                while len(lines) > 1 and self._pending_bytes[stream] - (len(lines[0].encode("utf-8")) + 1) >= self.MAX_TEXT:
                    dropped = len(lines.pop(0).encode("utf-8")) + 1
                    self._pending_bytes[stream] -= dropped
                    self._skipped[stream] += dropped
            if self._echo is not None:
                try:
                    self._echo(stream, line)
                except Exception:  # noqa: BLE001 - a bad printer must not kill the tool
                    pass
        return release

    def _tick(self) -> None:
        with self._tick_lock:
            with self._lock:
                batches = []
                for stream in STREAMS:
                    if self._pending[stream] or self._skipped[stream]:
                        batches.append((stream, self._pending[stream], self._skipped[stream]))
                        self._pending[stream] = []
                        self._pending_bytes[stream] = 0
                        self._skipped[stream] = 0
            for stream, lines, skipped in batches:
                text, cut = _newest(lines, self.MAX_TEXT)
                self._seq += 1
                try:
                    self._send({"call_id": self.call_id, "stream": stream, "text": text,
                                "seq": self._seq, "skipped_bytes": skipped + cut})
                except Exception:  # noqa: BLE001 - a failed send must not kill the tool
                    pass


def _newest(lines: list[str], limit: int) -> tuple[str, int]:
    """The newest lines that fit in ``limit`` bytes, and how many bytes were left out.

    Cuts at a line boundary where it can; a single line longer than the limit keeps its end.
    """
    kept: list[str] = []
    size = 0
    for line in reversed(lines):
        n = len(line.encode("utf-8")) + (1 if kept else 0)
        if size + n > limit:
            break
        kept.append(line)
        size += n
    total = sum(len(line.encode("utf-8")) for line in lines) + max(0, len(lines) - 1)
    if not kept and lines:
        tail = lines[-1].encode("utf-8")[-limit:].decode("utf-8", errors="ignore")
        return tail, total - len(tail.encode("utf-8"))
    text = "\n".join(reversed(kept))
    return text, total - len(text.encode("utf-8"))
