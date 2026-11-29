"""What the current tool call knows about where it runs (P5a): which conversation, whether inside a task or a
scheduled job, and the outside text seen so far (for the taint check). Set by the agent around each tool call."""
from __future__ import annotations

import contextvars
from contextlib import contextmanager
from dataclasses import dataclass


@dataclass(frozen=True)
class CallPlace:
    session_id: str | None
    surface: str
    task_id: str | None = None
    unattended: bool = False
    outside_record: str = ""


_place: contextvars.ContextVar[CallPlace | None] = contextvars.ContextVar("atlas_call_place", default=None)


def current() -> CallPlace | None:
    return _place.get()


@contextmanager
def at(place: CallPlace):
    token = _place.set(place)
    try:
        yield place
    finally:
        _place.reset(token)
