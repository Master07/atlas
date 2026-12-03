"""Lines Atlas must not suggest adding to memory again.

The list lives in the state folder. Tools cannot write that file. After a
model writes a memory suggestion, an added line that matches an entry exactly
is removed before the suggestion is offered. A line already in MEMORY.md is
left alone. Matching ignores case and a leading bullet, and it is exact:
"likes tea" does not remove "likes tea and coffee".
"""
from __future__ import annotations

import json
import uuid
from pathlib import Path

from .config import Settings

FILENAME = "memory-never.json"
MAX_ENTRIES = 200
MAX_CHARS = 500


class NeverError(ValueError):
    """A line that must not be added, with a plain reason."""


def list_path(settings: Settings) -> Path:
    """The state file that holds the lines. Tools must never write it."""
    return settings.state_dir / FILENAME


def entries(settings: Settings) -> list[dict]:
    """The saved lines, each with an id and the text the person wrote."""
    file = list_path(settings)
    if not file.exists():
        return []
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    rows = data.get("entries") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return []
    return [
        {"id": str(row["id"]), "text": row["text"]}
        for row in rows
        if isinstance(row, dict) and isinstance(row.get("id"), str) and isinstance(row.get("text"), str)
    ]


def add(settings: Settings, text: str) -> dict:
    """Save one line. Refuses a line over 500 characters or a 201st line.

    Must never write part of a batch, and must never store a line the person
    did not send.
    """
    saved = add_lines(settings, [text])
    return saved[0]


def add_lines(settings: Settings, lines: list[str]) -> list[dict]:
    """Save every line, or none of them.

    Refuses the whole batch when any line is longer than 500 characters or
    the list would go past 200. A line already on the list is skipped.
    Must never drop a different line to make room.
    """
    cleaned: list[str] = []
    for text in lines:
        line = str(text).strip()
        if not line:
            continue
        if len(line) > MAX_CHARS:
            raise NeverError("That line is too long.")
        cleaned.append(line)
    current = entries(settings)
    known = {_key(row["text"]) for row in current}
    fresh = [line for line in cleaned if _key(line) not in known]
    if len(current) + len(fresh) > MAX_ENTRIES:
        raise NeverError("The list already has as many lines as it can hold.")
    added = [{"id": uuid.uuid4().hex[:12], "text": line} for line in fresh]
    if added:
        _write(settings, current + added)
    return added


def remove(settings: Settings, entry_id: str) -> bool:
    """Remove one line by its id. Returns False when that id is not on the list.

    Must never remove a different line.
    """
    current = entries(settings)
    kept = [row for row in current if row["id"] != entry_id]
    if len(kept) == len(current):
        return False
    _write(settings, kept)
    return True


def instruction_lines(settings: Settings) -> list[str]:
    """The lines to tell the model not to include. The code check still runs."""
    return [row["text"] for row in entries(settings)]


def drop_blocked_additions(settings: Settings, current: str, proposal: str) -> str:
    """Remove added lines that match the list. Lines already in memory stay.

    Matching trims bullets and spaces and ignores case. It is exact, so a
    shorter entry never removes a longer line. Must never remove a line that
    is already in the current memory, and must never rewrite a line it keeps.
    """
    blocked = {_key(text) for text in instruction_lines(settings)}
    blocked.discard("")
    if not blocked:
        return proposal
    present = {_key(line) for line in current.splitlines()}
    present.discard("")
    kept: list[str] = []
    for line in proposal.splitlines():
        key = _key(line)
        if key and key in blocked and key not in present:
            continue
        kept.append(line)
    text = "\n".join(kept)
    if proposal.endswith("\n"):
        text += "\n"
    return text


def _key(line: str) -> str:
    text = line.strip()
    while text[:1] in "-*•":
        text = text[1:].lstrip()
    return text.casefold()


def _write(settings: Settings, rows: list[dict]) -> None:
    file = list_path(settings)
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps({"entries": rows}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
