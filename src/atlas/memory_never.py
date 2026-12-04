"""Lines Atlas must not suggest adding to memory again.

The list lives in the state folder. Tools cannot write that file. After a
model writes a memory suggestion, an added line that matches an entry exactly
is removed before the suggestion is offered. A line already in MEMORY.md is
left alone. Matching ignores case and a leading bullet, and it is exact:
"likes tea" does not remove "likes tea and coffee".
"""
from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

from .config import Settings

FILENAME = "memory-never.json"
MAX_ENTRIES = 200
MAX_CHARS = 500
#: What the reader will load. A full list is 200 lines of 500 characters.
#: JSON can turn one character into six bytes, so the cap is larger than
#: 200 × 500 characters and the writer checks the same number before it
#: replaces the file. Anything larger is not this list and is not read.
MAX_FILE_BYTES = 1024 * 1024


class NeverError(ValueError):
    """A line that must not be added, with a plain reason."""


def list_path(settings: Settings) -> Path:
    """The state file that holds the lines. Tools must never write it."""
    return settings.state_dir / FILENAME


def entries(settings: Settings) -> list[dict]:
    """The saved lines, each with an id and the text the person wrote.

    A missing or empty file is no lines. A damaged file, or one too big to
    be this list, is no lines either: the text is not parsed and not returned.
    Must never raise because the file is missing or unreadable, and must
    never return a line it could not read as an entry.
    """
    _status, rows = _read_rows(settings)
    return rows


def add(settings: Settings, text: str) -> dict:
    """Save one line. Refuses a blank line, a line over 500 characters, or a 201st line.

    A line already on the list is returned as it was saved. Must never write
    part of a batch, and must never store a line the person did not send.
    """
    saved = add_lines(settings, [text])
    if saved:
        return saved[0]
    key = _key(str(text))
    if not key:
        raise NeverError("That line is empty.")
    for row in entries(settings):
        if _key(row["text"]) == key:
            return row
    raise NeverError("That line is empty.")


def add_lines(settings: Settings, lines: list[str]) -> list[dict]:
    """Save every line, or none of them.

    Refuses the whole batch when any line is longer than 500 characters, the
    list would go past 200, the saved file would be larger than the reader
    accepts, or the file on disk is damaged or too big to be this list. A line
    already on the list, including another spelling of the same line in this
    batch, is skipped. A blank line or a bullet with no words is skipped.
    The read and the write happen under one lock, so a second add cannot
    replace the first.

    Must never drop a different line to make room, and must never replace a
    file it could not read.
    """
    cleaned: list[str] = []
    for text in lines:
        line = str(text).strip()
        if not line:
            continue
        if len(line) > MAX_CHARS:
            raise NeverError("That line is too long.")
        cleaned.append(line)
    with _lock(settings):
        status, _disk = _read_rows(settings)
        if status in {"damaged", "huge"}:
            raise NeverError("The list can't be read.")
        # entries() is the same read the screen uses. Holding the lock across
        # it and the write is what keeps a second add from replacing this one.
        current = entries(settings)
        known = {_key(row["text"]) for row in current}
        fresh: list[str] = []
        for line in cleaned:
            key = _key(line)
            if not key or key in known:
                continue
            known.add(key)
            fresh.append(line)
        if len(current) + len(fresh) > MAX_ENTRIES:
            raise NeverError("The list already has as many lines as it can hold.")
        added = [{"id": uuid.uuid4().hex[:12], "text": line} for line in fresh]
        if added:
            _write(settings, current + added)
    return added


def remove(settings: Settings, entry_id: str) -> bool:
    """Remove one line by its id. Returns False when that id is not on the list.

    Refuses to change a file that is damaged or too big to be this list.
    Must never remove a different line, and must never replace a file it
    could not read.
    """
    with _lock(settings):
        status, current = _read_rows(settings)
        if status in {"damaged", "huge"}:
            raise NeverError("The list can't be read.")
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
    shorter entry never removes a longer line. A list that cannot be read
    removes nothing. Must never remove a line that is already in the current
    memory, must never rewrite a line it keeps, and must never raise because
    the list file is missing or unreadable.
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
    """The line used for matching: bullets and surrounding spaces removed, case folded.

    A blank line and a bullet with no words are empty. Must finish on those,
    and must never treat a shorter line as the same as a longer one.
    """
    text = line.strip()
    while text and text[0] in "-*•":
        text = text[1:].lstrip()
    return text.casefold()


def _lock(settings: Settings):
    from ._filelock import exclusive_lock

    return exclusive_lock(list_path(settings).with_suffix(".lock"))


def _read_rows(settings: Settings) -> tuple[str, list[dict]]:
    """``(status, rows)``. Status is missing, empty, ok, damaged or huge.

    A huge file is not read. Must never return a line from a file it could
    not parse, and must never follow a file larger than the cap.
    """
    file = list_path(settings)
    if not file.exists():
        return "missing", []
    try:
        size = file.stat().st_size
    except OSError:
        return "damaged", []
    if size > MAX_FILE_BYTES:
        return "huge", []
    try:
        raw = file.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return "damaged", []
    if not raw.strip():
        return "empty", []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return "damaged", []
    rows = data.get("entries") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return "damaged", []
    return "ok", [
        {"id": row["id"], "text": row["text"]}
        for row in rows
        if isinstance(row, dict) and isinstance(row.get("id"), str) and isinstance(row.get("text"), str)
    ]


def _write(settings: Settings, rows: list[dict]) -> None:
    """Replace the list. Refuses a file the reader would not load.

    The check is the encoded size, the same limit :func:`_read_rows` uses,
    so a list that was just written can still be read. Must never replace
    the file with something larger than that limit.
    """
    file = list_path(settings)
    file.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"entries": rows}, ensure_ascii=False, indent=2) + "\n"
    raw = payload.encode("utf-8")
    if len(raw) > MAX_FILE_BYTES:
        raise NeverError("The list can't hold that much.")
    tmp = file.with_suffix(".tmp")
    tmp.write_bytes(raw)
    os.replace(tmp, file)
