"""A content-free spreadsheet of the activity log.

Offers:
- :func:`kind_of` and :data:`KINDS`: the kinds a person can filter by.
- :func:`select_kind`: records of one kind.
- :func:`build_export`: the CSV file and its name.

The file is built from a fixed list of fields. It never writes an argument
name or shape, never writes a session or approval id, and never writes a
reason that is not already a fixed category. A tool name that is not one of
Atlas's tools is written as "an unknown tool". A cell that would start with
``=``, ``+``, ``-`` or ``@`` is prefixed so a spreadsheet will not run it.
The clock in the file name is injected. This module never contacts a network.
"""
from __future__ import annotations

import csv
import io
import math
from datetime import datetime, timezone

KINDS = {
    "files": "Files",
    "programs": "Programs",
    "websites": "Websites and browser",
    "memory": "Memory",
    "skills": "Skills and tools",
    "screen": "Screen",
    "messages": "Messages",
    "voice": "Voice",
    "security": "Security checks",
    "apps": "Other apps",
    "other": "Other",
}

_DECISIONS = {"allow": "Ran", "ask": "Asked you", "deny": "Blocked"}
_WHERE = {
    "web": "This cockpit",
    "cli": "Terminal",
    "telegram": "Telegram",
    "schedule": "A scheduled job",
    "job": "A scheduled job",
}
_HEADER = ["When", "Kind of action", "Tool", "Decision", "How it was decided",
           "Where from", "How long"]
_FORMULA = "=+-@"


def kind_of(tool: str | None) -> str:
    """The kind of action ``tool`` belongs to. Never raises."""
    name = tool if isinstance(tool, str) else ""
    if name.startswith("fs_"):
        return "files"
    if name == "shell_run":
        return "programs"
    if name.startswith(("browser_", "web_")):
        return "websites"
    if name.startswith("memory"):
        return "memory"
    if name.startswith(("skill_", "learned_")) or name in {"tool_propose", "tools_more"}:
        return "skills"
    if name == "screen_capture" or name.startswith("peekaboo_"):
        return "screen"
    if name.startswith("imessage_"):
        return "messages"
    if name.startswith("voice_"):
        return "voice"
    if name.startswith("security_"):
        return "security"
    if name.startswith(("reminder_", "things_", "sonos_")) or name == "privacy_settings_open":
        return "apps"
    return "other"


def select_kind(records, kind: str) -> list:
    """Records whose tool is in ``kind``. Refuses a kind that is not listed."""
    if kind not in KINDS:
        raise ValueError("That is not a kind of action.")
    return [row for row in records if kind_of(row.get("tool") if isinstance(row, dict) else None) == kind]


def _cell(value: str) -> str:
    text = value if isinstance(value, str) else str(value)
    if text[:1] in _FORMULA:
        return "'" + text
    return text


def _when(ts) -> str:
    try:
        value = float(ts)
        if not math.isfinite(value):
            return "not recorded"
        return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OSError, OverflowError):
        return "not recorded"


def _decided(reason) -> str:
    """One fixed category. Anything else, including a tampered reason, is not copied.

    Must never write a path, a formula, a comma or a line break that arrived
    in the activity log's reason.
    """
    from .audit import SHAREABLE_REASONS

    if isinstance(reason, str) and reason in SHAREABLE_REASONS:
        return reason
    return "policy decision"


def _tool_cell(name, known: set[str]) -> str:
    if isinstance(name, str) and name in known:
        return name
    return "an unknown tool"


def _duration(ms) -> str:
    """How long the action took. Anything that is not a real duration is "not recorded".

    A JSON integer can be far larger than any clock. Checking that with a float
    conversion raises OverflowError, so an integer that cannot fit in a float
    is not recorded and is never converted.
    """
    if isinstance(ms, bool) or not isinstance(ms, (int, float)):
        return "not recorded"
    if isinstance(ms, int):
        # 2**1024 is the first integer that cannot be a float.
        if ms.bit_length() > 1024:
            return "not recorded"
    elif not math.isfinite(ms):
        return "not recorded"
    if ms >= 1000:
        return f"{ms / 1000:.1f} s"
    return f"{int(round(ms))} ms"


def _rows(records, known: set[str]) -> list[list[str]]:
    out = []
    for row in records:
        if not isinstance(row, dict):
            continue
        verdict = row.get("verdict")
        surface = row.get("surface")
        out.append([
            _cell(_when(row.get("ts"))),
            _cell(KINDS.get(kind_of(row.get("tool")), "Other")),
            _cell(_tool_cell(row.get("tool"), known)),
            _cell(_DECISIONS.get(verdict, "Recorded") if isinstance(verdict, str) else "not recorded"),
            _cell(_decided(row.get("reason"))),
            _cell(_WHERE.get(surface, "This computer") if isinstance(surface, str) else "not recorded"),
            _cell(_duration(row.get("duration_ms"))),
        ])
    return out


def build_export(settings, *, now=None, records=None, known_tools=None) -> tuple[str, bytes]:
    """The CSV download and its file name.

    Reads the activity log unless ``records`` is given. Records the export
    itself afterwards, so the file does not contain its own line. Never
    copies a record: only the fixed columns are written. Refuses nothing
    the log can already hold; it simply leaves the content out.
    """
    from .audit import read, write
    from .tools import all_tools

    moment = now() if now is not None else datetime.now(timezone.utc)
    rows_in = list(records) if records is not None else read(settings, limit=100_000, cap=100_000)
    known = set(known_tools) if known_tools is not None else {t.name for t in all_tools(available_only=False)}
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(_HEADER)
    writer.writerows(_rows(rows_in, known))
    body = buffer.getvalue().encode("utf-8")
    write(settings, {
        "ts": time_now(),
        "tool": "activity_export",
        "verdict": "allow",
        "reason": "export",
        "surface": "web",
        "approval": None,
    }, {})
    return "activity-" + moment.strftime("%Y-%m-%d") + ".csv", body


def time_now() -> float:
    """The timestamp stored for the export's own activity line."""
    import time
    return time.time()
