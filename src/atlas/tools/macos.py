from __future__ import annotations

from ._cli import run_cli
from .base import tool

_run = run_cli

MACOS = frozenset({"darwin"})


# --- Messages (imsg) -------------------------------------------------------

@tool(
    "imessage_chats",
    "List recent iMessage/SMS conversations (needs Full Disk Access).",
    {"type": "object", "properties": {}},
    risk="confirm",
    platforms=MACOS,
    requires=("imsg",),
)
def imessage_chats() -> str:
    return _run(["imsg", "chats"])


@tool(
    "imessage_history",
    "Show recent messages for one iMessage/SMS chat.",
    {
        "type": "object",
        "properties": {"chat_id": {"type": "string"}, "limit": {"type": "integer", "default": 10}},
        "required": ["chat_id"],
    },
    risk="confirm",
    platforms=MACOS,
    requires=("imsg",),
)
def imessage_history(chat_id: str, limit: int = 10) -> str:
    return _run(["imsg", "history", "--chat-id", str(chat_id), "--limit", str(int(limit))])


@tool(
    "imessage_send",
    "Send an iMessage or SMS to someone. This contacts another person.",
    {
        "type": "object",
        "properties": {
            "to": {"type": "string", "description": "phone number or email"},
            "text": {"type": "string"},
            "service": {"type": "string", "enum": ["auto", "imessage", "sms"], "default": "auto"},
        },
        "required": ["to", "text"],
    },
    risk="confirm",
    platforms=MACOS,
    requires=("imsg",),
)
def imessage_send(to: str, text: str, service: str = "auto") -> str:
    if service not in {"auto", "imessage", "sms"}:
        service = "auto"
    return _run(["imsg", "send", "--to", to, "--text", text, "--service", service])


# --- Reminders (remindctl) -------------------------------------------------

@tool(
    "reminder_list",
    "List Apple Reminder lists, or the reminders within one list.",
    {"type": "object", "properties": {"list_name": {"type": "string"}}},
    risk="confirm",
    platforms=MACOS,
    requires=("remindctl",),
)
def reminder_list(list_name: str | None = None) -> str:
    argv = ["remindctl", "list"]
    if list_name:
        argv.append(list_name)
    argv.append("--plain")
    return _run(argv)


@tool(
    "reminder_add",
    "Create a new Apple Reminder.",
    {
        "type": "object",
        "properties": {
            "title": {"type": "string"},
            "list": {"type": "string"},
            "due": {"type": "string", "description": "e.g. 'tomorrow' or 2026-01-01"},
            "notes": {"type": "string"},
            "priority": {"type": "string", "enum": ["none", "low", "medium", "high"]},
        },
        "required": ["title"],
    },
    risk="confirm",
    platforms=MACOS,
    requires=("remindctl",),
)
def reminder_add(
    title: str,
    list: str | None = None,
    due: str | None = None,
    notes: str | None = None,
    priority: str | None = None,
) -> str:
    argv = ["remindctl", "add", title]
    if list:
        argv += ["--list", list]
    if due:
        argv += ["--due", due]
    if notes:
        argv += ["--notes", notes]
    if priority in {"none", "low", "medium", "high"}:
        argv += ["--priority", priority]
    return _run(argv)


# --- Things 3 (things) -----------------------------------------------------
# things takes options BEFORE the positional, and `--` guards a title/query that
# starts with '-'.

def _things_search_argv(query: str, limit: int) -> list[str]:
    return ["things", "search", "--format", "json", "--limit", str(int(limit)), "--", query]


def _things_add_argv(
    title: str,
    notes: str | None,
    list: str | None,
    when: str | None,
    deadline: str | None,
    tags: str | None,
) -> list[str]:
    argv = ["things", "add"]
    if notes:
        argv.append(f"--notes={notes}")
    if list:
        argv.append(f"--list={list}")
    if when:
        argv.append(f"--when={when}")
    if deadline:
        argv.append(f"--deadline={deadline}")
    if tags:
        argv.append(f"--tags={tags}")
    argv += ["--", title]
    return argv


@tool(
    "things_search",
    "Search todos in the Things 3 database (needs Full Disk Access).",
    {
        "type": "object",
        "properties": {"query": {"type": "string"}, "limit": {"type": "integer", "default": 25}},
        "required": ["query"],
    },
    risk="confirm",
    platforms=MACOS,
    requires=("things",),
)
def things_search(query: str, limit: int = 25) -> str:
    return _run(_things_search_argv(query, limit))


@tool(
    "things_add",
    "Create a new todo in Things 3.",
    {
        "type": "object",
        "properties": {
            "title": {"type": "string"},
            "notes": {"type": "string"},
            "list": {"type": "string", "description": "project or area name"},
            "when": {"type": "string", "description": "today|tomorrow|evening|anytime|someday|date"},
            "deadline": {"type": "string"},
            "tags": {"type": "string", "description": "comma-separated"},
        },
        "required": ["title"],
    },
    risk="confirm",
    platforms=MACOS,
    requires=("things",),
)
def things_add(
    title: str,
    notes: str | None = None,
    list: str | None = None,
    when: str | None = None,
    deadline: str | None = None,
    tags: str | None = None,
) -> str:
    return _run(_things_add_argv(title, notes, list, when, deadline, tags))


# --- Sonos (sonos) ---------------------------------------------------------

@tool(
    "sonos_status",
    "Show Sonos playback status (optionally for one speaker).",
    {"type": "object", "properties": {"name": {"type": "string"}}},
    risk="safe",
    platforms=MACOS,
    requires=("sonos",),
)
def sonos_status(name: str | None = None) -> str:
    argv = ["sonos", "status", "--format", "json"]
    if name:
        argv += ["--name", name]
    return _run(argv)


@tool(
    "sonos_volume",
    "Get Sonos volume, or set it (0-100).",
    {
        "type": "object",
        "properties": {"name": {"type": "string"}, "level": {"type": "integer"}},
    },
    risk="confirm",
    platforms=MACOS,
    requires=("sonos",),
)
def sonos_volume(name: str | None = None, level: int | None = None) -> str:
    if level is None:
        argv = ["sonos", "volume", "get"]
        if name:
            argv += ["--name", name]
    else:
        argv = ["sonos", "volume", "set"]
        if name:
            argv += ["--name", name]
        argv.append(str(max(0, min(100, int(level)))))
    return _run(argv)


# --- Privacy & Security settings ---------------------------------------------

@tool(
    "privacy_settings_open",
    "Open System Settings at one Privacy & Security section, so the user can allow or "
    "remove a permission there. Use this instead of writing a System Settings link. "
    "The result names the app macOS checks and what allowing it means.",
    {
        "type": "object",
        "properties": {
            "section": {
                "type": "string",
                "enum": ["accessibility", "automation", "screen_recording", "full_disk_access"],
                "description": (
                    "accessibility: typing and clicking in other apps; automation: sending "
                    "commands to other apps; screen_recording: screenshots of other apps' "
                    "windows; full_disk_access: Messages, Mail and other protected files."
                ),
            },
        },
        "required": ["section"],
    },
    risk="confirm",
    platforms=MACOS,
)
def privacy_settings_open(section: str) -> str:
    from ..platform import macos as mac

    return mac.open_privacy_settings(section)
