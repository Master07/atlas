"""The `tools_more` tool (T1 rule 2). The agent loop intercepts it to load a group."""
from __future__ import annotations

from .base import tool
from .groups import GROUPS


@tool(
    "tools_more",
    "List tool groups available on request, or load one group (e.g. sonos) for this conversation.",
    {
        "type": "object",
        "properties": {"group": {"type": "string", "description": "group name, e.g. sonos"}},
    },
    risk="safe",
)
def tools_more(group: str | None = None) -> str:
    lines = [f"{slug}: {label}" for slug, (label, _p, _e) in GROUPS.items()]
    return "Available on request:\n" + "\n".join(lines)
