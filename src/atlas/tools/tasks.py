"""task_propose (P5a): suggest a background task. It only creates an inert proposal on the Tasks screen; nothing
runs until the user changes what they want and presses Start there."""
from __future__ import annotations

from .base import tool

_LIMITS = {
    "type": "object",
    "description": (
        "Limits that fit this job. Omit any to use the defaults (30 minutes, 60 steps, $1). Short chores need "
        "less (a folder tidy: 10 minutes, 20 steps); research or reports need more (2 hours, 200 steps)."
    ),
    "properties": {
        "minutes": {"type": "number", "description": "Time limit in minutes (1 to 480)."},
        "steps": {"type": "integer", "description": "Most tool calls the task may make (1 to 500)."},
        "spend_usd": {"type": "number", "description": "Spending cap in US dollars (0 to 50), estimated from usage."},
    },
}


@tool(
    "task_propose",
    "Suggest a background task for the user to start on the Tasks screen. Use one call per task when the user asks "
    "for something to be done in the background or alongside the chat. Nothing runs until the user presses Start; "
    "they can change the folders and limits first. The task writes freely only in its own folder "
    "(workspace/tasks/<id>/) and any folders listed here; anywhere else it asks.",
    {
        "type": "object",
        "properties": {
            "title": {"type": "string", "description": "A short name the user will recognise (at most 80 characters)."},
            "goal": {"type": "string", "description": "What the task should do and what its report should contain."},
            "folders": {"type": "array", "items": {"type": "string"},
                        "description": "Extra folders it may write to, inside the workspace (optional)."},
            "limits": _LIMITS,
        },
        "required": ["title", "goal"],
    },
    risk="safe",
)
def task_propose(title: str, goal: str, folders: list[str] | None = None, limits: dict | None = None) -> str:
    from ..browser.actions import current_settings
    from ..taint import flags
    from ..tasks.context import current
    from ..tasks.store import TaskError, TaskStore

    place = current()
    if place is not None and place.task_id is not None:
        return "ERROR a background task can't propose more tasks"
    if place is None or place.unattended:
        return "ERROR tasks can only be proposed while you're chatting with Atlas, not from scheduled jobs"
    args = {"title": title, "goal": goal, "folders": folders or [], "limits": limits or {}}
    outside = flags(args, place.outside_record)["tainted"]
    try:
        task = TaskStore(current_settings()).propose(
            title, goal, folders=folders, limits=limits, outside=outside, origin_session=place.session_id)
    except TaskError as exc:
        return f"ERROR {exc}"
    lim = task.limits
    note = " It's marked as suggested after reading outside content." if outside else ""
    return (f"Proposed \"{task.title}\" on the Tasks screen ({lim['minutes']:g} minutes, {lim['steps']} steps, "
            f"${lim['spend_usd']:g} cap). It starts only when the user presses Start there.{note}")
