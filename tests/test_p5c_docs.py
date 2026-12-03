"""P5c section 4: the user guide says how the Telegram task commands work."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _telegram_task_section() -> str:
    guide = (ROOT / "docs" / "USER_GUIDE.md").read_text(encoding="utf-8")
    start = guide.find("Background tasks from Telegram")
    assert start >= 0, "the guide has no Telegram background-task section"
    rest = guide[start:]
    end = rest.find("\n### ", 10)
    return rest if end < 0 else rest[:end]


def test_the_guide_names_the_three_commands_and_the_end_message():
    section = _telegram_task_section()
    assert "/tasks" in section
    assert "/task" in section
    assert "/stop" in section
    assert "Start" in section and "Discard" in section
    assert "private chat" in section
    assert "cockpit" in section  # where the report is read, and when a queued task runs


def test_the_guide_uses_no_internal_names():
    section = _telegram_task_section()
    for word in ["extra", "proposed_via", "from_telegram", "TaskStore", "JSON"]:
        assert word not in section
