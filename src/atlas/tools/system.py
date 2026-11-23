from __future__ import annotations

from pathlib import Path

from ..platform import current
from .base import tool


@tool(
    "screen_capture",
    "Capture a screenshot to a file (mss). Optionally target one app window (macOS).",
    {
        "type": "object",
        "properties": {
            "path": {"type": "string", "default": "screen.png"},
            "app": {"type": "string", "description": "app name to capture (macOS)"},
        },
    },
    risk="confirm",
)
def screen_capture(path: str = "screen.png", app: str | None = None) -> str:
    return current().screenshot(Path(path).expanduser(), app)


@tool(
    "apps_list",
    "List running application names.",
    {"type": "object", "properties": {}},
    risk="safe",
)
def apps_list() -> str:
    names = current().list_apps()
    return "\n".join(names) if names else "(no apps)"


# --- Deprecated aliases (kept one release) ---------------------------------

@tool(
    "peekaboo_screenshot",
    "Deprecated alias for screen_capture.",
    {
        "type": "object",
        "properties": {
            "path": {"type": "string", "default": "screen.png"},
            "app": {"type": "string", "description": "app name to capture (macOS)"},
        },
    },
    risk="confirm",
)
def peekaboo_screenshot(path: str = "screen.png", app: str | None = None) -> str:
    return screen_capture(path, app)


@tool(
    "peekaboo_list_apps",
    "Deprecated alias for apps_list.",
    {"type": "object", "properties": {}},
    risk="safe",
)
def peekaboo_list_apps() -> str:
    return apps_list()
