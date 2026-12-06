from __future__ import annotations

from pathlib import Path

from ..platform import current
from .base import tool


#: Screen text kept in a tool result. It is re-sent on every later model call.
MAX_SCREEN_TEXT = 10_000

_CANT_SEE = (
    "Atlas can't see the picture itself: it only gets this text, so it knows nothing about "
    "the screenshot beyond what's written here."
)


@tool(
    "screen_capture",
    "Capture a screenshot to a file. Optionally target one app window (macOS). On macOS "
    "the result also lists the text on the screenshot, read on this Mac; Atlas can't see the "
    "picture itself, only that text.",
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
    import os
    from ..browser.actions import current_settings
    from ..lifecycle.file_record import record_file_write

    platform = current()
    target = Path(path).expanduser()
    existed_before = os.path.lexists(target)
    saved = platform.screenshot(target, app)
    if target.exists():
        record_file_write(current_settings(), target, existed_before=existed_before)
    return f"{saved}\n\n{_screen_text(platform, target)}"


def _screen_text(platform, target: Path) -> str:
    """What Atlas can honestly say about a screenshot: the text on it, and nothing more."""
    notes: list[str] = []
    if platform.name == "darwin":
        from ..platform import macos as mac

        if mac.screen_recording_allowed() is False:
            label = mac.privacy_section_label("screen_recording")
            who = mac.host_phrase(mac.host_app())
            notes.append(
                f"macOS hasn't given {who} {label} permission, so this screenshot probably shows "
                "only the desktop and the menu bar, not other apps' windows."
            )
    text = platform.image_text(target)
    if text is None:
        notes.append(
            f"{_CANT_SEE} It couldn't read the text on it either, so it doesn't know what it "
            "shows: ask the user to describe it if that matters."
        )
    elif not text.strip():
        notes.append(
            f"No text could be read from the screenshot. {_CANT_SEE} So it doesn't know what it "
            "shows: ask the user to describe it if that matters."
        )
    else:
        cut = len(text) > MAX_SCREEN_TEXT
        notes.append(
            "Text read from the screenshot by macOS text recognition, on this Mac. It can misread "
            "a character, and layout, pictures and colours aren't included. "
            f"{_CANT_SEE}\n"
            + text[:MAX_SCREEN_TEXT]
            + ("\nThe rest of the text was cut." if cut else "")
        )
    return "\n".join(notes)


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
