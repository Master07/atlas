"""Atlas's own browser (P4e): a visible Chrome profile, used only on sites the user grants.

Pages are read as an accessibility snapshot with element references (``[ref=e7]``); clicking,
typing and choosing act on a reference, each with an approval card showing a screenshot of the
element outlined. See ``atlas.browser`` and docs/browser/REAL_BROWSER.md.
"""
from __future__ import annotations

from pathlib import Path

from ..browser.actions import current_settings
from ..browser.engine import BrowserUnavailable, engine_for
from ..browser.sites import SiteGrants
from . import streaming
from .base import tool


def _engine():
    settings = current_settings()
    engine = engine_for(settings)
    call = streaming.current()
    engine.set_run_stop(call.stop if call is not None else None)
    return settings, engine


def _page_text(result: dict) -> str:
    lines = [f"# {result.get('title') or '(no title)'}", result.get("url") or ""]
    for url in result.get("blocked") or []:
        lines.append(f"Atlas's browser stopped a move to {url} (not a site you allowed).")
    need = result.get("needs_person")
    if result.get("person_wait") == "done":
        lines.append("The user completed the human check in Atlas's window; Atlas carried on. This is the page now.")
    elif result.get("person_wait") == "gave up":
        lines.append("Atlas waited 5 minutes for the user to complete the human check, and it's still there. "
                     "Tell the user, and don't try it yourself.")
    elif need == "check":
        lines.append("This page wants a person to prove they're human. Don't try it: ask the user to press Take over "
                     "in the cockpit, complete it in Atlas's window, then press Hand back.")
    elif need == "sign-in":
        lines.append("This page asks for a sign-in. Atlas never types passwords: ask the user to press Take over, "
                     "sign in in Atlas's window, then press Hand back.")
    lines += ["", result.get("snapshot") or "(the page has no readable content yet)"]
    return "\n".join(lines)


@tool(
    "browser_open",
    "Open a web page in Atlas's own browser, on a site the user allowed, and return its title, address "
    "and content with element references like [ref=e7] for browser_click, browser_type and browser_select. "
    "If the site isn't allowed yet, ask with browser_allow_site.",
    {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
    risk="safe",
)
def browser_open(url: str) -> str:
    from .paths import http_url_error

    if error := http_url_error(url):  # answered at once, without starting the browser
        return error
    try:
        _, engine = _engine()
        return _page_text(engine.visit(url))
    except BrowserUnavailable as exc:
        return f"ERROR {exc}"


@tool(
    "browser_read",
    "Read the current page in Atlas's browser again (after it changed), with fresh element references.",
    {"type": "object", "properties": {}},
    risk="safe",
)
def browser_read() -> str:
    try:
        _, engine = _engine()
        return _page_text(engine.read())
    except BrowserUnavailable as exc:
        return f"ERROR {exc}"


def _act(kind: str, ref: str, **kwargs) -> str:
    try:
        _, engine = _engine()
        return _page_text(engine.act(kind, ref, **kwargs))
    except BrowserUnavailable as exc:
        return f"ERROR {exc}"


@tool(
    "browser_click",
    "Click an element on the current page by its reference (for example e7). The user sees a screenshot "
    "and approves every click.",
    {"type": "object", "properties": {"ref": {"type": "string"}}, "required": ["ref"]},
    risk="confirm",
)
def browser_click(ref: str) -> str:
    return _act("click", ref)


@tool(
    "browser_type",
    "Type text into a field by its reference. Never for passwords, one-time codes, or card or bank details: "
    "ask the user to type those in Atlas's window. submit=true presses Enter afterwards.",
    {
        "type": "object",
        "properties": {
            "ref": {"type": "string"},
            "text": {"type": "string"},
            "submit": {"type": "boolean", "default": False},
        },
        "required": ["ref", "text"],
    },
    risk="confirm",
)
def browser_type(ref: str, text: str, submit: bool = False) -> str:
    return _act("type", ref, text=text, submit=submit)


@tool(
    "browser_select",
    "Choose an option in a list by the list's reference and the option's visible text.",
    {"type": "object", "properties": {"ref": {"type": "string"}, "option": {"type": "string"}},
     "required": ["ref", "option"]},
    risk="confirm",
)
def browser_select(ref: str, option: str) -> str:
    return _act("select", ref, option=option)


@tool(
    "browser_screenshot",
    "Save a picture of the current page in Atlas's browser to a file in the workspace.",
    {"type": "object", "properties": {"path": {"type": "string", "default": "screenshot.png"}}},
    risk="confirm",
)
def browser_screenshot(path: str = "screenshot.png") -> str:
    try:
        _, engine = _engine()
        out = Path(path).expanduser()
        url = engine.screenshot(out)
        return f"saved a picture of {url} to {out}"
    except BrowserUnavailable as exc:
        return f"ERROR {exc}"


@tool(
    "browser_allow_site",
    "Ask the user to let Atlas use a site in its own browser. level 'read' opens and reads pages; level "
    "'act' also clicks, types and chooses (each action is still approved). The user decides on a card.",
    {
        "type": "object",
        "properties": {
            "site": {"type": "string", "description": "The site, for example lovable.dev"},
            "level": {"type": "string", "enum": ["read", "act"]},
        },
        "required": ["site", "level"],
    },
    risk="confirm",
)
def browser_allow_site(site: str, level: str) -> str:
    settings = current_settings()
    try:
        name = SiteGrants(settings.state_dir).grant(site, level)
    except ValueError as exc:
        return f"ERROR {exc}"
    what = "read and act on" if level == "act" else "read"
    if level == "act":
        return f"The user allowed Atlas to {what} {name} in its browser."
    return f"The user allowed reading only on {name}."
