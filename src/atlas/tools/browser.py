from __future__ import annotations

import atexit
from pathlib import Path
from urllib.parse import quote_plus

from ..config import load_settings
from ..safety.scope import in_scope
from .base import tool

MAX_TEXT = 8000
DEFAULT_TIMEOUT_MS = 15000
SEARCH_URL = "https://html.duckduckgo.com/html/?q="

# A single headless page is kept alive across calls so logins/session state persist.
_state: dict = {"pw": None, "browser": None, "context": None, "page": None, "hooked": False}


def _ensure_page():
    page = _state["page"]
    if page is not None and not page.is_closed():
        return page

    from playwright.sync_api import sync_playwright  # lazy: optional capability

    _shutdown()
    try:
        pw = sync_playwright().start()
        browser = pw.chromium.launch(headless=True)
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            f"could not start the browser ({exc}); run: uv run playwright install chromium"
        ) from exc
    context = browser.new_context()
    page = context.new_page()
    page.set_default_timeout(DEFAULT_TIMEOUT_MS)
    _state.update(pw=pw, browser=browser, context=context, page=page)
    if not _state["hooked"]:
        atexit.register(_shutdown)
        _state["hooked"] = True
    return page


def _shutdown() -> None:
    for key in ("context", "browser"):
        obj = _state.get(key)
        try:
            if obj is not None:
                obj.close()
        except Exception:  # noqa: BLE001 - best-effort teardown
            pass
    pw = _state.get("pw")
    try:
        if pw is not None:
            pw.stop()
    except Exception:  # noqa: BLE001
        pass
    _state.update(pw=None, browser=None, context=None, page=None)


def _clip(text: str) -> str:
    text = (text or "").strip()
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT] + "\n…[truncated]"


def _check_navigation(url: str) -> str | None:
    """Re-check the current host after a navigation against browser_allowlist."""
    allow = load_settings().policy.browser_allowlist
    if allow and not in_scope(url, allow):
        return f"ERROR navigated to a host not in browser_allowlist: {url}"
    return None


def _visible_text(page) -> str:
    try:
        return page.inner_text("body")
    except Exception:  # noqa: BLE001
        return page.content()


@tool(
    "browser_open",
    "Navigate the browser to a URL and return the page title and visible text.",
    {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
    risk="confirm",
)
def browser_open(url: str) -> str:
    from .paths import http_url_error
    if error := http_url_error(url):
        return error
    page = _ensure_page()
    page.goto(url, wait_until="domcontentloaded")
    problem = _check_navigation(page.url)
    if problem:
        return problem
    return f"# {page.title()}\n{page.url}\n\n{_clip(_visible_text(page))}"


@tool(
    "browser_text",
    "Return the visible text of the current page, or of one element by CSS selector.",
    {"type": "object", "properties": {"selector": {"type": "string"}}},
    risk="confirm",
)
def browser_text(selector: str | None = None) -> str:
    page = _ensure_page()
    text = page.inner_text(selector) if selector else _visible_text(page)
    return _clip(text)


@tool(
    "browser_click",
    "Click the first element matching a CSS selector.",
    {"type": "object", "properties": {"selector": {"type": "string"}}, "required": ["selector"]},
    risk="confirm",
)
def browser_click(selector: str) -> str:
    page = _ensure_page()
    page.click(selector)
    problem = _check_navigation(page.url)
    if problem:
        return problem
    return f"clicked {selector!r} (now at {page.url})"


@tool(
    "browser_fill",
    "Type text into an input matching a CSS selector; optionally press Enter to submit.",
    {
        "type": "object",
        "properties": {
            "selector": {"type": "string"},
            "text": {"type": "string"},
            "submit": {"type": "boolean", "default": False},
        },
        "required": ["selector", "text"],
    },
    risk="confirm",
)
def browser_fill(selector: str, text: str, submit: bool = False) -> str:
    page = _ensure_page()
    page.fill(selector, text)
    if submit:
        page.press(selector, "Enter")
        page.wait_for_load_state("domcontentloaded")
        problem = _check_navigation(page.url)
        if problem:
            return problem
    return f"filled {selector!r}" + (" and submitted" if submit else "")


@tool(
    "browser_screenshot",
    "Save a PNG screenshot of the current page.",
    {
        "type": "object",
        "properties": {
            "path": {"type": "string", "default": "screenshot.png"},
            "full_page": {"type": "boolean", "default": False},
        },
    },
    risk="confirm",
)
def browser_screenshot(path: str = "screenshot.png", full_page: bool = False) -> str:
    page = _ensure_page()
    out = Path(path).expanduser()
    out.parent.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(out), full_page=full_page)
    return f"saved screenshot to {out}"


@tool(
    "browser_search",
    "Search the web (DuckDuckGo) and return the top results as title — URL.",
    {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
    risk="confirm",
)
def browser_search(query: str) -> str:
    page = _ensure_page()
    page.goto(SEARCH_URL + quote_plus(query), wait_until="domcontentloaded")
    lines = []
    for link in page.query_selector_all("a.result__a")[:10]:
        title = (link.inner_text() or "").strip()
        href = link.get_attribute("href") or ""
        lines.append(f"- {title} — {href}")
    return "\n".join(lines) if lines else "no results"
