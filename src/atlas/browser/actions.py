"""The approval card for an action in Atlas's browser, and the settings the browser tools use.

The agent calls :func:`prepare_review` before asking: it finds the element, takes the outlined
screenshot, refuses what Atlas must never do (type a password, act on a read-only site), and
writes the card in plain English. Element names, addresses and typed text are shown verbatim.
"""
from __future__ import annotations

import contextlib
import contextvars
from dataclasses import dataclass, field
from typing import Iterator

from .engine import BrowserUnavailable, engine_for
from .review import always_ask_reason, never_type_reason
from .sites import ACT, site_of

_settings: contextvars.ContextVar = contextvars.ContextVar("atlas_browser_settings", default=None)


@contextlib.contextmanager
def using_settings(settings) -> Iterator[None]:
    """The agent's own settings for the browser tools in this call (the same ones the policy used)."""
    token = _settings.set(settings)
    try:
        yield
    finally:
        _settings.reset(token)


def active_settings():
    """Return the active Settings bound by ``using_settings``, or None without loading from disk."""
    return _settings.get()


def current_settings():
    settings = _settings.get()
    if settings is None:
        from ..config import load_settings

        settings = load_settings()
    return settings


OPERATIONS = {"browser_click": "click", "browser_type": "type", "browser_select": "select"}


@dataclass
class Review:
    kind: str
    display_name: str
    operation: str
    target: str
    url: str
    site: str
    content: str = ""
    always_ask: str = ""
    screenshot: str = ""  # the file name in state/browser/shots
    preview: str = ""
    fields: dict = field(default_factory=dict)


def prepare_review(settings, name: str, args: dict) -> Review:
    """Build the card for a click, typing or choice; raises BrowserUnavailable with a plain reason."""
    engine = engine_for(settings)
    ref = str(args.get("ref", ""))
    url, info, shot = engine.prepare(ref)
    site = site_of(url) or url
    try:
        if not engine.grants.allows(url, ACT):
            raise BrowserUnavailable(
                f"Atlas may only read {site}. To click, type or choose there, ask the user first with "
                "browser_allow_site (level act).")
        text = str(args.get("text", "")) if name == "browser_type" else ""
        option = str(args.get("option", "")) if name == "browser_select" else ""
        submit = bool(args.get("submit")) if name == "browser_type" else False
        if name == "browser_type":
            why = never_type_reason(info)
            if why:
                raise BrowserUnavailable(f"{why} Atlas never types those. Please type it yourself in Atlas's "
                                         "window, then tell Atlas to carry on.")
        reason = always_ask_reason(info, url, submit=submit) or ""
    except BrowserUnavailable:
        engine.forget(ref)
        raise
    target = info.title()
    if name == "browser_click":
        first = f"Click {target} on {site}."
        operation, content = "click", ""
    elif name == "browser_type":
        first = f"Type into {target} on {site}:\n{text}" + ("\nThen press Enter." if submit else "")
        operation, content = "type into", text
    else:
        first = f'Choose "{option}" in {target} on {site}.'
        operation, content = "choose in", option
    lines = [first, f"Page: {url}"]
    if reason:
        lines.append(reason)
    if shot is not None:
        lines.append(f"Screenshot: {shot}")
    review = Review(kind="browser_action", display_name=f"Use {site}", operation=operation, target=target,
                    url=url, site=site, content=content, always_ask=reason,
                    screenshot=shot.name if shot is not None else "", preview="\n".join(lines))
    review.fields = dict(kind=review.kind, display_name=review.display_name, operation=review.operation,
                         target=review.target, content=review.content, browser_url=url,
                         always_ask=reason, screenshot=review.screenshot)
    return review


def site_review(args: dict) -> Review:
    """The card for browser_allow_site."""
    from .sites import normalize_site

    site = normalize_site(str(args.get("site", ""))) or str(args.get("site", ""))
    if args.get("level") == ACT:
        first = (f"Let Atlas read and act on {site} in its browser: open pages, and click, type and choose, "
                 "with your OK each time.")
    else:
        first = f"Let Atlas read {site} in its browser: open and read its pages."
    preview = first + "\nIt covers the site's subdomains too. You can remove it in Settings."
    review = Review(kind="browser_site", display_name="Atlas's browser", operation="allow a site", target=site,
                    url="", site=site, preview=preview)
    review.fields = dict(kind=review.kind, display_name=review.display_name, operation=review.operation,
                         target=site)
    return review
