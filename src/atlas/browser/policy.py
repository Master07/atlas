"""Policy for Atlas's own browser (P4e): which call needs which grant, and which always asks.

- ``browser_open`` needs a Read grant for the address's site, and then doesn't ask.
- ``browser_read`` and ``browser_screenshot`` work on the current page; the engine checks that page's grant.
- ``browser_click``, ``browser_type`` and ``browser_select`` need Read and act (checked when the card is
  built) and **always ask**, even in full-auto mode or with ``auto_approve``: they act on the user's
  real accounts.
- ``browser_allow_site`` always asks, and is never allowed for the conversation.
- Unattended runs (scheduled jobs) may only open and read granted sites: the agent denies the rest.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from .sites import LEVELS, READ, SiteGrants, normalize_site, site_of

READ_TOOLS = frozenset({"browser_open", "browser_read", "browser_screenshot"})
ACT_TOOLS = frozenset({"browser_click", "browser_type", "browser_select"})
BROWSER_TOOLS = READ_TOOLS | ACT_TOOLS | {"browser_allow_site"}
#: What an unattended run (a scheduled job) may never do in the browser.
NOT_UNATTENDED = ACT_TOOLS | {"browser_allow_site"}


def address_problem(url: object) -> str | None:
    """Why Atlas won't open an address as given, or None.

    Python and the browser must agree on which site an address names, so anything they
    could read differently is refused: backslashes, a user name before the host, spaces
    and control characters. The network guard checks the real request too.
    """
    if not isinstance(url, str) or not url:
        return "Atlas's browser needs a web address."
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url) or "\\" in url:
        return "That address could be read two ways (it has spaces, backslashes or control characters)."
    try:
        parts = urlsplit(url)
    except ValueError:
        return "That isn't a valid web address."
    if parts.scheme.lower() not in ("http", "https"):
        return "Atlas's browser opens web pages only (addresses starting with http or https)."
    if "@" in parts.netloc:
        return "Atlas doesn't open addresses with a user name in them."
    return None


def browser_verdict(name: str, args: dict, settings) -> tuple[str, str] | None:
    """A verdict for a browser tool, or None to let the general policy decide."""
    if name == "browser_open":
        url = args.get("url")
        problem = address_problem(url)
        if problem:
            return "deny", problem
        site = site_of(url)
        if site is None:
            return "deny", "That isn't a web site Atlas's browser can open."
        if not SiteGrants(settings.state_dir).allows(url, READ):
            return "deny", (f"Atlas hasn't been allowed to use {site} in its browser. "
                            "Ask the user first with browser_allow_site.")
        return "allow", f"a site you allowed Atlas to use ({site})"
    if name in ACT_TOOLS:
        return "ask", "Atlas acts on a website only with your OK, each time"
    if name == "browser_allow_site":
        if normalize_site(str(args.get("site", ""))) is None:
            return "deny", "That isn't a single web site Atlas can be given."
        if args.get("level") not in LEVELS:
            return "deny", "The level must be read or act."
        return "ask", "Giving Atlas a site needs your OK"
    return None
