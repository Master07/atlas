from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urlencode, urljoin, urlsplit

import httpx

from ..config import load_settings
from ..safety.scope import in_scope
from .base import tool

MAX_CHARS = 20000
MAX_REDIRECTS = 5
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Atlas/0.1"
_DROP_TAGS = {"script", "style", "noscript", "template"}

_http_get = httpx.get


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag in _DROP_TAGS:
            self._skip += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in _DROP_TAGS and self._skip:
            self._skip -= 1

    def handle_data(self, data: str) -> None:
        if not self._skip:
            text = data.strip()
            if text:
                self.parts.append(text)


class _ResultParser(HTMLParser):
    """Collect DuckDuckGo result links (anchors with class result__a)."""

    def __init__(self) -> None:
        super().__init__()
        self.results: list[tuple[str, str]] = []
        self._capture = False
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag == "a" and "result__a" in (dict(attrs).get("class") or ""):
            self._capture = True
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._capture:
            self._capture = False
            title = " ".join(t.strip() for t in self._text if t.strip())
            if self._href:
                self.results.append((title, self._href))

    def handle_data(self, data: str) -> None:
        if self._capture:
            self._text.append(data)


def _html_to_text(markup: str) -> str:
    parser = _TextExtractor()
    try:
        parser.feed(markup)
    except Exception:  # noqa: BLE001 - malformed HTML should not crash the tool
        pass
    text = "\n".join(parser.parts)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def _active_settings():
    """Return the bound agent settings if present, else fall back to global config."""
    from ..browser.actions import _settings

    bound = _settings.get()
    return bound if bound is not None else load_settings()


def _allowed(url: str, allow: list[str], *, default_deny: bool = False) -> bool:
    if not allow:
        return not default_deny
    return in_scope(url, allow)


def _unsafe_url_error(url: str) -> str | None:
    if any(ord(ch) < 0x20 for ch in url) or "\\" in url:
        return f"ERROR unsafe URL blocked: {url}"
    try:
        parsed = urlsplit(url)
    except ValueError:
        return f"ERROR malformed URL blocked: {url}"
    if parsed.username is not None or parsed.password is not None:
        return f"ERROR URL credentials are not allowed: {url}"
    return None


def _fetch(url: str, *, restrict_hosts: list[str] | None = None):
    """GET, checking the initial host and each redirect hop against the active settings' allowlist."""
    from .paths import http_url_error

    if error := http_url_error(url):
        return None, error
    if error := _unsafe_url_error(url):
        return None, error
    policy = _active_settings().policy
    allow = policy.browser_allowlist
    default_deny = bool(getattr(policy, "host_allowlist_default_deny", False))
    if not _allowed(url, allow, default_deny=default_deny):
        return None, f"ERROR host blocked by browser_allowlist: {url}"
    if restrict_hosts is not None and not _allowed(url, restrict_hosts, default_deny=True):
        return None, f"ERROR host blocked by search allowlist: {url}"
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        resp = _http_get(
            current, headers={"User-Agent": UA}, follow_redirects=False, timeout=20.0
        )
        location = resp.headers.get("location")
        if resp.is_redirect and location:
            nxt = urljoin(current, location)
            if error := http_url_error(nxt):
                return None, f"ERROR redirect blocked: {error}"
            if error := _unsafe_url_error(nxt):
                return None, f"ERROR redirect blocked: {error}"
            if not _allowed(nxt, allow, default_deny=default_deny):
                return None, f"ERROR redirect blocked by browser_allowlist: {nxt}"
            if restrict_hosts is not None and not _allowed(nxt, restrict_hosts, default_deny=True):
                return None, f"ERROR redirect blocked by search allowlist: {nxt}"
            current = nxt
            continue
        return resp, None
    return None, "ERROR too many redirects"


@tool(
    "web_fetch",
    "Fetch a URL and return its text content (HTML stripped).",
    {
        "type": "object",
        "properties": {
            "url": {"type": "string"},
            "max_chars": {"type": "integer", "default": MAX_CHARS},
        },
        "required": ["url"],
    },
    risk="confirm",
)
def web_fetch(url: str, max_chars: int = MAX_CHARS) -> str:
    resp, error = _fetch(url)
    if error:
        return error
    resp.raise_for_status()
    content_type = resp.headers.get("content-type", "")
    text = _html_to_text(resp.text) if "html" in content_type else resp.text
    return text[: int(max_chars)]


@tool(
    "web_search",
    "Search the web (DuckDuckGo) and return the top results as title — URL.",
    {
        "type": "object",
        "properties": {"query": {"type": "string"}, "max_results": {"type": "integer", "default": 8}},
        "required": ["query"],
    },
    risk="confirm",
)
def web_search(query: str, max_results: int = 8) -> str:
    url = f"https://html.duckduckgo.com/html/?{urlencode({'q': query})}"
    resp, error = _fetch(url, restrict_hosts=["duckduckgo.com", "html.duckduckgo.com"])
    if error:
        return error
    resp.raise_for_status()
    parser = _ResultParser()
    parser.feed(resp.text)
    lines = [f"- {title} — {href}" for title, href in parser.results[: int(max_results)]]
    return "\n".join(lines) if lines else "no results"


def runner_fetch(url, *, method, data, authorize, timeout):
    """Bounded stdlib transport for runner RPC; reauthorize every redirect.

    Unlike the model's GET-only helper, this supports POST and intersects the
    manifest on each hop. No cookies, proxies, credentials or ambient config.
    """
    import http.client
    import time
    from urllib.parse import urlsplit

    deadline = time.monotonic() + timeout
    for _ in range(MAX_REDIRECTS + 1):
        parsed = urlsplit(url)
        if parsed.username is not None or parsed.password is not None:
            return 'DENIED URL credentials are not supported'
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return 'ERROR HTTP wall clock limit exceeded'
        connection_type = http.client.HTTPSConnection if parsed.scheme == 'https' else http.client.HTTPConnection
        connection = connection_type(parsed.hostname, parsed.port, timeout=remaining)
        try:
            target = (parsed.path or '/') + ('?' + parsed.query if parsed.query else '')
            connection.request(method, target, body=data.encode('utf-8') if method == 'POST' else None)
            response = connection.getresponse()
            location = response.getheader('Location')
            if response.status in (301, 302, 303, 307, 308) and location:
                nxt = urljoin(url, location)
                denied = authorize({'url': nxt, **({'data': data} if method == 'POST' else {})})
                if denied:
                    return denied
                url = nxt
                continue
            text = response.read(200_000).decode('utf-8', errors='replace')
            return _html_to_text(text) if 'html' in (response.getheader('Content-Type') or '') else text
        finally:
            connection.close()
    return 'ERROR too many redirects'
