from __future__ import annotations

from pathlib import Path

import httpx

import atlas.tools.browser as browser
import atlas.tools.web as web
from atlas.config import PolicyConfig, Settings
from atlas.tools.web import _html_to_text, _ResultParser

MARKUP = (
    "<html><head><style>x{}</style><script>bad()</script></head>"
    "<body><h1>Hi</h1><p>There &amp; back</p></body></html>"
)


def test_html_to_text_strips_tags_scripts_and_styles() -> None:
    text = _html_to_text(MARKUP)
    assert "Hi" in text
    assert "There" in text and "&" in text
    assert "bad()" not in text
    assert "x{}" not in text


def test_result_parser_extracts_only_result_links() -> None:
    html = (
        '<a class="result__a" href="https://a.example">First</a>'
        '<a class="other" href="https://b.example">No</a>'
        '<a class="result__a" href="https://c.example">Third</a>'
    )
    parser = _ResultParser()
    parser.feed(html)
    assert parser.results == [("First", "https://a.example"), ("Third", "https://c.example")]


def _settings_with_allowlist(allow: list[str]) -> Settings:
    return Settings(
        workspace=Path("/tmp/atlas-web-test"),
        policy=PolicyConfig(browser_allowlist=allow),
    )


def test_web_fetch_blocks_redirect_to_unlisted_host(monkeypatch) -> None:
    monkeypatch.setattr(
        "atlas.tools.web.load_settings", lambda: _settings_with_allowlist(["example.com"])
    )
    monkeypatch.setattr(
        "atlas.tools.web._http_get",
        lambda url, **kw: httpx.Response(302, headers={"location": "https://evil.test/x"}),
    )
    out = web.web_fetch("https://example.com/start")
    assert "redirect blocked" in out


def test_web_fetch_follows_allowed_redirect(monkeypatch) -> None:
    monkeypatch.setattr(
        "atlas.tools.web.load_settings", lambda: _settings_with_allowlist(["example.com"])
    )
    calls: list[str] = []

    def fake_get(url, **kw):
        calls.append(url)
        request = httpx.Request("GET", url)
        if len(calls) == 1:
            return httpx.Response(302, headers={"location": "/next"}, request=request)
        return httpx.Response(
            200, headers={"content-type": "text/html"}, text="<p>hi</p>", request=request
        )

    monkeypatch.setattr("atlas.tools.web._http_get", fake_get)
    out = web.web_fetch("https://example.com/start")
    assert out == "hi"
    assert calls == ["https://example.com/start", "https://example.com/next"]


def test_browser_navigation_check_enforces_allowlist(monkeypatch) -> None:
    monkeypatch.setattr(
        browser, "load_settings", lambda: _settings_with_allowlist(["example.com"])
    )
    assert browser._check_navigation("https://example.com/x") is None
    assert "browser_allowlist" in browser._check_navigation("https://evil.test/x")
