from __future__ import annotations

from pathlib import Path

import pytest

import atlas.tools.browser as browser  # noqa: F401
from atlas.tools import get_tool

pytestmark = pytest.mark.browser  # skipped in CI (needs `playwright install chromium`)

PAGE = """<!doctype html>
<html>
  <head><title>Atlas Test Page</title></head>
  <body>
    <h1>Hello Page</h1>
    <input id="q" />
    <button id="go"
      onclick="document.getElementById('out').textContent =
               document.getElementById('q').value">Go</button>
    <div id="out">empty</div>
  </body>
</html>
"""


@pytest.fixture(autouse=True)
def _close_browser():
    yield
    browser._shutdown()


def _page_file(tmp_path: Path) -> Path:
    page = tmp_path / "page.html"
    page.write_text(PAGE)
    return page


def test_open_returns_title_and_text(tmp_path: Path) -> None:
    url = _page_file(tmp_path).as_uri()
    out = get_tool("browser_open").func(url)
    assert "Atlas Test Page" in out
    assert "Hello Page" in out
    assert "empty" in out


def test_fill_then_click_updates_dom(tmp_path: Path) -> None:
    url = _page_file(tmp_path).as_uri()
    get_tool("browser_open").func(url)
    get_tool("browser_fill").func("#q", "hello world")
    get_tool("browser_click").func("#go")
    assert get_tool("browser_text").func("#out") == "hello world"


def test_screenshot_writes_file(tmp_path: Path) -> None:
    url = _page_file(tmp_path).as_uri()
    get_tool("browser_open").func(url)
    shot = tmp_path / "shot.png"
    get_tool("browser_screenshot").func(str(shot))
    assert shot.exists()
    assert shot.stat().st_size > 0
