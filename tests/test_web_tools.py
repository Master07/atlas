from __future__ import annotations

from atlas.tools.web import _ResultParser, _html_to_text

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
