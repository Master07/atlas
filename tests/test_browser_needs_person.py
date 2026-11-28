"""When a page needs a person, Atlas says how: Take over, then Hand back. It never tries it itself."""
from atlas.agent.prompts import BASE
from atlas.tools.browser import _page_text


def test_the_page_text_points_to_take_over():
    check = _page_text({"title": "Google", "url": "https://www.google.com/sorry/", "snapshot": "x",
                        "needs_person": "check"})
    assert "Take over" in check and "Hand back" in check and "Don't try it" in check
    sign_in = _page_text({"title": "Sign in", "url": "https://x.test/", "snapshot": "x", "needs_person": "sign-in"})
    assert "never types passwords" in sign_in and "Take over" in sign_in
    plain = _page_text({"title": "Bill", "url": "https://x.test/", "snapshot": "x", "needs_person": ""})
    assert "Take over" not in plain


def test_the_prompt_says_take_over_and_never_switch_on_its_own():
    assert "Take over" in BASE and "Hand back" in BASE and "never offer a screenshot" in BASE
    assert "never move from Google to DuckDuckGo on your own" in BASE
