"""Phase 6 rule 4: Settings fits phone, iPad and small desktop widths."""
import pytest
from playwright.sync_api import expect

pytestmark = pytest.mark.browser


@pytest.mark.parametrize("width", [375, 768, 1024])
def test_settings_one_column_no_overlap_no_horizontal_scroll(page, cockpit, login, width):
    # Sign in at the default width (sign-in waits for the sidebar), then narrow the window.
    # Below 900px the sidebar becomes a drawer that slides away over 0.2s: wait for it to
    # finish hiding (this still fails if it never hides) before measuring.
    login(page)
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(cockpit.base + "/#settings")
    if width < 900:
        expect(page.locator(".rail")).to_be_hidden()
    content = page.locator(".content")
    expect(content).to_contain_text("Atlas works in")
    expect(content).to_contain_text("Never touches")
    measure = page.evaluate("""() => {
      const main = document.querySelector('.main');
      const rail = document.querySelector('.rail');
      const intro = document.querySelector('.settings-intro');
      const firstList = document.querySelector('.settings-cards ul, .settings-cards ol');
      const cards = [...document.querySelectorAll('.settings-cards > article')];
      const tops = cards.map(c => Math.round(c.getBoundingClientRect().top));
      const railBox = rail ? rail.getBoundingClientRect() : null;
      const mainBox = main ? main.getBoundingClientRect() : null;
      const paths = [...document.querySelectorAll('code.path')].map(el => ({
        wrap: getComputedStyle(el).overflowWrap,
        wordBreak: getComputedStyle(el).wordBreak,
        wbrs: el.querySelectorAll('wbr').length,
        slashes: (el.textContent || '').split('/').length - 1,
        text: el.textContent || ''
      }));
      return {
        scrollWidth: document.documentElement.scrollWidth,
        clientWidth: document.documentElement.clientWidth,
        railVisible: rail ? getComputedStyle(rail).visibility : 'visible',
        railRight: railBox ? railBox.right : 0,
        railWidth: railBox ? railBox.width : 0,
        mainLeft: mainBox ? mainBox.left : 0,
        cardTops: tops,
        introTop: intro ? intro.getBoundingClientRect().top : 9999,
        introBottom: intro ? intro.getBoundingClientRect().bottom : 0,
        listTop: firstList ? firstList.getBoundingClientRect().top : 9999,
        firstText: (intro?.textContent || '').slice(0, 80),
        paths
      };
    }""")
    assert measure["scrollWidth"] <= measure["clientWidth"] + 1, measure
    # One column below 900px: each card starts on its own row.
    if width < 900:
        assert measure["cardTops"] == sorted(measure["cardTops"]), measure
        assert len(set(measure["cardTops"])) == len(measure["cardTops"]), measure
    # The sidebar never covers the page. Below 900px it is a hidden drawer.
    if width < 900:
        assert measure["railVisible"] == "hidden" or measure["railRight"] <= measure["mainLeft"] + 1, measure
    elif measure["railWidth"] > 1 and measure["railVisible"] != "hidden":
        assert measure["railRight"] <= measure["mainLeft"] + 1, measure
    assert "Atlas works in" in measure["firstText"]
    assert measure["introTop"] < 400, measure
    assert measure["introBottom"] <= measure["listTop"] + 1, measure
    assert measure["paths"], measure
    for path in measure["paths"]:
        assert path["wrap"] == "normal", path
        assert path["wordBreak"] == "normal", path
        assert path["wbrs"] == path["slashes"], path


def test_settings_show_all_opens_exact_paths(page, cockpit, login):
    login(page)
    page.set_viewport_size({"width": 375, "height": 900})
    page.goto(cockpit.base + "/#settings")
    expect(page.locator(".content")).to_contain_text("places")
    page.get_by_role("button", name="Show all").first.click()
    expect(page.locator(".content")).to_contain_text("~/.ssh")


def test_paths_keep_their_spaces_in_the_browser(page, cockpit, login):
    """Rule 3 / review R6: a path's repeated spaces survive on screen, from the stylesheet, not an inline style."""
    login(page)
    page.goto(cockpit.base + "/#settings")
    path = page.locator("code.path").first
    path.wait_for()
    assert path.evaluate("el => getComputedStyle(el).whiteSpace") == "pre-wrap"
    assert path.evaluate("el => el.hasAttribute('style')") is False
