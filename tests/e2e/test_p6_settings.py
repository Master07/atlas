"""Phase 6 rule 4: Settings fits phone, iPad and small desktop widths."""
import pytest
from playwright.sync_api import expect

pytestmark = pytest.mark.browser


@pytest.mark.parametrize("width", [375, 768, 1024])
def test_settings_one_column_no_overlap_no_horizontal_scroll(page, cockpit, login, width):
    login(page)
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(cockpit.base + "/#settings")
    content = page.locator(".content")
    expect(content).to_contain_text("Atlas works in")
    expect(content).to_contain_text("Never touches")
    measure = page.evaluate("""() => {
      const main = document.querySelector('.main');
      const rail = document.querySelector('.rail');
      const cards = [...document.querySelectorAll('.settings-cards > article')];
      const tops = cards.map(c => Math.round(c.getBoundingClientRect().top));
      return {
        scrollWidth: document.documentElement.scrollWidth,
        clientWidth: document.documentElement.clientWidth,
        railVisible: rail ? getComputedStyle(rail).visibility : 'visible',
        railRight: rail ? rail.getBoundingClientRect().right : 0,
        mainLeft: main ? main.getBoundingClientRect().left : 0,
        cardTops: tops,
        firstText: (document.querySelector('.settings-intro')?.textContent || '').slice(0, 80)
      };
    }""")
    assert measure["scrollWidth"] <= measure["clientWidth"] + 1, measure
    if width < 900:
        # One column: each card starts below the previous one, and the rail is a hidden drawer.
        assert measure["cardTops"] == sorted(measure["cardTops"]), measure
        assert len(set(measure["cardTops"])) == len(measure["cardTops"]), measure
        assert measure["railVisible"] == "hidden" or measure["railRight"] <= measure["mainLeft"], measure
    assert "Atlas works in" in measure["firstText"]


def test_settings_show_all_opens_exact_paths(page, cockpit, login):
    login(page)
    page.set_viewport_size({"width": 375, "height": 900})
    page.goto(cockpit.base + "/#settings")
    expect(page.locator(".content")).to_contain_text("places")
    page.get_by_role("button", name="Show all").first.click()
    expect(page.locator(".content")).to_contain_text("~/.ssh")
