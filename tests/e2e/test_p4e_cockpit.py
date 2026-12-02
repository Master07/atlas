"""P4e E4 in a real browser: the browser card with its screenshot, the banner, and the sites list."""
import re

import pytest
from playwright.sync_api import expect

from atlas.browser import engine as engine_module
from atlas.browser.sites import ACT, SiteGrants

from .conftest import new_session
from .fake_model import call
from .p4e_site import FakeSites

pytestmark = pytest.mark.browser


@pytest.fixture(scope="module")
def sites():
    fake = FakeSites()
    yield fake
    fake.close()


@pytest.fixture
def atlas_browser(cockpit, sites):
    # Atlas's own browser runs hidden in tests and reaches the fake sites only.
    cockpit.settings.browser.headless = True
    cockpit.settings.browser.launch_args = ["--host-resolver-rules=MAP *.test 127.0.0.1"]
    SiteGrants(cockpit.state_dir).grant("supplier.test", ACT)
    sites.clicks.clear()
    yield
    engine_module.close_all()


def mark_as_read(messages):
    page = next(m["content"] for m in reversed(messages) if m.get("role") == "tool")
    ref = re.search(r'button "Mark as read" \[ref=(e\d+)\]', page).group(1)
    return call("browser_click", ref=ref)


def test_the_card_shows_the_outlined_page_and_the_click_happens(page, cockpit, login, sites, atlas_browser):
    cockpit.script(call("browser_open", url=sites.url("supplier.test", "/bill")), mark_as_read, "Marked as read.")
    login(page)
    new_session(page, "Mark my supplier bill as read")
    card = page.locator('article.approval[data-tool="browser_click"]')
    expect(card).to_be_visible(timeout=20_000)
    expect(card).to_contain_text("Atlas wants to click on supplier.test")
    expect(card).to_contain_text('What it will click: the button "Mark as read"')
    expect(card).to_contain_text("This sends a form.")
    expect(card).to_contain_text("/bill")
    shot = card.locator("img.browser-shot")
    expect(shot).to_be_visible()
    page.wait_for_function("img => img.complete && img.naturalWidth > 100", arg=shot.element_handle())
    expect(card.get_by_role("button", name="Allow for this conversation")).to_have_count(0)
    card.get_by_role("button", name="Allow once", exact=True).click()
    expect(page.locator(".message.assistant").last).to_contain_text("Marked as read.", timeout=20_000)
    assert sites.clicks == ["POST /mark-read "]


def test_the_banner_lets_you_take_over_and_hand_back(page, cockpit, login, sites, atlas_browser):
    cockpit.script(call("browser_open", url=sites.url("supplier.test", "/bill")), "Opened your bill.")
    login(page)
    new_session(page, "Open my bill")
    expect(page.locator(".message.assistant").last).to_contain_text("Opened your bill.", timeout=20_000)
    banner = page.locator(".browser-banner")
    expect(banner).to_contain_text("Atlas's browser is open", timeout=10_000)
    expect(banner).to_contain_text("supplier.test")
    banner.get_by_role("button", name="Take over").click()
    expect(banner).to_contain_text("You're using Atlas's browser. Atlas waits until you hand it back.")
    assert engine_module.existing_engine(cockpit.settings).taken_over
    banner.get_by_role("button", name="Hand back").click()
    expect(banner).to_contain_text("Atlas's browser is open")
    assert not engine_module.existing_engine(cockpit.settings).taken_over
    banner.get_by_role("button", name="Close").click()
    expect(banner).to_have_count(0)


def test_settings_lists_the_sites_and_removes_one(page, cockpit, login, atlas_browser):
    SiteGrants(cockpit.state_dir).grant("lovable.dev", "read")
    login(page)
    page.goto(cockpit.base + "/#settings")
    section = page.locator("article.card", has_text="Sites Atlas's browser may use")
    expect(section).to_contain_text("lovable.dev · Read")
    expect(section).to_contain_text("supplier.test · Read and act")
    section.get_by_role("button", name="Remove lovable.dev").click()
    section.get_by_role("group", name="Confirm removing lovable.dev").get_by_role("button").last.click()
    expect(section).not_to_contain_text("lovable.dev")
    assert SiteGrants(cockpit.state_dir).all() == {"supplier.test": "act"}
