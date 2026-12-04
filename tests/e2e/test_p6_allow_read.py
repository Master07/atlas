"""Phase 6: Allow reading only and Never suggest this stay on the page at phone width."""
import pytest
from playwright.sync_api import expect

from atlas.memory_maintenance import propose_unattended
from .conftest import new_session
from .fake_model import call

pytestmark = pytest.mark.browser


def _fits(page, name: str) -> None:
    expect(page.locator(".rail")).to_be_hidden()
    button = page.get_by_role("button", name=name)
    expect(button).to_be_visible()
    box = button.bounding_box()
    assert isinstance(box, dict), box
    assert box["x"] >= 0 and box["x"] + box["width"] <= 375, box


def test_allow_reading_only_fits_when_a_site_card_is_waiting(page, cockpit, login):
    login(page)
    cockpit.script(call("browser_allow_site", site="example.test", level="act"), "Noted the site.")
    new_session(page, "Use example.test")
    page.set_viewport_size({"width": 375, "height": 900})
    _fits(page, "Allow reading only")


def test_never_suggest_this_fits_on_a_pending_memory_card(page, cockpit, login):
    login(page)
    propose_unattended(cockpit.settings, "# MEMORY.md\n\n- likes tea\n")
    page.set_viewport_size({"width": 375, "height": 900})
    # Reload after the suggestion exists. The sign-in page may still be finishing
    # its first read of the waiting list, and that empty reply must not win.
    page.goto(cockpit.base + "/#approvals/memory")
    page.reload()
    _fits(page, "Never suggest this")
