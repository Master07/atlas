"""Phase 6: Allow reading only stays on the page at phone width."""
import pytest

pytestmark = pytest.mark.browser


def test_allow_reading_only_fits_when_a_site_card_is_waiting(page, cockpit, login):
    login(page)
    page.set_viewport_size({"width": 375, "height": 900})
    page.goto(cockpit.base + "/")
    button = page.get_by_role("button", name="Allow reading only")
    if button.count() == 0:
        pytest.skip("no site card is waiting in this run")
    box = button.bounding_box()
    assert box is not None and box.x >= 0 and box.x + box.width <= 375
