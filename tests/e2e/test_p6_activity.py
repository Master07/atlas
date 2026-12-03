"""Phase 6: the activity export button at phone width, on the computer."""
import pytest

pytestmark = pytest.mark.browser


def test_export_button_is_on_the_computer_at_phone_width(page, cockpit, login):
    login(page)
    page.set_viewport_size({"width": 375, "height": 900})
    page.goto(cockpit.base + "/#audit")
    page.get_by_role("button", name="Export").wait_for()
