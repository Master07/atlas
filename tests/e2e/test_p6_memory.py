"""Phase 6: Never suggest this stays on the page at phone width."""
import pytest

pytestmark = pytest.mark.browser


def test_never_suggest_fits_at_phone_width(page, cockpit, login):
    login(page)
    page.set_viewport_size({"width": 375, "height": 900})
    page.goto(cockpit.base + "/#memory")
    heading = page.get_by_role("heading", name="Never suggest these")
    heading.wait_for()
    box = heading.bounding_box()
    assert box is not None and box["x"] >= 0 and box["x"] + box["width"] <= 375
