"""L1 in a real browser: suspend from the cockpit, see why, a refused message, and resume with a reason."""
import pytest
from playwright.sync_api import expect

from .conftest import new_session

pytestmark = [pytest.mark.browser]


def test_suspend_banner_refused_run_and_resume(page, cockpit, login, expected_http_errors):
    expected_http_errors.add((cockpit.base + '/api/sessions/*', 423))
    cockpit.script('first answer', 'after the resume')
    login(page)
    new_session(page, 'hello')
    expect(page.get_by_text('first answer')).to_be_visible()

    page.get_by_role('button', name='Suspend Atlas', exact=True).click()
    page.get_by_label('Why? (everything Atlas is doing stops)').fill('checking something')
    page.get_by_role('button', name='Suspend now', exact=True).click()
    banner = page.locator('.suspend-banner')
    expect(banner).to_contain_text('Atlas is suspended.')
    expect(banner).to_contain_text('from the cockpit')
    expect(banner).to_contain_text('checking something')

    page.get_by_label('Message Atlas').fill('do something')
    expect(page.get_by_role('button', name='Send', exact=True)).to_be_disabled()
    expect(page.get_by_text('Atlas is suspended. Resume it to send messages.')).to_be_visible()

    page.get_by_label('Why is it safe to carry on?').fill('done checking')
    page.get_by_role('button', name='Resume Atlas', exact=True).click()
    expect(page.locator('.suspend-banner')).to_have_count(0)
    page.get_by_label('Message Atlas').fill('again')
    page.get_by_role('button', name='Send', exact=True).click()
    expect(page.get_by_text('after the resume')).to_be_visible()
