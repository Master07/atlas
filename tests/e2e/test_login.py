import re

import pytest
from playwright.sync_api import TimeoutError as PlaywrightTimeoutError, expect

from .conftest import new_session

pytestmark = pytest.mark.browser


def assert_private(page, cockpit):
    assert cockpit.token not in page.url
    assert cockpit.token not in page.content()
    assert page.evaluate('Object.keys(localStorage)') == []
    assert page.evaluate('Object.keys(sessionStorage)') == []


def test_login_fragment_and_storage(page, cockpit, login):
    login(page)
    assert '#' not in page.url
    assert_private(page, cockpit)


def test_pasted_token_and_history(page, cockpit, login):
    login(page)
    page.goto(cockpit.base + '/#history')
    expect(page.get_by_role('heading', name='Past conversations', exact=True)).to_be_visible()
    page.goto(cockpit.base + '/#token=' + cockpit.token)
    expect(page.get_by_role('navigation', name='Main')).to_be_visible()
    expect(page).not_to_have_url(re.compile('token='))
    assert_private(page, cockpit)
    # Walk every entry reachable in this tab; inspect actual href after each popstate.
    length = page.evaluate('history.length')
    for _ in range(length - 1):
        previous = page.evaluate('location.href')
        if previous == 'about:blank':
            break
        page.go_back()
        expect(page).not_to_have_url(re.compile('token='))
        assert cockpit.token not in page.evaluate('location.href')
        assert cockpit.token not in page.content()


@pytest.mark.parametrize('method', ['fragment', 'form'])
def test_wrong_token(page, cockpit, method, expected_http_errors):
    expected_http_errors.update((cockpit.base + path, 401) for path in
                                ('/api/login', '/api/sessions', '/api/approvals',
                                 '/api/health', '/api/policy', '/api/events', '/api/browser/state',
                                 '/api/lifecycle', '/api/tasks', '/api/voice'))
    page.goto(cockpit.base + ('/#token=wrong-e2e' if method == 'fragment' else '/'))
    expect(page.get_by_label('Login token')).to_be_visible()
    if method == 'form':
        page.get_by_label('Login token').fill('wrong-e2e')
        page.get_by_role('button', name='Log in', exact=True).click()
    expect(page.get_by_role('alert')).to_have_text(
        "That login link didn't work. Paste the token from your latest login URL.")
    assert 'token=' not in page.url
    expect(page.get_by_role('navigation', name='Main')).to_have_count(0)


def test_logout_clears_data_during_relogin(page, cockpit, login):
    cockpit.script('private prior reply')
    login(page)
    new_session(page, 'private prior title')
    expect(page.locator('.message.assistant')).to_contain_text('private prior reply')
    page.get_by_role('button', name='Sign out of this browser', exact=True).click()
    expect(page.get_by_label('Login token')).to_be_visible()
    assert 'private prior' not in page.content()
    held = []
    session_routes = re.compile(r'/api/sessions(?:/[^?]*)?(?:\?.*)?$')
    page.route(session_routes, lambda route: held.append(route))
    page.get_by_label('Login token').fill(cockpit.token)
    with page.expect_request(cockpit.base + '/api/sessions'):
        page.get_by_role('button', name='Log in', exact=True).click()
    expect(page.get_by_role('navigation', name='Main')).to_be_visible()
    assert 'private prior' not in page.content()
    for route in held:
        route.fulfill(json={'sessions': [], 'messages': [], 'running': False})
    page.unroute(session_routes)


def test_rotated_token_clears_session(page, cockpit, login, expected_http_errors):
    # After the rotation every API call the page makes (the new session, and the background
    # refreshes of approvals, health and the stream) answers 401, in whatever order they run.
    expected_http_errors.add((cockpit.base + '/api/*', 401))
    cockpit.script('private revoked reply')
    login(page)
    new_session(page, 'private revoked title')
    expect(page.locator('.message.assistant')).to_contain_text('private revoked reply')
    cockpit.app.state.auth.rotate()
    # Any request after the rotation gets 401, and the first one sends the page to the login
    # screen. A background refresh may win that race before the click, so the button can
    # already be gone: both orders are correct, and both must end on the login screen.
    new_session_button = page.get_by_role('button', name='New conversation', exact=True)
    try:
        new_session_button.click(timeout=2000)
    except PlaywrightTimeoutError:
        pass  # already on the login screen
    expect(page.get_by_label('Login token')).to_be_visible()
    assert 'private revoked' not in page.content()
