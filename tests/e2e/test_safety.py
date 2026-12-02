import re

import pytest
from playwright.sync_api import expect

from .conftest import new_session
from .fake_model import call

pytestmark = pytest.mark.browser


@pytest.mark.parametrize('screen', ['chat', 'approvals', 'history', 'skills', 'schedules',
                                     'memory', 'audit', 'settings'])
def test_every_screen_dom_safety(page, cockpit, login, screen):
    cockpit.script('[External reference](https://example.invalid/reference)')
    login(page)
    sid = new_session(page, 'External link sample')
    expect(page.locator('.message.assistant a')).to_be_visible()
    page.goto(cockpit.base + ('/#chat/' + sid if screen == 'chat' else '/#' + screen))
    titles = {
        'chat': 'External link sample',
        'approvals': 'Waiting for you',
        'history': 'Past conversations',
        'skills': 'Skills and tools',
        'schedules': 'Scheduled jobs',
        'memory': 'Memory',
        'audit': 'Activity and spending',
        'settings': 'Settings',
    }
    title = titles[screen]
    expect(page.get_by_role('heading', name=title, exact=True)).to_be_visible()
    # No Preact style props currently exist: the exception list is deliberately empty.
    assert page.locator('script:not([src]), [style], style').count() == 0
    links = page.locator('a[href]').evaluate_all(r"""nodes => nodes
      .filter(a => /^https?:/.test(a.href) && new URL(a.href).origin !== location.origin)
      .map(a => ({href: a.href, rel: a.rel.split(/\s+/)}))""")
    if screen == 'chat':
        assert links, 'External-link check must exercise an actual rendered link'
    for link in links:
        assert {'noopener', 'noreferrer'} <= set(link['rel']), link


def test_message_and_tool_output_injection(page, cockpit, login):
    payload = ('<img src=x onerror=window.__pwned=1>\n\n'
               '<script>window.__pwned=1</script>\n\n'
               '[x](javascript:window.__pwned=1)')
    (cockpit.workspace / 'injection.txt').write_text(payload)
    cockpit.script(call('fs_read', path='injection.txt'), payload)
    login(page)
    new_session(page, 'Render hostile text')
    message = page.locator('.message.assistant').last
    expect(message).to_contain_text(payload.split('\n\n')[0])
    expect(message).to_contain_text('[x](javascript:window.__pwned=1)')
    # Click the rendered malicious link text, even though it must not be an anchor.
    message.get_by_text('[x](javascript:window.__pwned=1)', exact=True).click()
    tools = page.locator('details.tool')
    expect(tools.first).to_be_visible()
    for tool in tools.all():
        if not tool.evaluate('(element) => element.open'):
            tool.locator(':scope > summary').click()
    expect(tools.first).to_contain_text('<script>window.__pwned=1</script>')
    assert page.evaluate('window.__pwned === undefined')
    assert page.locator('.content img, .content script, a[href^="javascript:"]').count() == 0


@pytest.mark.parametrize('hash_value', ['<script>window.__pwned=1</script>', 'nonsense'])
def test_unknown_hash_is_fixed_text(page, cockpit, login, hash_value):
    login(page)
    page.goto(cockpit.base + '/#' + hash_value)
    expect(page.get_by_role('heading', name='Screen not found', exact=True)).to_be_visible()
    expect(page.locator('.content')).to_have_text('Screen not found. Choose a screen in the menu.')
    assert hash_value not in page.content()
    assert page.evaluate('window.__pwned === undefined')
