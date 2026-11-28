import re
from threading import Event

import pytest
from playwright.sync_api import expect

from .conftest import new_session
from .fake_model import call

pytestmark = pytest.mark.browser


def write_script(cockpit, path='notes/e2e.md', reply='Write finished'):
    cockpit.script(call('fs_write', path=path, content='private-e2e-file-content'), reply)


def card(page, tool='fs_write'):
    result = page.get_by_role('article', name='Approval for ' + tool, exact=True)
    expect(result).to_be_visible()
    return result


def test_live_write_workspace_title_and_audit(page, cockpit, login):
    page.clock.install()
    responses = []
    page.on('response', lambda r: responses.append(r.status) if '/api/events' in r.url else None)
    write_script(cockpit)
    login(page)
    # No approval snapshot polling may rescue a broken event stream.
    page.route('**/api/approvals', lambda r: r.fulfill(json={'live': [], 'jobs': [], 'memory': []}))
    new_session(page, 'Write my e2e note')
    approval = card(page)
    assert 200 in responses, f'EventSource statuses: {responses}'
    # The full resolved path and the content are shown as labelled lines (plain-English rule), in full.
    expect(approval.locator('.tool-inputs').first).to_contain_text(str(cockpit.workspace / 'notes/e2e.md'))
    expect(approval.locator('.tool-inputs').first).to_contain_text('private-e2e-file-content')
    expect(approval.locator('.countdown')).to_be_visible()
    expect(approval.get_by_role(
        'button', name='Allow for this conversation', exact=True
    )).to_be_visible()
    expect(page.locator('.sidebar .recent').filter(has_text='Write my e2e note')).to_be_visible()
    expect(page.get_by_label('Ask Atlas')).to_be_disabled()
    approval.get_by_role('button', name='Allow this time', exact=True).click()
    expect(approval).to_contain_text('Allowed this time')
    expect(page.locator('.message.assistant').last).to_contain_text('Write finished')
    assert approval.evaluate("""el => Boolean(el.compareDocumentPosition(
      [...document.querySelectorAll('.message.assistant')].at(-1)) & Node.DOCUMENT_POSITION_FOLLOWING)""")
    # Once decided, the card drops its countdown and "needs your OK" label, and they stay gone.
    expect(approval.locator('.countdown')).to_have_count(0)
    expect(approval.locator('.approval-kicker')).to_have_count(0)
    page.clock.fast_forward(3000)
    expect(approval.locator('.countdown')).to_have_count(0)
    expect(approval).to_contain_text('Allowed this time')
    assert (cockpit.workspace / 'notes/e2e.md').read_text() == 'private-e2e-file-content'
    assert list(cockpit.repo.iterdir()) == []
    page.goto(cockpit.base + '/#audit')
    expect(page.locator('tbody')).to_contain_text('fs_write')
    page.get_by_label('Tool', exact=True).fill('fs_write')
    page.get_by_role('button', name='Apply filters', exact=True).click()
    expect(page.locator('tbody tr')).to_have_count(1)
    assert 'private-e2e-file-content' not in page.content()
    page.get_by_label('Tool', exact=True).fill('fs_read')
    page.get_by_role('button', name='Apply filters', exact=True).click()
    expect(page.locator('tbody tr')).to_have_count(0)


def test_deny_does_not_write(page, cockpit, login):
    write_script(cockpit, reply='The write was denied')
    login(page)
    new_session(page, 'Deny this write')
    approval = card(page)
    approval.get_by_role('button', name="Don't allow", exact=True).click()
    expect(approval).to_contain_text('Not allowed')
    expect(page.locator('.message.assistant').last).to_contain_text('The write was denied')
    assert any('declined' in str(m.get('content', '')).lower() for m in cockpit.model.messages
               if m['role'] == 'tool')
    assert not (cockpit.workspace / 'notes/e2e.md').exists()


@pytest.mark.parametrize('shortcut', ['Control+Enter', 'Meta+Enter', 'Escape'])
def test_approval_keyboard(page, cockpit, login, shortcut):
    write_script(cockpit)
    login(page)
    new_session(page, 'Keyboard write')
    approval = card(page)
    approval.focus()
    approval.press(shortcut)
    expect(approval).to_contain_text(
        'Not allowed' if shortcut == 'Escape' else 'Allowed this time'
    )
    expect(page.get_by_label('Ask Atlas')).to_be_enabled()
    assert (cockpit.workspace / 'notes/e2e.md').exists() == (shortcut != 'Escape')


def test_escape_only_focused_pending_card(page, cockpit, login):
    cockpit.script(call('fs_write', path='first.md', content='first'),
                   call('fs_write', path='second.md', content='second'),
                   'First resolution', 'Second resolution')
    login(page)
    new_session(page, 'First pending')
    card(page)
    new_session(page, 'Second pending')
    card(page)
    page.goto(cockpit.base + '/#approvals')
    cards = page.get_by_role('article', name='Approval for fs_write', exact=True)
    expect(cards).to_have_count(2)
    first = cards.filter(has_text='first.md')
    second = cards.filter(has_text='second.md')
    first.focus()
    first.press('Escape')
    expect(first).to_contain_text('Not allowed')
    expect(second.get_by_role('button', name='Allow this time', exact=True)).to_be_enabled()
    assert len(cockpit.app.state.broker.list_pending()) == 1
    second.get_by_role('button', name="Don't allow", exact=True).click()


def test_shell_has_no_session_grant(page, cockpit, login):
    cockpit.script(call('shell_run', command='echo e2e'), 'Shell denied')
    login(page)
    new_session(page, 'Review shell')
    approval = card(page, 'shell_run')
    expect(approval.get_by_role('button', name='Allow for this conversation')).to_have_count(0)
    approval.get_by_role('button', name="Don't allow", exact=True).click()


def test_tainted_query_and_no_false_safety(page, cockpit, login):
    marker = 'E2Eborrowed1234567890'
    (cockpit.workspace / 'source.txt').write_text(marker)
    cockpit.script(call('fs_read', path='source.txt'),
                   call('web_fetch', url='https://example.invalid/?q=' + marker),
                   call('web_fetch', url='https://example.invalid/?q=hello'), 'Both fetches denied')
    login(page)
    new_session(page, 'Inspect borrowed query')
    approval = card(page, 'web_fetch')
    expect(approval).to_contain_text('Part of this came from a file or tool result, not from you')
    expect(approval.locator('table mark')).to_have_text(marker)
    approval.get_by_role('button', name="Don't allow", exact=True).click()
    pending = page.locator('.approval:not(.resolved)')
    expect(pending).to_have_count(1)
    expect(pending.locator('.warning')).to_have_count(0)
    expect(pending).not_to_contain_text(re.compile(r'\b(safe|verified)\b', re.I))
    pending.get_by_role('button', name="Don't allow", exact=True).click()


def test_busy_conflict_and_disabled_composer(page, cockpit, login, expected_http_errors):
    gate = Event()
    cockpit.script(gate, 'Unblocked')
    page.route('**/api/events', lambda r: r.fulfill(content_type='text/event-stream', body=': held\n\n'))
    login(page)
    sid = new_session(page)
    expected_http_errors.add((cockpit.base + f'/api/sessions/{sid}/run', 409))
    # Keep the page's view of this session "idle" so the composer stays enabled no matter when
    # the page re-reads the session; otherwise it may correctly disable the composer before the
    # click and the 409 path is never exercised.
    page.route(f'**/api/sessions/{sid}', lambda r: r.fulfill(
        json={'id': sid, 'messages': [], 'running': False}) if r.request.method == 'GET' else r.continue_())
    # Reserve a real run outside the UI so the page's send meets a real 409 from the server.
    response = page.request.post(cockpit.base + f'/api/sessions/{sid}/run',
                                 data={'text': 'Held run'}, headers={'Origin': cockpit.base})
    assert response.status == 202
    page.get_by_label('Ask Atlas').fill('Second send')
    page.get_by_role('button', name='Send', exact=True).click()
    expect(page.get_by_role('alert')).to_contain_text('This session is busy')
    gate.set()


def test_running_session_disables_composer(page, cockpit, login):
    gate = Event()
    cockpit.script(gate, 'Unblocked')
    login(page)
    sid = new_session(page)
    response = page.request.post(cockpit.base + f'/api/sessions/{sid}/run',
                                 data={'text': 'Held run'}, headers={'Origin': cockpit.base})
    assert response.status == 202
    page.goto(cockpit.base + f'/#chat/{sid}')
    page.reload()
    expect(page.get_by_role('button', name='Send', exact=True)).to_be_disabled()
    gate.set()


def test_bare_host_approval_shows_final_url(page, cockpit, login, monkeypatch):
    from atlas.tools import get_tool
    seen = []
    # web_fetch asks for every address (Atlas's own browser doesn't ask on a site you allowed, P4e).
    monkeypatch.setattr(get_tool('web_fetch'), 'func',
                        lambda url: (seen.append(url) or 'Stubbed page'))
    cockpit.script(call('web_fetch', url='www.example.com'), 'Opened the stubbed page')
    login(page)
    new_session(page, 'Open www.example.com')
    approval = card(page, 'web_fetch')
    expect(approval.locator('.tool-inputs').first).to_contain_text('https://www.example.com')
    approval.get_by_role('button', name='Allow this time', exact=True).click()
    expect(page.locator('.message.assistant').last).to_contain_text('Opened the stubbed page')
    assert seen == ['https://www.example.com']


def test_model_error_appears_in_chat(page, cockpit, login):
    from atlas.providers.errors import ModelError

    cockpit.script(ModelError(
        'auth',
        "The model provider rejected the request: the API key is missing or invalid. "
        "Check your API key with `atlas secrets set OPENAI_API_KEY`.",
    ))
    login(page)
    new_session(page, 'Say hi')
    error = page.get_by_role('alert').filter(has_text='API key')
    expect(error).to_be_visible()
    expect(error).to_contain_text('Check your API key with')
    expect(page.get_by_label('Ask Atlas')).to_be_enabled()


def test_decided_approval_stays_before_reply(page, cockpit, login):
    write_script(cockpit, reply='Reply after approval')
    login(page)
    new_session(page, 'Keep the card by its tool')
    approval = card(page)
    approval.get_by_role('button', name='Allow this time', exact=True).click()
    expect(approval).to_contain_text('Allowed this time')
    expect(page.locator('.message.assistant').last).to_contain_text('Reply after approval')
    assert approval.evaluate("""el => Boolean(el.compareDocumentPosition(
      [...document.querySelectorAll('.message.assistant')].at(-1)) & Node.DOCUMENT_POSITION_FOLLOWING)""")
