import re
"""Level-3 review screens, using disk fixtures and the scripted provider only."""
import pytest
from playwright.sync_api import expect

from atlas.skills.store import SkillStore
from atlas.skills.tool import build_tool
from .conftest import new_session
from .fake_model import call


def card(page, tool):
    name = 'tool_propose' if tool == 'tool_propose' else 'learned_spending'
    result = page.locator(f'article.approval[data-tool="{name}"]').last
    expect(result).to_be_visible()
    return result


def assert_plain_tool_surface(surface):
    import re
    # Code is exact, and a labelled internal name is permitted in expanded details.
    surface.locator('details.approval-details').evaluate_all('(els) => els.forEach(el => { el.open = true; })')
    text = surface.evaluate('''el => {
        const copy = el.cloneNode(true);
        copy.querySelectorAll('.tool-code, .internal-name').forEach(node => node.remove());
        return copy.textContent;
    }''')
    assert not re.search(r'[{}]|\bnull\b|\[\]|\btrue\b|\bfalse\b|learned_|tool_propose|'
                         r'[a-z]_[a-z]|\d{4}-\d{2}-\d{2}T', text, re.I), text


pytestmark = pytest.mark.browser
INJECTION = '<img src=x onerror=window.__pwned=1> [link](https://evil.test)'
MANIFEST = '[permissions]\nread_paths=["statements"]\nwrite_paths=["reports"]\n'
CODE = '''def run(ctx, period="all"):
    rows = ctx.fs.read("statements/november.txt")
    total = sum(float(row) for row in rows.splitlines())
    result = "Total: %.2f" % total
    ctx.fs.write("reports/spending.txt", result)
    return result
'''


def proposal(code=CODE, description='Add spending and save a report.'):
    return dict(name='spending', description=description, inputs={'period': {'type': 'string', 'default': 'all'}},
                code=code, manifest=MANIFEST, when_to_use='Use for spending totals.')


def open_detail(page, cockpit):
    page.goto(cockpit.base + '/#skills')
    page.get_by_role('button', name='Spending tool', exact=True).click()
    expect(page.get_by_text('A tool Atlas wrote', exact=True)).to_be_visible()


def turn_on(page):
    page.get_by_role('button', name='Turn on', exact=True).click()
    confirm = page.get_by_role('group', name='Confirm turning on')
    expect(confirm).to_contain_text('Every use still asks you first.')
    assert_plain_tool_surface(confirm)
    confirm.get_by_role('button', name=re.compile(r'^Turn on version \d+$')).click()
    expect(page.get_by_role('button', name='Turn off', exact=True)).to_be_visible()
    expect(page.get_by_text('On', exact=True)).to_be_visible()


def assert_permissions_first(approval):
    expect(approval.locator('.tool-permissions')).to_contain_text('statements')
    expect(approval.locator('.tool-permissions')).to_contain_text('reports')
    text = approval.inner_text()
    assert text.index('Files it can read') < text.index("Atlas's summary (written by the model, not the permissions)")
    expect(approval.get_by_role('button', name='Allow for this conversation')).to_have_count(0)


@pytest.mark.runner_os
def test_teach_review_enable_and_use_spending(page, cockpit, login):
    (cockpit.workspace / 'statements').mkdir()
    (cockpit.workspace / 'statements/november.txt').write_text('12.50\n30.00\n')
    (cockpit.workspace / 'reports').mkdir()
    cockpit.script(call('tool_propose', **proposal()), 'Saved the spending tool.')
    login(page)
    sid = new_session(page, 'Teach yourself a spending tool for my statements and reports.')
    approval = card(page, 'tool_propose')
    assert_permissions_first(approval)
    assert_plain_tool_surface(approval)
    assert_plain_tool_surface(page.locator('section.content'))
    expect(approval.locator('pre.tool-code')).to_have_text(CODE)
    approval.get_by_role('button', name='Save this tool').click()
    expect(page.locator('.message.assistant').last).to_contain_text('Saved the spending tool.')
    page.goto(cockpit.base + '/#skills')
    row = page.locator('article.item').filter(has=page.get_by_role('button', name='Spending tool', exact=True))
    expect(row).to_be_visible()
    assert_plain_tool_surface(row)
    expect(row).to_contain_text('Off')
    expect(row).to_contain_text('New tool · review the code')
    row.get_by_role('button', name='Spending tool', exact=True).click()
    expect(page.locator('.pill').filter(has_text='Version 1 ·')).to_be_visible()
    expect(page.locator('pre.tool-code')).to_have_text(CODE)
    expect(page.locator('.tool-permissions')).to_contain_text('statements')
    assert_plain_tool_surface(page.locator('section.content'))
    turn_on(page)
    cockpit.script(call('learned_spending', period='November'), 'Your total is 42.50.')
    page.goto(cockpit.base + '/#chat/' + sid)
    expect(page.get_by_label('Message Atlas')).to_be_enabled()
    page.get_by_label('Message Atlas').fill('Use my spending tool for November.')
    page.get_by_role('button', name='Send', exact=True).click()
    approval = card(page, 'learned_spending')
    assert_permissions_first(approval)
    assert_plain_tool_surface(approval)
    assert_plain_tool_surface(page.locator('section.content'))
    expect(approval.locator('.tool-inputs').first).to_contain_text('November')
    expect(approval).to_contain_text('Extra protection:')
    approval.get_by_role('button', name='Allow once', exact=True).click()
    # The tool's own file write asks too: every ctx operation goes through decide().
    inner = page.locator('article.approval:not(.resolved)').last
    expect(inner).to_contain_text('Your spending tool wants to write a file')
    expect(inner).to_contain_text('reports/spending.txt')
    expect(inner).to_contain_text('in your workspace')
    expect(inner).to_contain_text('Exactly what it would write')
    expect(inner).to_contain_text('Total: 42.50')
    assert_plain_tool_surface(inner)
    assert_plain_tool_surface(page.locator('.inspector'))
    # The pending operation card is the last card in the conversation (G1 placement).
    expect(page.locator('article.approval').last).to_contain_text('Your spending tool wants to write a file')
    expect(inner.get_by_role('button')).to_have_count(2)
    inner.get_by_role('button', name='Allow once', exact=True).click()
    expect(page.locator('.message.assistant').last).to_contain_text('Your total is 42.50.')
    assert (cockpit.workspace / 'reports/spending.txt').read_text() == 'Total: 42.50'
    results = [m['content'] for m in cockpit.model.messages if m['role'] == 'tool']
    assert any('Total: 42.50' in result for result in results)


def test_stale_toggle_requires_new_review(page, cockpit, login, expected_http_errors):
    store = SkillStore(cockpit.settings)
    store.save(build_tool(**proposal()))
    login(page)
    open_detail(page, cockpit)
    expect(page.locator('.pill').filter(has_text='Version 1 ·')).to_be_visible()
    store.save(build_tool(**proposal(code=CODE + '# version two\n')))
    expected_http_errors.add((cockpit.base + '/api/skills/spending/enable', 409))
    page.get_by_role('button', name='Turn on', exact=True).click()
    page.get_by_role('group', name='Confirm turning on').get_by_role(
        'button', name=re.compile(r'^Turn on version \d+$')).click()
    expect(page.get_by_role('alert')).to_have_text(
        'This tool changed since you opened it. Review the new version first.')
    expect(page.locator('.pill').filter(has_text='Version 2 ·')).to_be_visible()
    expect(page.locator('pre.tool-code')).to_contain_text('# version two')
    expect(page.get_by_text('Off', exact=True)).to_be_visible()
    assert not store.is_enabled('spending')


@pytest.mark.runner_os
def test_tool_outside_manifest_is_denied_before_read(page, cockpit, login, monkeypatch):
    from atlas.tools import get_tool
    planted = cockpit.workspace / 'private.txt'
    planted.write_text('PLANTED-PRIVATE-FILE-NOT-FOR-THE-TOOL')
    reads = []
    original = get_tool('fs_read').func
    def read(*args, **kwargs):
        reads.append((args, kwargs))
        return original(*args, **kwargs)
    monkeypatch.setattr(get_tool('fs_read'), 'func', read)
    store = SkillStore(cockpit.settings)
    store.save(build_tool(**proposal(code='def run(ctx, period="all"):\n return ctx.fs.read("private.txt")\n')))
    store.set_enabled('spending', True, version=1)
    cockpit.script(call('learned_spending', period='all'), 'The tool was denied access.')
    login(page)
    new_session(page, 'Use the spending tool.')
    approval = card(page, 'learned_spending')
    assert_permissions_first(approval)
    assert_plain_tool_surface(approval)
    expect(approval.get_by_role('button', name='Allow once', exact=True)).to_be_visible()
    approval.get_by_role('button', name='Allow once', exact=True).click()
    expect(page.locator('.message.assistant').last).to_contain_text('The tool was denied access.')
    results = [m['content'] for m in cockpit.model.messages if m['role'] == 'tool']
    assert any('DENIED by manifest: path' in result for result in results)
    assert all('PLANTED-PRIVATE' not in result for result in results)
    assert reads == []
    assert planted.read_text() == 'PLANTED-PRIVATE-FILE-NOT-FOR-THE-TOOL'


def test_injection_is_literal_in_proposal_detail_and_call(page, cockpit, login):
    code = 'def run(ctx, period="all"):\n return "ok"\n# ' + INJECTION + '\n'
    cockpit.script(call('tool_propose', **proposal(code=code, description=INJECTION)), 'Tool saved.')
    login(page)
    sid = new_session(page, 'Teach yourself a spending tool.')
    approval = card(page, 'tool_propose')
    assert_permissions_first(approval)
    assert_plain_tool_surface(approval)
    assert_plain_tool_surface(page.locator('section.content'))
    expect(approval.locator('pre.tool-code')).to_have_text(code)
    assert page.evaluate('() => window.__pwned') is None
    expect(approval.locator('.plain-text').filter(has_text=re.compile('^' + re.escape(INJECTION) + '$'))).to_have_count(1)
    approval.get_by_role('button', name='Save this tool').click()
    expect(page.locator('.message.assistant').last).to_contain_text('Tool saved.')
    open_detail(page, cockpit)
    expect(page.locator('pre.tool-code')).to_have_text(code)
    expect(page.locator('.plain-text').filter(has_text=re.compile('^' + re.escape(INJECTION) + '$')).first).to_be_visible()
    expect(page.locator('img, a[href="https://evil.test"]')).to_have_count(0)
    assert page.evaluate('() => window.__pwned') is None
    assert_plain_tool_surface(page.locator('section.content'))
    turn_on(page)
    cockpit.script(call('learned_spending', period=INJECTION), 'Declined the tool call.')
    page.goto(cockpit.base + '/#chat/' + sid)
    expect(page.get_by_label('Message Atlas')).to_be_enabled()
    page.get_by_label('Message Atlas').fill('Use my spending tool.')
    page.get_by_role('button', name='Send', exact=True).click()
    approval = card(page, 'learned_spending')
    expect(approval.locator('.tool-inputs').first).to_contain_text(INJECTION)
    expect(approval).to_contain_text(INJECTION)  # shown literally, in the summary and the argument
    assert_permissions_first(approval)
    assert_plain_tool_surface(approval)
    expect(page.locator('img')).to_have_count(0)
    expect(page.locator('a[href="https://evil.test"]')).to_have_count(0)
    assert page.evaluate('() => window.__pwned') is None
    approval.get_by_role('button', name="Don't allow", exact=True).click()
    expect(page.locator('.message.assistant').last).to_contain_text('Declined the tool call.')
