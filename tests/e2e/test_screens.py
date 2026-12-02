import re
from threading import Event
from unittest.mock import Mock

import pytest
from playwright.sync_api import expect

from atlas import job_approvals, memory_maintenance
from atlas.skills.model import Skill, SkillStep
from atlas.skills.store import SkillStore
from atlas.tools import get_tool
from .conftest import new_session
from .test_chat import card, write_script

pytestmark = pytest.mark.browser


@pytest.mark.parametrize('tamper', [False, True])
def test_approval_queues_memory_integrity(page, cockpit, login, tamper, expected_http_errors):
    settings = cockpit.settings
    settings.memory_file.write_text('Original memory\n')
    job_approvals.request(settings, 'fs_write', {'path': 'job.md'}, 'Job approval', 60)
    proposal_id = memory_maintenance.propose_unattended(settings, 'Updated memory\n')
    if tamper:
        expected_http_errors.add((cockpit.base + '/api/approvals/' + proposal_id, 409))
        memory_maintenance.proposal_path(settings).write_text('Tampered memory\n')
    write_script(cockpit)
    login(page)
    new_session(page, 'Live queue request')
    card(page)
    page.goto(cockpit.base + '/#approvals')
    for name in ('Conversations', 'Scheduled jobs', 'Memory'):
        expect(page.get_by_role('tab', name=re.compile(name + r'\s+1'))).to_be_visible()
    page.get_by_role('tab', name=re.compile('Scheduled jobs')).click()
    expect(page.get_by_role('tabpanel')).to_contain_text('Job approval')
    page.get_by_role('tab', name=re.compile('Memory')).click()
    panel = page.get_by_role('tabpanel')
    expect(panel).to_contain_text('Updated memory')
    with page.expect_response(lambda r: '/api/approvals/' in r.url and r.request.method == 'POST') as response:
        panel.get_by_role('button', name='Save change', exact=True).click()
    if tamper:
        assert response.value.status == 409
        expect(panel.get_by_role('alert')).to_contain_text(re.compile('changed|tamper|hash', re.I))
        assert settings.memory_file.read_text() == 'Original memory\n'
    else:
        assert response.value.status == 200
        expect(panel).to_contain_text('Allowed once')
        assert settings.memory_file.read_text() == 'Updated memory\n'


def test_history_open_delete_and_busy_guard(page, cockpit, login, expected_http_errors):
    cockpit.script('History reply')
    login(page)
    sid = new_session(page, 'History saved title')
    expect(page.locator('.message.assistant')).to_contain_text('History reply')
    page.goto(cockpit.base + '/#history')
    row = page.locator('article.item').filter(has_text='History saved title')
    row.get_by_role('link', name='Open').click()
    expect(page).to_have_url(cockpit.base + '/#chat/' + sid)
    expect(page.locator('.message.assistant')).to_contain_text('History reply')
    expected_http_errors.add((cockpit.base + '/api/sessions/' + sid, 409))
    gate = Event()
    cockpit.script(gate, 'Done holding')
    page.get_by_label('Message Atlas').fill('Hold history run')
    page.get_by_role('button', name='Send', exact=True).click()
    expect(page.get_by_label('Message Atlas')).to_be_disabled()
    page.goto(cockpit.base + '/#history')
    row = page.locator('article.item').filter(has_text='History saved title')
    row.get_by_role('button', name='Delete', exact=True).click()
    row.get_by_role('group', name='Confirm deletion').get_by_role('button', name='Delete', exact=True).click()
    expect(page.get_by_role('alert')).to_contain_text('while Atlas is working in it')
    gate.set()
    # Wait for actual runner completion via its HTTP snapshot before deleting.
    page.goto(cockpit.base + '/#chat/' + sid)
    expect(page.get_by_label('Message Atlas')).to_be_enabled()
    page.goto(cockpit.base + '/#history')
    row = page.locator('article.item').filter(has_text='History saved title')
    row.get_by_role('button', name='Delete', exact=True).click()
    row.get_by_role('group', name='Confirm deletion').get_by_role('button', name='Delete', exact=True).click()
    expect(row).to_have_count(0)
    assert page.request.get(cockpit.base + '/api/sessions/' + sid).status == 404


def test_skills_toggle_detail_dry_run_and_teach(page, cockpit, login, monkeypatch):
    store = SkillStore(cockpit.settings)
    store.save(Skill(name='e2e-notes', description='E2E notes skill', body='Skill body from SKILL.md',
                     allowed_tools=['fs_read', 'fs_write'],
                     steps=[SkillStep('fs_read', {'path': 'input.txt'}),
                            SkillStep('fs_write', {'path': 'output.txt', 'content': 'should not run'})]))
    spies = []
    for name in ('fs_read', 'fs_write'):
        spy = Mock(side_effect=AssertionError('Dry run invoked a tool'))
        monkeypatch.setattr(get_tool(name), 'func', spy)
        spies.append(spy)
    login(page)
    page.goto(cockpit.base + '/#skills')
    expect(page.get_by_text('E2E notes skill', exact=True)).to_be_visible()
    page.get_by_role('button', name='e2e-notes', exact=True).click()
    expect(page.get_by_text('Skill body from SKILL.md', exact=True)).to_be_visible()
    expect(page.locator('pre.skill-frontmatter')).to_contain_text('name: e2e-notes')
    page.get_by_role('button', name='Turn off', exact=True).click()
    expect(page.get_by_role('button', name='Turn on', exact=True)).to_be_visible()
    assert not store.is_enabled('e2e-notes')
    page.get_by_role('button', name='Turn on', exact=True).click()
    expect(page.get_by_role('button', name='Turn off', exact=True)).to_be_visible()
    assert store.is_enabled('e2e-notes')
    page.get_by_role('button', name='Dry run', exact=True).click()
    expect(page.get_by_role('heading', name='Dry run: nothing was executed')).to_be_visible()
    for index, tool, verdict in [(1, 'Reading a file', 'would run by itself'),
                                 (2, 'Saving a file', 'would need your OK')]:
        step = page.locator('article.item').filter(has_text=f'Step {index} · {tool}')
        expect(step.locator('.pill')).to_have_text(verdict)
    for spy in spies:
        spy.assert_not_called()
    assert not (cockpit.workspace / 'output.txt').exists()
    page.locator('main').get_by_role(
        'button', name='Teach Atlas a skill', exact=True
    ).click()
    expect(page.get_by_label('Message Atlas')).to_have_value('Teach me a skill: ')
    expect(page).to_have_url(re.compile(r'#chat/[a-f0-9]{12}$'))


@pytest.mark.parametrize('text', ['[' * 200_000, '[*`_' * 50_000], ids=['brackets', 'mixed'])
def test_memory_markdown_render_under_two_seconds(page, cockpit, login, text):
    cockpit.settings.memory_file.write_text(text)
    login(page)
    # Time from navigation through the real API fetch to the rendered punctuation.
    # One evaluate that resolves when the render is done. Not wait_for_function with a string:
    # that evaluates the string with eval inside the page, which the cockpit's CSP rightly blocks.
    elapsed = page.evaluate("""() => new Promise((resolve, reject) => {
      const start = performance.now();
      const done = () => {
        const content = document.querySelector('.content');
        if (content?.textContent.includes('Memory file · 200000 bytes') &&
            content.querySelector('.memory-file')?.textContent.includes('[')) {
          observer.disconnect();
          clearTimeout(timer);
          resolve(performance.now() - start);
        }
      };
      const observer = new MutationObserver(done);
      const timer = setTimeout(() => {
        observer.disconnect();
        reject(new Error('not rendered within 2000 ms'));
      }, 2000);
      observer.observe(document.body, {subtree: true, childList: true, characterData: true});
      location.hash = 'memory';
    })""")
    assert elapsed < 2000, f'Markdown render took {elapsed:.0f} ms'
    rendered = page.locator('.content .memory-file').inner_text()
    if text == '[' * 200_000:
        assert rendered == text
    else:
        assert len(rendered) >= 100_000


def test_settings_sources_roots_and_config_path(page, cockpit, login):
    login(page)
    page.goto(cockpit.base + '/#settings')
    content = page.locator('.content')
    expect(content).to_contain_text(str(cockpit.workspace))
    expect(content).to_contain_text('OpenAI key')
    expect(content).to_contain_text('env')
    expect(content).to_contain_text('config.toml')
    expect(content).not_to_contain_text(str(cockpit.repo))
    assert 'sk-e2e-planted-never-render-this' not in page.content()


def test_recent_session_titles_keep_line_height(page, cockpit, login):
    page.set_viewport_size({'width': 1280, 'height': 800})
    sessions = [{'id': str(i), 'title': f'Recent session {i}', 'updated': i, 'message_count': 0}
                for i in range(12)]
    page.route('**/api/sessions', lambda r: r.fulfill(json={'sessions': sessions}))
    login(page)
    page.goto(page.url.split('#')[0] + '#history')
    links = page.locator('#main article.item')
    expect(links).to_have_count(12)
    sizes = links.evaluate_all("""links => links.map(link => ({
      height: link.getBoundingClientRect().height,
      lineHeight: parseFloat(getComputedStyle(link).lineHeight)
    }))""")
    assert all(size['height'] >= size['lineHeight'] for size in sizes)
    links.last.scroll_into_view_if_needed()
    expect(links.last).to_be_visible()
