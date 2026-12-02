import re
"""P5a in a real browser: Atlas proposes a task, you change its limits and start it, answer its request in
Waiting for you (labelled with the task), and read its report."""
import pytest
from playwright.sync_api import expect

from .conftest import new_session
from .fake_model import call

pytestmark = [pytest.mark.browser]


def test_propose_start_approve_and_read_the_report(page, cockpit, login):
    (cockpit.workspace / 'notes').mkdir()
    note = cockpit.workspace / 'notes' / 'n.md'
    cockpit.script(
        call('task_propose', title='Write a note', goal='Write a note in notes/', limits={'minutes': 10, 'steps': 5}),
        'I proposed it on the Tasks screen.',
        call('fs_write', path=str(note), content='from the task'),
        'REPORT: wrote **notes/n.md**',
    )
    login(page)
    new_session(page, 'In the background, write a note')
    expect(page.get_by_text('I proposed it on the Tasks screen.')).to_be_visible()

    page.get_by_role('link', name='Background tasks', exact=True).click()
    proposal = page.locator('article.task.proposal')
    expect(proposal).to_contain_text('Write a note')
    expect(proposal).to_contain_text('Waiting for you to start it')
    steps = proposal.get_by_label('Most steps')
    expect(steps).to_have_value('5')
    steps.fill('8')
    proposal.get_by_role('button', name='Start', exact=True).click()

    # Its write outside its own folder asks, and the card names the task.
    page.get_by_role('link', name='Waiting for you', exact=False).first.click()
    page.get_by_role('tab', name=re.compile('Background tasks')).click()
    card = page.locator('article.approval[data-tool="fs_write"]')
    expect(card).to_contain_text('From background task: Write a note', timeout=15_000)
    card.get_by_role('button', name='Allow once', exact=True).click()

    expect(page.locator('.task-banner')).to_contain_text('Task finished: Write a note', timeout=15_000)
    page.get_by_role('link', name='See the report').click()
    done = page.locator('article.task').filter(has_text='Write a note')
    expect(done).to_contain_text('Done')
    expect(done.locator('strong')).to_have_text('notes/n.md')
    assert note.read_text(encoding='utf-8') == 'from the task'
    [task] = cockpit.app.state.tasks.store.list()
    assert task.limits['steps'] == 8 and task.state == 'done'
