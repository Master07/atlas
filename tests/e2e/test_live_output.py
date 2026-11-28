"""P4b in a real browser: output arrives while the command runs, and Stop ends it."""
import os
import time

import pytest
from playwright.sync_api import expect

from .conftest import new_session
from .fake_model import call

pytestmark = [pytest.mark.browser,
              pytest.mark.skipif(os.name == 'nt', reason='the commands use POSIX sh syntax')]


def allow(page, tool='shell_run'):
    approval = page.get_by_role('article', name='Approval for ' + tool, exact=True)
    expect(approval).to_be_visible()
    approval.get_by_role('button', name='Allow this time', exact=True).click()


def test_output_shows_before_the_command_finishes(page, cockpit, login):
    command = 'echo line1; sleep 1; echo line2; sleep 1; echo line3; sleep 1; echo line4; sleep 1; echo line5'
    cockpit.script(call('shell_run', command=command, timeout=60), 'All done')
    login(page)
    new_session(page, 'Run the slow one')
    allow(page)
    pane = page.locator('.live-output')
    expect(pane.locator('.live-text')).to_contain_text('line1', timeout=10_000)
    # The command is still running: the last line hasn't come yet.
    expect(pane.locator('.live-text')).not_to_contain_text('line5')
    expect(pane).to_contain_text('Running ·')
    expect(pane).to_contain_text(command)
    expect(page.get_by_text('All done')).to_be_visible(timeout=20_000)
    expect(page.locator('.live-output')).to_have_count(0)
    expect(page.locator('details.tool pre').first).to_contain_text('line5')


def test_stop_ends_the_command_and_the_run(page, cockpit, login):
    cockpit.script(call('shell_run', command='sleep 60 & echo $! > bg.pid; echo started; sleep 60', timeout=120))
    login(page)
    new_session(page, 'Run the long one')
    allow(page)
    pane = page.locator('.live-output')
    expect(pane.locator('.live-text')).to_contain_text('started', timeout=10_000)
    pid = int((cockpit.workspace / 'bg.pid').read_text(encoding='utf-8').strip())
    pane.get_by_role('button', name='Stop', exact=True).click()
    expect(page.get_by_text('Stopped at your request.')).to_be_visible(timeout=15_000)
    expect(page.get_by_label('Stop this run')).to_have_count(0)
    expect(page.locator('.live-output')).to_have_count(0)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        os.kill(pid, 9)
        pytest.fail('the background child outlived Stop')
