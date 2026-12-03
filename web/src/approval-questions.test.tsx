import { render, cleanup } from '@testing-library/preact';
import { test, expect, afterEach, vi } from 'vitest';
import { ApprovalCard } from './Chat';

afterEach(cleanup);

test('a plain question keeps every value, including underscores, quotes and a newline', () => {
  const value = 'my_file.txt\n"quoted"';
  const r = render(<ApprovalCard approval={{
    id: 's', tool: 'screen_capture', grantable: false,
    question: 'Take a screenshot of your screen and save it to ' + value + '?',
    args: { path: value, app: 'Notes' },
    reason: 'requires confirmation',
    tainted: true
  }} decide={vi.fn()} />);
  const question = r.container.querySelector('.approval-question')?.textContent || '';
  expect(question).toContain(value);
  expect(question).not.toContain('screen_capture');
  expect(question).not.toContain('(');
  expect(question).not.toContain('requires confirmation');
  const shown = [...r.container.querySelectorAll('[data-arg]')];
  expect(shown.map(node => node.getAttribute('data-arg')).sort()).toEqual(['app', 'path']);
  expect(shown.find(node => node.getAttribute('data-arg') === 'path')?.textContent).toBe(value);
  expect(r.container.textContent).toContain('Check this.');
  expect(r.container.textContent).not.toContain('requires confirmation');
});
