import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render } from '@testing-library/preact';
import { Skills } from './Skills';
import { api } from './api';
afterEach(() => { cleanup(); vi.restoreAllMocks(); });
const injection = '<img src=x onerror=window.__pwned=1> [link](https://evil.test)';
const manifest = {hosts: [], programs: [], read_paths: ['statements'], write_paths: ['reports']};
const row = {name: 'spending', description: injection, kind: 'tool' as const, version: 2,
  enabled: false, ever_enabled: false, available: true, reason: '', triggers: [], allowed_tools: []};
const detail = { ...row, rendered: injection, versions: [1, 2], date: '2026-11-28',
  code: 'def run(ctx):\n return "' + injection + '"\n# last line', manifest,
  os_sandbox: {state: 'on' as const, reason: 'Native sandbox'}};
function setup() {
  vi.spyOn(api, 'skills').mockResolvedValue({skills: [row]});
  vi.spyOn(api, 'skill').mockResolvedValue(detail);
  vi.spyOn(api, 'version').mockResolvedValue({...detail, version: 1, code: '# old code'});
  return render(<Skills teach={() => {}} />);
}
test('tool list marks new tools off and tool detail is plain, complete and read-only', async () => {
  const r = setup();
  await r.findByText('New tool · review the code');
  expect(r.getByText('Off')).toBeTruthy();
  fireEvent.click(r.getByRole('button', {name: 'spending'}));
  await r.findByText('A tool Atlas wrote');
  expect(r.getByText('What it may touch')).toBeTruthy();
  for (const text of ['statements', 'reports', 'Native sandbox', '2026-11-28']) {
    expect(r.getByText(text, {exact: false})).toBeTruthy();
  }
  expect(r.getAllByText('None')).toHaveLength(2);
  expect(r.getByText("When it runs: asks you every time. Can't be allowed for a whole conversation.")).toBeTruthy();
  expect(r.getByText("Atlas's own summary, not the permissions")).toBeTruthy();
  expect(r.container.querySelector('pre.tool-code')?.textContent).toBe(detail.code);
  expect(r.container.querySelectorAll('img, textarea, a[href="https://evil.test"]')).toHaveLength(0);
  fireEvent.click(r.getByRole('link', {name: 'View code v1'}));
  await r.findByText('# old code');
  expect(r.queryByRole('button', {name: 'Turn on'})).toBeNull();
});
