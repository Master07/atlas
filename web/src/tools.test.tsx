import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render } from '@testing-library/preact';
import { Skills } from './Skills';
import { api } from './api';
afterEach(() => { cleanup(); vi.restoreAllMocks(); });
const injection = '<img src=x onerror=window.__pwned=1> [link](https://evil.test)';
const manifest = {hosts: [], programs: [], read_paths: ['statements', injection], write_paths: ['reports']};
const row = {name: 'spending', description: injection, kind: 'tool' as const, version: 2,
  enabled: false, ever_enabled: false, available: true, reason: '', triggers: [], allowed_tools: []};
const detail = { ...row, rendered: injection, versions: [1, 2], date: '2026-11-28',
  code: 'def run(ctx):\n return "' + injection + '"\n# last line', manifest,
  os_sandbox: {state: 'on' as const, reason: 'Native sandbox'}};
function setup(enabled = false) {
  vi.spyOn(api, 'skills').mockResolvedValue({skills: [{...row, enabled}]});
  vi.spyOn(api, 'skill').mockResolvedValue(detail);
  vi.spyOn(api, 'version').mockResolvedValue({...detail, version: 1, code: '# old code'});
  return render(<Skills teach={() => {}} />);
}
test('tool list marks new tools off and tool detail is plain, complete and read-only', async () => {
  const r = setup();
  await r.findByText('New tool · review the code');
  expect(r.getByText('Off')).toBeTruthy();
  fireEvent.click(r.getByRole('button', {name: 'Spending tool'}));
  await r.findByText('A tool Atlas wrote');
  expect(r.getByText('What it may touch')).toBeTruthy();
  for (const text of ['statements', 'reports', 'Extra protection: on.', '2026']) {
    expect(r.getByText(text, {exact: false})).toBeTruthy();
  }
  expect(r.getAllByText('None')).toHaveLength(2);
  expect(r.getAllByText(injection)).toHaveLength(2);
  expect(r.getByText("When it runs: asks you every time. Can't be allowed for a whole conversation.")).toBeTruthy();
  expect(r.getByText("Atlas's own summary, not the permissions")).toBeTruthy();
  expect(r.container.querySelector('pre.tool-code')?.textContent).toBe(detail.code);
  expect(r.container.querySelectorAll('img, textarea, a[href="https://evil.test"]')).toHaveLength(0);
  fireEvent.click(r.getByRole('link', {name: 'View code v1'}));
  await r.findByText('# old code');
  expect(r.queryByRole('button', {name: 'Turn on'})).toBeNull();
});
test('turn on requires in-page confirmation pinned to the reviewed version; off is one click', async () => {
  const r = setup();
  const toggle = vi.spyOn(api, 'toggle').mockResolvedValue({});
  fireEvent.click(await r.findByRole('button', {name: 'Spending tool'}));
  fireEvent.click(await r.findByRole('button', {name: /^Turn on$/}));
  const confirm = r.getByRole('group', {name: 'Confirm turning on'});
  expect(confirm.textContent).toContain('Every use still asks you first. It can only:');
  expect(confirm.textContent).toContain('reports');
  expect(toggle).not.toHaveBeenCalled();
  fireEvent.click(r.getByRole('button', {name: 'Cancel'}));
  expect(toggle).not.toHaveBeenCalled();
  fireEvent.click(r.getByRole('button', {name: /^Turn on$/}));
  vi.mocked(api.skills).mockResolvedValue({skills: [{...row, enabled: true, ever_enabled: true}]});
  fireEvent.click(r.getByRole('group').querySelector('button.primary')!);
  await r.findByRole('button', {name: 'Turn off'});
  expect(toggle).toHaveBeenCalledWith('spending', true, 2);
  vi.mocked(api.skills).mockResolvedValue({skills: [{...row, ever_enabled: true}]});
  fireEvent.click(r.getByRole('button', {name: 'Turn off'}));
  await r.findByText('Off');
  expect(toggle).toHaveBeenLastCalledWith('spending', false, undefined);
});
test('stale enable reloads detail, keeps off and requires a fresh review', async () => {
  const r = setup();
  vi.spyOn(api, 'toggle').mockRejectedValue(Object.assign(new Error('changed'), {status: 409}));
  fireEvent.click(await r.findByRole('button', {name: 'Spending tool'}));
  fireEvent.click(await r.findByRole('button', {name: /^Turn on$/}));
  vi.mocked(api.skill).mockResolvedValue({...detail, version: 3, code: '# new version'});
  fireEvent.click(r.getByRole('group').querySelector('button.primary')!);
  await r.findByText('This tool changed since you opened it. Review the new version first.');
  await r.findByText('# new version');
  expect(r.getByText('Off')).toBeTruthy();
  expect(r.queryByRole('group')).toBeNull();
});
test('enable request includes explicit confirmation and reviewed version', async () => {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{}'));
  await api.toggle('spending', true, 2);
  expect(JSON.parse(String(fetcher.mock.calls[0][1]?.body))).toEqual({confirm: true, version: 2});
});
for (const feature of ['identity', 'summary', 'manifest', 'approval rule', 'sandbox', 'versions', 'code', 'read only']) {
  test('tool review independently requires ' + feature, async () => {
    const r = setup();
    fireEvent.click(await r.findByRole('button', {name: 'Spending tool'}));
    await r.findByRole('button', {name: 'Turn on'});
    if (feature === 'identity') expect(r.getByText('A tool Atlas wrote')).toBeTruthy();
    if (feature === 'summary') expect(r.getByText("Atlas's own summary, not the permissions")).toBeTruthy();
    if (feature === 'manifest') {
      for (const label of ['Websites and devices', 'Files it can read', 'Files it can write', 'Programs']) {
        expect(r.getByText(label)).toBeTruthy();
      }
    }
    if (feature === 'approval rule') expect(r.getByText(/When it runs: asks you every time/)).toBeTruthy();
    if (feature === 'sandbox') expect(r.getByText(/Extra protection: on/)).toBeTruthy();
    if (feature === 'versions') expect(r.getByRole('link', {name: 'View code v1'})).toBeTruthy();
    if (feature === 'code') expect(r.container.querySelector('pre.tool-code')?.textContent).toBe(detail.code);
    if (feature === 'read only') expect(r.container.querySelector('textarea, input')).toBeNull();
  });
}

test('off appears after server confirmation even while the list refresh is pending', async () => {
  const r = setup(true);
  vi.spyOn(api, 'toggle').mockResolvedValue({});
  fireEvent.click(await r.findByRole('button', {name: 'Spending tool'}));
  await r.findByRole('button', {name: 'Turn off'});
  vi.mocked(api.skills).mockImplementation(() => new Promise(() => {}));
  fireEvent.click(r.getByRole('button', {name: 'Turn off'}));
  await r.findByText('Off');
});
