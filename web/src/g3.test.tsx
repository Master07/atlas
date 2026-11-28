import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render } from '@testing-library/preact';
import { Skills } from './Skills';
import { ApprovalCard, ToolChip } from './Chat';
import { api } from './api';
afterEach(() => { cleanup(); vi.restoreAllMocks(); });
const raw = /[{}]|\bnull\b|\[\]|\btrue\b|\bfalse\b|learned_|tool_propose|[a-z]_[a-z]|\d{4}-\d{2}-\d{2}T/i;
function plain(root: Element) {
  const copy = root.cloneNode(true) as HTMLElement;
  copy.querySelectorAll('.tool-code, .internal-name').forEach(el => el.remove());
  expect(copy.textContent).not.toMatch(raw);
}
const manifest = {hosts: [], programs: [], read_paths: ['statements'], write_paths: ['reports']};
test('tool list, detail and enable confirmation use English', async () => {
  const row = {name: 'spending', kind: 'tool' as const, description: 'Summarise spending.', version: 1,
    enabled: false, available: true, triggers: [], allowed_tools: null};
  vi.spyOn(api, 'skills').mockResolvedValue({skills: [row]} as never);
  vi.spyOn(api, 'skill').mockResolvedValue({...row, rendered: '', manifest, versions: [1],
    date: '2026-11-28T15:33:32.707658+00:00', code: 'return {"raw_field": True}',
    os_sandbox: {state: 'on', reason: 'macOS deny-by-default sandbox-exec'}} as never);
  const r = render(<Skills teach={() => {}} />);
  await r.findByText('New tool · review the code');
  plain(r.container);
  expect(r.container.textContent).toContain("Atlas's summary:");
  fireEvent.click(r.getByRole('button', {name: /spending/i}));
  await r.findByText('A tool Atlas wrote');
  plain(r.container);
  expect(r.getByRole('button', {name: 'Back to Routines'})).toBeTruthy();
  fireEvent.click(r.getByRole('button', {name: 'Turn on'}));
  plain(r.container);
});
for (const kind of ['tool_propose', 'learned_call', 'tool_operation'] as const) {
  test(kind + ' expanded review uses labelled English', () => {
    const r = render(<ApprovalCard approval={{id: 'review', kind: kind as never,
      tool: kind === 'tool_propose' ? kind : 'learned_spending', args: {period: 'November'},
      display_name: 'spending', operation: 'write a file', target: 'reports/spending.txt',
      in_workspace: true, content: 'Total: 42.50', description: 'Summarise spending.', manifest,
      code: 'return {"raw_field": True}', os_sandbox: {state: 'on', reason: 'sandbox-exec'}}}
      decide={vi.fn()} />);
    r.container.querySelectorAll('details').forEach(d => { d.open = true; });
    plain(r.container);
    const internal = r.container.querySelector('.internal-name');
    expect(internal?.textContent).toBe('Internal name: ' + (kind === 'tool_propose' ? kind : 'learned_spending'));
  });
}
test('live tool chip uses English names and inputs', () => {
  const r = render(<ToolChip tool={{tool: 'learned_spending', args: {period: 'November'}, call_id: 'c'}} />);
  r.container.querySelectorAll('details').forEach(d => { d.open = true; });
  plain(r.container);
  expect(r.container.textContent).toContain('Period: November');
});

test('pending and live sidebar lines use English', async () => {
  const { ActivityLine } = await import('./ToolLanguage');
  const r = render(<><ActivityLine tool="learned_spending" pending />
    <ActivityLine tool="tool_propose" /><ActivityLine tool="learned_spending" ok={false} /></>);
  plain(r.container);
  expect(r.container.textContent).toContain('Spending tool · waiting for your OK');
  expect(r.container.textContent).toContain('Saving a new tool · in progress');
});
test('inputs include descriptions and explain empty and boolean values', async () => {
  const { Inputs } = await import('./ToolLanguage');
  const r = render(<Inputs args={{report_period: 'November', include_pending: true,
    missing_value: null, excluded_items: [], options: {save_copy: false}}}
    descriptions={{report_period: 'The month to summarise'}} />);
  plain(r.container);
  expect(r.container.textContent).toContain('Report period: November');
  expect(r.container.textContent).toContain('The month to summarise');
  expect(r.container.textContent).toContain('Include pending: Yes');
});

test('proposal activity shows a plain review pointer instead of raw schema and manifest', () => {
  const r = render(<ToolChip tool={{tool: 'tool_propose', call_id: 'p', args: {name: 'spending',
    code: 'return {"raw_field": True}', manifest: '[permissions]\nread_paths=["statements"]',
    inputs: {period: {type: 'string', required: true}}, when_to_use: 'Summarise spending.'}}} />);
  r.container.querySelectorAll('details').forEach(d => { d.open = true; });
  plain(r.container);
  expect(r.container.textContent).toContain('Review the permissions and code in the approval');
});
