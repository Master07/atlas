import { render, fireEvent, cleanup, waitFor } from '@testing-library/preact';
import { test, expect, afterEach, vi } from 'vitest';

const audit = vi.fn(async (_filters?: Record<string, string>) => ({ records: [] }));
const auditExport = vi.fn(async () => ({ name: 'activity-2026-12-04.csv', text: 'When,Kind of action\n' }));

vi.mock('./api', () => ({
  api: {
    audit: (filters: Record<string, string>) => audit(filters),
    auditExport: () => auditExport(),
    usage: async () => ({ days: 30, total: {}, by_day: [], models: [], sources: [], sessions: [] }),
    phoneStatus: async () => ({ caller: 'computer', on: false, address: null, phones: [] })
  },
  ApiError: class ApiError extends Error { status = 0; }
}));

import { Audit, AuditTable } from './ReadScreens';

afterEach(() => {
  cleanup();
  document.head.querySelector('meta[name="atlas-door"]')?.remove();
  audit.mockClear();
  auditExport.mockClear();
});

test('the kind filter is sent and Export downloads the file on the computer', async () => {
  const r = render(<Audit />);
  await waitFor(() => expect(audit).toHaveBeenCalled());
  fireEvent.change(r.getByLabelText('Kind of action'), { target: { value: 'files' } });
  await waitFor(() => expect(audit).toHaveBeenCalledWith(expect.objectContaining({ kind: 'files', limit: '50' })));
  fireEvent.click(r.getByRole('button', { name: 'Export' }));
  await waitFor(() => expect(auditExport).toHaveBeenCalled());
});

test('allowing reading only is said in plain words and no decision is shown raw', () => {
  const approvals = ['allow', 'session', 'deny', 'allow_read', 'never', 'something_else'];
  const r = render(<AuditTable records={[
    ...approvals.map((approval, i) => ({
      ts: 1_700_000_000 + i, tool: 'browser_allow_site', verdict: 'ask', approval, duration_ms: 1
    })),
    { ts: 1_700_000_010, tool: 'browser_allow_site', verdict: 'custom_state', approval: 'allow_read', duration_ms: 1 }
  ]} />);
  const labels = [...r.container.querySelectorAll('span.pill')].map(node => node.textContent || '');
  expect(labels).toContain('you allowed reading only');
  expect(labels).toContain('you allowed once');
  expect(labels).toContain('you allowed for this conversation');
  expect(labels).toContain('you said no');
  for (const label of labels) {
    expect(label, label).not.toContain('allow_read');
    expect(label, label).not.toContain('something_else');
    expect(label, label).not.toContain('custom_state');
    expect(label, label).not.toMatch(/_/);
  }
});

test('a phone does not get the export button', async () => {
  const meta = document.createElement('meta');
  meta.name = 'atlas-door';
  meta.content = 'phone';
  document.head.append(meta);
  const r = render(<Audit />);
  await waitFor(() => expect(audit).toHaveBeenCalled());
  expect(r.queryByRole('button', { name: 'Export' })).toBeNull();
});
