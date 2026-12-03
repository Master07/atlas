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

import { Audit } from './ReadScreens';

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

test('a phone does not get the export button', async () => {
  const meta = document.createElement('meta');
  meta.name = 'atlas-door';
  meta.content = 'phone';
  document.head.append(meta);
  const r = render(<Audit />);
  await waitFor(() => expect(audit).toHaveBeenCalled());
  expect(r.queryByRole('button', { name: 'Export' })).toBeNull();
});
