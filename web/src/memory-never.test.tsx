import { render, fireEvent, cleanup, waitFor } from '@testing-library/preact';
import { test, expect, afterEach, vi } from 'vitest';
import { ApprovalCard } from './Chat';
import { Memory } from './ReadScreens';
import { api } from './api';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

test('Never suggest this sends the ticked lines and not the heading', async () => {
  const decide = vi.fn(async () => undefined);
  const r = render(<ApprovalCard
    approval={{
      id: 'm1',
      kind: 'memory_proposal',
      tool: 'memory_apply',
      preview: '--- a\n+++ b\n@@\n+# MEMORY.md\n+- likes tea\n+a new fact\n'
    } as never}
    queue
    queueKind="memory"
    decide={decide}
  />);
  expect(r.getByText('likes tea').textContent).toBe('likes tea');
  fireEvent.click(r.getByRole('button', { name: 'Never suggest this' }));
  await waitFor(() => expect(decide).toHaveBeenCalledWith('m1', 'never', ['likes tea', 'a new fact']));
  await waitFor(() => expect(r.container.textContent).toContain('Decision: Not saved · added to never suggest'));
  expect(r.container.querySelector('.pill.bad')?.textContent).toContain('Not saved');
  expect(r.container.querySelector('.pill.ok')).toBeNull();
});

test('the memory page lists a line and Remove drops it', async () => {
  vi.spyOn(api, 'memory').mockResolvedValue({ text: 'Remember this', size: 13, proposal_pending: false });
  vi.spyOn(api, 'memoryNever').mockResolvedValue({ entries: [{ id: 'abc', text: 'likes tea' }] });
  const remove = vi.spyOn(api, 'memoryNeverRemove').mockResolvedValue({ ok: true });
  const r = render(<Memory />);
  await waitFor(() => expect(r.getByText('likes tea')).toBeTruthy());
  expect(r.getByText('likes tea').textContent).toBe('likes tea');
  fireEvent.click(r.getByRole('button', { name: 'Remove' }));
  await waitFor(() => expect(remove).toHaveBeenCalledWith('abc'));
  await waitFor(() => expect(r.queryByText('likes tea')).toBeNull());
});
