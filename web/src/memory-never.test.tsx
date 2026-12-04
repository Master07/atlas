import { render, fireEvent, cleanup, waitFor } from '@testing-library/preact';
import { test, expect, afterEach, vi } from 'vitest';
import { ApprovalCard } from './Chat';
import { Memory } from './ReadScreens';
import { api } from './api';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

test('ticking the line that masks like another sends that line’s own number', async () => {
  const decide = vi.fn(async () => undefined);
  const masked = 'password=[redacted]';
  const r = render(<ApprovalCard
    approval={{
      id: 'm3',
      kind: 'memory_proposal',
      tool: 'memory_apply',
      proposal_sha256: 'digest-same',
      preview: ['--- a', '+++ b', '@@', `+${masked}`, `+${masked}`, '+likes tea'].join('\n'),
      memory_lines: [
        { n: 0, label: masked },
        { n: 1, label: masked },
        { n: 2, label: 'likes tea' }
      ]
    } as never}
    queue
    queueKind="memory"
    decide={decide}
  />);
  const boxes = r.container.querySelectorAll('input[type="checkbox"]');
  expect(boxes).toHaveLength(3);
  expect(r.getAllByText(masked)).toHaveLength(2);
  fireEvent.click(boxes[0]);
  fireEvent.click(boxes[1]);
  fireEvent.click(r.getByRole('button', { name: 'Never suggest this' }));
  await waitFor(() => expect(decide).toHaveBeenCalledWith('m3', 'never', ['2'], 'digest-same'));
});

test('Never suggest this sends the line number, not the text on the card', async () => {
  const decide = vi.fn(async () => undefined);
  const shown = 'Reports live at [redacted].txt';
  const r = render(<ApprovalCard
    approval={{
      id: 'm2',
      kind: 'memory_proposal',
      tool: 'memory_apply',
      proposal_sha256: 'digest-path',
      preview: `--- a\n+++ b\n@@\n+# MEMORY.md\n+${shown}\n`,
      memory_lines: [{ n: 0, label: shown }]
    } as never}
    queue
    queueKind="memory"
    decide={decide}
  />);
  expect(r.getByText(shown).textContent).toBe(shown);
  fireEvent.click(r.getByRole('button', { name: 'Never suggest this' }));
  await waitFor(() => expect(decide).toHaveBeenCalledWith('m2', 'never', ['0'], 'digest-path'));
  const sent = String((decide.mock.calls[0] as unknown[])[2]);
  expect(sent).not.toContain('[redacted]');
  expect(sent).not.toContain('Reports');
});

test('Never suggest this sends the ticked lines and not the heading', async () => {
  const decide = vi.fn(async () => undefined);
  const r = render(<ApprovalCard
    approval={{
      id: 'm1',
      kind: 'memory_proposal',
      tool: 'memory_apply',
      proposal_sha256: 'digest-1',
      preview: '--- a\n+++ b\n@@\n+# MEMORY.md\n+- likes tea\n+a new fact\n',
      memory_lines: [{ n: 0, label: 'likes tea' }, { n: 1, label: 'a new fact' }]
    } as never}
    queue
    queueKind="memory"
    decide={decide}
  />);
  expect(r.getByText('likes tea').textContent).toBe('likes tea');
  fireEvent.click(r.getByRole('button', { name: 'Never suggest this' }));
  await waitFor(() => expect(decide).toHaveBeenCalledWith('m1', 'never', ['0', '1'], 'digest-1'));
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
