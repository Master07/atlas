import { render, cleanup } from '@testing-library/preact';
import { test, expect, afterEach, vi } from 'vitest';
import { Approvals } from './Queues';
import { Memory, Schedules } from './ReadScreens';
import { api } from './api';

const NOTE = 'The scheduled-job approvals could not be read.';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

test('waiting for you shows the note and the live card', () => {
  const r = render(<Approvals
    queues={{
      live: [{
        id: 'live1',
        tool: 'fs_write',
        question: 'Save the notes?',
        args: { path: 'notes.txt', content: 'likes tea' }
      } as never],
      jobs: [],
      memory: [],
      note: NOTE
    }}
    decide={async () => undefined}
  />);
  expect(r.getByRole('status').textContent).toBe(NOTE);
  expect(r.getByText('Save the notes?')).toBeTruthy();
  expect(r.container.textContent).not.toContain('Traceback');
  expect(r.container.textContent).not.toContain('pinecone-marker');
});

test('memory still shows the file and the same note', async () => {
  vi.spyOn(api, 'memory').mockResolvedValue({
    text: 'likes tea',
    size: 9,
    proposal_pending: false,
    note: NOTE
  });
  vi.spyOn(api, 'memoryNever').mockResolvedValue({ entries: [] });
  const r = render(<Memory />);
  expect((await r.findByText('likes tea')).textContent).toBe('likes tea');
  expect(r.getByRole('status').textContent).toBe(NOTE);
});

test('scheduled jobs still list and show the same note', async () => {
  vi.spyOn(api, 'jobs').mockResolvedValue({
    jobs: [{
      name: 'Morning notes',
      cron: '0 9 * * *',
      enabled: true,
      waiting: [],
      instruction: 'Summarise the day'
    }],
    note: NOTE
  });
  const r = render(<Schedules />);
  expect((await r.findByText('Morning notes')).textContent).toBe('Morning notes');
  expect(r.getByRole('status').textContent).toBe(NOTE);
  expect(r.queryByRole('link', { name: 'Waiting for you' })).toBeNull();
});
