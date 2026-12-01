import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, waitFor } from '@testing-library/preact';
import { Tasks } from './Tasks';
import { ApprovalCard } from './Chat';
import { api } from './api';
import { initial, reduce } from './store';
import type { Task } from './types';
afterEach(() => { cleanup(); vi.restoreAllMocks(); });

const base: Task = {
  id: 'aaaaaaaaaaaa', title: 'Tidy Downloads', goal: 'Sort my Downloads folder by type', folders: [],
  limits: { minutes: 10, steps: 20, spend_usd: 1 }, state: 'proposed', session_id: null, created: 1,
  started: null, ended: null, steps: 0, cost_usd: 0, cost_complete: true, report: '', reason: '', last_step: '',
  outside: false
};

test('a proposal shows its limits, lets you change them, and starts only with Start', async () => {
  vi.spyOn(api, 'tasks').mockResolvedValue({ tasks: [base], max_running: 4 });
  const start = vi.spyOn(api, 'startTask').mockResolvedValue({ ...base, state: 'queued' });
  const r = render(<Tasks tick={0} />);
  await waitFor(() => expect(r.getByText('Tidy Downloads')).toBeTruthy());
  expect(r.getByText('Waiting for you to start it')).toBeTruthy();
  const steps = r.getByLabelText('Most steps') as HTMLInputElement;
  expect(steps.value).toBe('20');
  expect(start).not.toHaveBeenCalled();
  fireEvent.input(steps, { target: { value: '35' } });
  fireEvent.input(r.getByLabelText(/Extra folders/), { target: { value: 'notes\n  \nshared ' } });
  fireEvent.click(r.getByText('Start'));
  await waitFor(() => expect(start).toHaveBeenCalledWith('aaaaaaaaaaaa', {
    limits: { minutes: 10, steps: 35, spend_usd: 1 }, folders: ['notes', 'shared']
  }));
});

test('a proposal made from outside content is marked, and Start asks again', async () => {
  vi.spyOn(api, 'tasks').mockResolvedValue({ tasks: [{ ...base, outside: true }], max_running: 4 });
  const start = vi.spyOn(api, 'startTask').mockResolvedValue({ ...base, state: 'queued' });
  const r = render(<Tasks tick={0} />);
  await waitFor(() => expect(r.getByRole('note').textContent).toContain('Suggested after reading outside content'));
  fireEvent.click(r.getByText('Start'));
  expect(start).not.toHaveBeenCalled();
  expect(r.getByRole('group', { name: 'Check before starting' }).textContent).toContain('suggested after Atlas read outside content');
  fireEvent.click(r.getByText('Start anyway'));
  await waitFor(() => expect(start).toHaveBeenCalled());
});

test('a running task shows progress and Stop; a finished one its report; refusals show plainly', async () => {
  vi.spyOn(api, 'tasks').mockResolvedValue({ tasks: [
    { ...base, id: 'bbbbbbbbbbbb', state: 'waiting', session_id: 'cccccccccccc', steps: 4, cost_usd: 0.12,
      last_step: 'fs_list' },
    { ...base, id: 'dddddddddddd', title: 'Spending', state: 'stopped', reason: 'Step limit reached (20 steps)',
      report: 'Got through **October**' }
  ], max_running: 4 });
  const stop = vi.spyOn(api, 'stopTask').mockRejectedValue(new Error('This task already finished'));
  const r = render(<Tasks tick={0} />);
  await waitFor(() => expect(r.getByText('Waiting for your OK')).toBeTruthy());
  const text = r.container.textContent || '';
  expect(text).toContain('4 of 20 steps · $0.12 of $1.00');
  expect(text).toContain('last step: listing a folder');
  expect(text).not.toContain('fs_list');
  expect(text).toContain('Step limit reached (20 steps)');
  expect(r.container.querySelector('a[href="#chat/cccccccccccc"]')).toBeTruthy();
  expect(r.getByText('Answer it in Waiting for you')).toBeTruthy();
  expect(r.container.querySelector('strong')?.textContent).toBe('October');
  fireEvent.click(r.getByText('Stop'));
  expect(r.getByText('Stopping…')).toBeTruthy();
  await waitFor(() => expect(r.getByRole('alert').textContent).toBe('This task already finished'));
  expect(stop).toHaveBeenCalledWith('bbbbbbbbbbbb');
  expect(r.getByText('Resume…')).toBeTruthy();
});

test('an approval from a task names the task', () => {
  const r = render(<ApprovalCard approval={{
    id: 'x1', tool: 'fs_write', question: 'Write a file?', args: { path: '/w/notes/n.md' }, grantable: false,
    task_id: 'bbbbbbbbbbbb', task_title: 'Tidy Downloads'
  } as never} decide={async () => {}} />);
  expect(r.container.textContent).toContain('From background task: Tidy Downloads');
});

test('task events refresh the list and remember the last finished task', () => {
  let s = reduce(initial, { id: 1, kind: 'task', session_id: null, data: { id: 'a' } } as never);
  expect(s.taskTick).toBe(1);
  s = reduce(s, { id: 2, kind: 'task_finished', session_id: null,
    data: { id: 'a', title: 'Tidy', state: 'done', reason: '' } } as never);
  expect(s.taskTick).toBe(2);
  expect(s.taskFinished?.title).toBe('Tidy');
});
