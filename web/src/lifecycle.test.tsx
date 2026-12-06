import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, waitFor } from '@testing-library/preact';
import { SuspendBanner, SuspendControl } from './Lifecycle';
import { api } from './api';
import type { LifecycleState } from './types';
afterEach(() => { cleanup(); vi.restoreAllMocks(); });

const running: LifecycleState = { suspended: false, since: null, reason: '', by: '', trigger: '',
  budget: { budget_usd: 20, spend_usd: 1.2, complete: true, warn: false, reached: false } };
const suspended: LifecycleState = { ...running, suspended: true, since: 1_764_000_000, reason: 'checking a page',
  by: 'trigger', trigger: 'blocked' };

test('the banner says why and by what, and Resume needs a reason', async () => {
  const resume = vi.spyOn(api, 'resumeAtlas').mockRejectedValueOnce(new Error('Say why, in a few words'))
    .mockResolvedValueOnce(running);
  const changed = vi.fn();
  const r = render(<SuspendBanner state={suspended} onChange={changed} />);
  const text = r.container.textContent || '';
  expect(text).toContain('Atlas is suspended.');
  expect(text).toContain('automatically, because of repeated blocked actions');
  expect(text).toContain('checking a page');
  fireEvent.click(r.getByText('Resume Atlas'));
  await waitFor(() => expect(r.getByText('Say why, in a few words')).toBeTruthy());
  fireEvent.input(r.getByLabelText(/safe to carry on/), { target: { value: 'it was me' } });
  fireEvent.click(r.getByText('Resume Atlas'));
  await waitFor(() => expect(changed).toHaveBeenCalledWith(running));
  expect(resume).toHaveBeenLastCalledWith('it was me');
});

test('suspend asks why, then stops Atlas', async () => {
  const suspend = vi.spyOn(api, 'suspendAtlas').mockResolvedValue({ ...suspended, by: 'cockpit', trigger: '' });
  const changed = vi.fn();
  const r = render(<SuspendControl state={running} onChange={changed} />);
  fireEvent.click(r.getByText('Suspend Atlas'));
  fireEvent.input(r.getByLabelText(/Why\?/), { target: { value: 'going out' } });
  fireEvent.click(r.getByText('Suspend now'));
  await waitFor(() => expect(changed).toHaveBeenCalled());
  expect(suspend).toHaveBeenCalledWith('going out');
});

test('the budget warning shows at 80%, and a partial answer shows nothing', () => {
  const warn = { ...running, budget: { ...running.budget, spend_usd: 17, warn: true } };
  const r = render(<SuspendBanner state={warn} onChange={() => {}} />);
  expect(r.container.textContent).toContain('spent about $17.00 of its $20 budget');
  cleanup();
  const empty = render(<SuspendBanner state={{} as LifecycleState} onChange={() => {}} />);
  expect(empty.container.textContent).toBe('');
  expect(render(<SuspendControl state={suspended} onChange={() => {}} />).container.textContent).toBe('');
});

test('when offboarding is active, the banner shows read-only status and hides Resume', () => {
  const offboardingState: LifecycleState = {
    ...suspended,
    reason: 'offboarding',
    offboarding: {
      active: true,
      complete: false,
      status: 'in progress',
      reason: 'Offboarding is in progress; Atlas cannot be resumed.'
    }
  };
  const r = render(<SuspendBanner state={offboardingState} onChange={() => {}} />);
  const text = r.container.textContent || '';
  expect(text).toContain('Offboarding is in progress');
  expect(r.queryByText('Resume Atlas')).toBeNull();
});
