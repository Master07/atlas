import { afterEach, expect, test, vi } from 'vitest';
import { act, cleanup, fireEvent, render, waitFor } from '@testing-library/preact';
import { App } from './App';
import { api } from './api';
import type { LifecycleState, Task } from './types';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  history.replaceState(null, '', '#chat');
});

class Stream extends EventTarget {
  static instances: Stream[] = [];
  onopen: (() => void) | null = null;
  onerror: ((event?: Event) => void) | null = null;
  close = vi.fn();
  constructor(public url: string) {
    super();
    Stream.instances.push(this);
  }
}

const okLifecycle: LifecycleState = {
  suspended: false,
  since: null,
  reason: '',
  by: '',
  trigger: '',
  budget: { budget_usd: 10, spend_usd: 4.82, complete: true, warn: false, reached: false }
};

const runningTask: Task = {
  id: 'aaaaaaaaaaaa',
  title: 'Research launch notes',
  goal: 'Summarise notes',
  folders: [],
  limits: { minutes: 30, steps: 40, spend_usd: 1 },
  state: 'running',
  session_id: null,
  created: 1,
  started: 2,
  ended: null,
  steps: 4,
  cost_usd: 0.1,
  cost_complete: true,
  report: '',
  reason: '',
  last_step: '',
  outside: false
};

function setup(options: {
  hash?: string;
  lifecycle?: LifecycleState;
  policy?: Record<string, unknown>;
  tasks?: Task[];
  approvals?: { live: { id: string }[]; jobs: { id: string }[]; memory: { id: string }[] };
} = {}) {
  history.replaceState(null, '', options.hash || '#chat');
  Stream.instances = [];
  vi.stubGlobal('EventSource', Stream);
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{}', { status: 200 })));
  vi.spyOn(api, 'sessions').mockResolvedValue({ sessions: [] });
  vi.spyOn(api, 'health').mockResolvedValue({ ok: true, model: 'llama3.1' });
  vi.spyOn(api, 'policy').mockResolvedValue(options.policy ?? { mode: 'normal', allow_browser: true });
  vi.spyOn(api, 'approvals').mockResolvedValue(
    (options.approvals ?? { live: [], jobs: [], memory: [] }) as never
  );
  vi.spyOn(api, 'browserState').mockResolvedValue({ open: false, taken_over: false, url: null });
  vi.spyOn(api, 'lifecycle').mockResolvedValue(options.lifecycle ?? okLifecycle);
  vi.spyOn(api, 'tasks').mockResolvedValue({ tasks: options.tasks ?? [], max_running: 4 });
  vi.spyOn(api, 'jobs').mockResolvedValue({ jobs: [] });
  vi.spyOn(api, 'audit').mockResolvedValue({ records: [] });
  vi.spyOn(api, 'usage').mockResolvedValue({
    days: 30,
    total: { calls: 0, input: 0, cached: 0, output: 0, reasoning: 0, cost_usd: 0, cost_complete: true },
    by_day: [],
    models: [],
    sources: [],
    sessions: []
  });
  return render(<App />);
}

test('left menu shows grouped items, live waiting count, aria-current, sign out and omits Employees', async () => {
  const logout = vi.spyOn(api, 'logout').mockResolvedValue({});
  const r = setup({
    approvals: {
      live: [{ id: 'a1' }, { id: 'a2' }],
      jobs: [{ id: 'j1' }],
      memory: [{ id: 'm1' }]
    }
  });
  await waitFor(() => expect(r.container.querySelector('.rail nav .count')?.textContent).toBe('4'));
  const rail = r.container.querySelector('#rail')!;
  const navText = rail.textContent || '';
  for (const label of [
    'Talk', 'Conversation', 'Past conversations',
    'Work', 'Waiting for you', 'Background tasks', 'Scheduled jobs',
    'What Atlas knows', 'Skills and tools', 'Memory',
    'Control', 'Activity and spending', 'Settings',
    'Atlas is on', 'New conversation', 'Sign out of this browser'
  ]) {
    expect(navText).toContain(label);
  }
  expect(navText).not.toContain('Employees');
  expect(rail.querySelector('a[href="#chat"]')?.getAttribute('aria-current')).toBe('page');

  // Existing routes and prototype aliases map cleanly to their screens.
  act(() => {
    history.replaceState(null, '', '#schedule');
    fireEvent(window, new Event('hashchange'));
  });
  expect(r.container.querySelector('#title')?.textContent).toBe('Scheduled jobs');
  expect(rail.querySelector('a[href="#schedules"]')?.getAttribute('aria-current')).toBe('page');

  act(() => {
    history.replaceState(null, '', '#activity');
    fireEvent(window, new Event('hashchange'));
  });
  expect(r.container.querySelector('#title')?.textContent).toBe('Activity and spending');
  expect(rail.querySelector('a[href="#audit"]')?.getAttribute('aria-current')).toBe('page');

  fireEvent.click(r.getByText('Sign out of this browser'));
  await waitFor(() => expect(logout).toHaveBeenCalledTimes(1));
});

test('Current state panel reflects real health, needs, rules and monthly budget', async () => {
  const r = setup({
    approvals: { live: [{ id: 'a1' }, { id: 'a2' }], jobs: [], memory: [] },
    tasks: [runningTask]
  });
  await waitFor(() => expect(r.container.querySelector('#inspector')?.textContent).toContain('$4.82 of $10.00 budget'));
  const inspector = r.container.querySelector('#inspector')!;
  expect(inspector.querySelector('.health')?.textContent).toContain('healthy');
  expect(inspector.querySelector('.being')?.classList.contains('sleep')).toBe(false);
  expect(inspector.textContent).toContain('2 requests waiting');
  expect(inspector.textContent).toContain('1 background task at work');
  expect(inspector.textContent).toContain('Asks before changes');
  expect((inspector.querySelector('.meter span') as HTMLElement).style.width).toBe('48%');

  // Near budget state updates badge and meter styling.
  cleanup();
  const near = setup({
    lifecycle: {
      ...okLifecycle,
      budget: { budget_usd: 10, spend_usd: 8.02, complete: true, warn: true, reached: false }
    }
  });
  await waitFor(() => expect(near.container.querySelector('#inspector .health')?.textContent).toContain('near budget'));
  expect(near.container.querySelector('#inspector .health')?.classList.contains('warn')).toBe(true);
  expect(near.container.querySelector('#inspector .meter')?.classList.contains('warn')).toBe(true);
  expect(near.container.querySelector('.budget-banner')).toBeTruthy();

  // Suspended state puts the face to sleep, switches the status box and health badge, and hides top Suspend.
  cleanup();
  const susp = setup({
    lifecycle: {
      ...okLifecycle,
      suspended: true,
      since: 1_764_000_000,
      reason: 'checking something',
      by: 'cockpit'
    }
  });
  await waitFor(() => expect(susp.container.querySelector('#inspector .health')?.textContent).toContain('suspended'));
  expect(susp.container.querySelector('#inspector .being')?.classList.contains('sleep')).toBe(true);
  expect(susp.container.querySelector('.status')?.classList.contains('suspended')).toBe(true);
  expect(susp.container.querySelector('.status')?.textContent).toContain('Atlas is suspended');
  expect(susp.container.querySelector('.top-suspend')).toBeNull();

  // Reconnecting state after 3 stream failures updates the health badge and shows the banner.
  cleanup();
  const off = setup();
  await waitFor(() => expect(Stream.instances.length).toBeGreaterThan(0));
  act(() => {
    Stream.instances[0].onerror!();
    Stream.instances[0].onerror!();
    Stream.instances[0].onerror!();
  });
  await waitFor(() => expect(off.container.querySelector('#inspector .health')?.textContent).toContain('reconnecting'));
  expect(off.container.textContent).toContain('Lost touch with Atlas. Reconnecting…');
});

test('drawers use a scrim, mark main inert, close on Escape or scrim click, and return focus', async () => {
  const r = setup();
  await waitFor(() => expect(r.container.querySelector('#rail')).toBeTruthy());
  const rail = r.container.querySelector('#rail')!;
  const inspector = r.container.querySelector('#inspector')!;
  const main = r.container.querySelector('#main')!;
  const scrim = r.container.querySelector('.scrim') as HTMLElement;
  const menuBtn = r.getByLabelText('Open the menu') as HTMLButtonElement;
  const detailsBtn = r.getByRole('button', { name: 'Details' }) as HTMLButtonElement;

  fireEvent.click(menuBtn);
  expect(rail.classList.contains('open')).toBe(true);
  expect(scrim.hidden).toBe(false);
  expect(main.hasAttribute('inert')).toBe(true);
  expect(menuBtn.getAttribute('aria-expanded')).toBe('true');

  fireEvent.keyDown(document, { key: 'Escape' });
  expect(rail.classList.contains('open')).toBe(false);
  expect(scrim.hidden).toBe(true);
  expect(main.hasAttribute('inert')).toBe(false);
  expect(document.activeElement).toBe(menuBtn);

  fireEvent.click(detailsBtn);
  expect(inspector.classList.contains('open')).toBe(true);
  expect(scrim.hidden).toBe(false);
  expect(main.hasAttribute('inert')).toBe(true);

  fireEvent.click(scrim);
  expect(inspector.classList.contains('open')).toBe(false);
  expect(scrim.hidden).toBe(true);
  expect(main.hasAttribute('inert')).toBe(false);
  expect(document.activeElement).toBe(detailsBtn);
});

test('phone top-bar Suspend button opens the suspend-with-reason flow', async () => {
  const suspend = vi.spyOn(api, 'suspendAtlas').mockResolvedValue({
    ...okLifecycle,
    suspended: true,
    since: 1_764_000_000,
    reason: 'stepping away',
    by: 'cockpit'
  });
  const r = setup();
  await waitFor(() => expect(r.container.querySelector('.top-suspend')).toBeTruthy());
  fireEvent.click(r.container.querySelector('.top-suspend')!);
  expect(r.container.querySelector('#rail')?.classList.contains('open')).toBe(true);
  const input = r.getByLabelText(/Why\?/);
  fireEvent.input(input, { target: { value: 'stepping away' } });
  fireEvent.click(r.getByText('Suspend now'));
  await waitFor(() => expect(suspend).toHaveBeenCalledWith('stepping away'));
  await waitFor(() => expect(r.container.querySelector('.suspend-banner')).toBeTruthy());
});
