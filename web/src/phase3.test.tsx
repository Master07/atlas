import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, waitFor } from '@testing-library/preact';
import { Tasks } from './Tasks';
import { Skills } from './Skills';
import { History } from './Queues';
import { Audit, MemoryBody, Schedules, Settings } from './ReadScreens';
import { api, ApiError } from './api';
import type { Task } from './types';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const baseTask: Task = {
  id: 'aaaaaaaaaaaa',
  title: 'Research brief',
  goal: 'Compare onboarding flows',
  folders: [],
  limits: { minutes: 30, steps: 40, spend_usd: 1 },
  state: 'stopped',
  session_id: 's1',
  created: 1,
  started: 100,
  ended: 200,
  steps: 12,
  cost_usd: 0.25,
  cost_complete: false,
  report: '',
  reason: 'Time limit reached',
  last_step: '',
  outside: false
};

test('Tasks shows empty state, adds a new task to To start, and supports Resume with new limits', async () => {
  const list = vi.spyOn(api, 'tasks').mockResolvedValue({ tasks: [], max_running: 4 });
  const add = vi.spyOn(api, 'addTask').mockResolvedValue({ ...baseTask, state: 'proposed' });
  const resume = vi.spyOn(api, 'resumeTask').mockResolvedValue({ ...baseTask, state: 'queued' });

  const r = render(<Tasks tick={0} />);
  await waitFor(() => expect(r.getByText('No background tasks yet.')).toBeTruthy());

  fireEvent.input(r.getByLabelText('Title'), { target: { value: 'Draft brief' } });
  fireEvent.input(r.getByLabelText('What should it do?'), { target: { value: 'Write a 1-page summary' } });
  fireEvent.submit(r.getByLabelText('Title').closest('form')!);
  await waitFor(() => expect(add).toHaveBeenCalledWith('Draft brief', 'Write a 1-page summary'));

  list.mockResolvedValue({ tasks: [baseTask], max_running: 4 });
  r.rerender(<Tasks tick={1} />);
  await waitFor(() => expect(r.getByText('Research brief')).toBeTruthy());
  expect(r.container.textContent).toContain('one or more models have no price set');

  fireEvent.click(r.getByText('Resume…'));
  fireEvent.input(r.getByLabelText('Most steps'), { target: { value: '60' } });
  fireEvent.click(r.getByRole('button', { name: 'Resume' }));
  await waitFor(() => expect(resume).toHaveBeenCalledWith('aaaaaaaaaaaa', {
    minutes: 30,
    steps: 60,
    spend_usd: 1
  }));
});

test('Schedules renders the week strip, plain schedule, inputs, next run, last result and empty state', async () => {
  vi.spyOn(api, 'jobs').mockResolvedValue({
    jobs: [
      {
        name: 'Standup notes',
        cron: '0 9 * * 0-4',
        enabled: true,
        skill: 'standup',
        inputs: { team: 'platform' },
        next_fire_time: '2026-12-03T09:00:00+05:30',
        last_result: 'finished today 09:00'
      },
      {
        name: 'Invoice filing',
        cron: '0 10 1 * *',
        enabled: false,
        instruction: 'File monthly invoices',
        inputs: {},
        next_fire_time: null,
        last_result: null
      }
    ]
  });
  const r = render(<Schedules configFile="~/.config/atlas/config.toml" />);
  await waitFor(() => expect(r.getByText('Standup notes')).toBeTruthy());
  expect(r.getByLabelText('This week')).toBeTruthy();
  expect(r.container.querySelectorAll('.week .day')).toHaveLength(7);
  expect(r.container.textContent).toContain('Weekdays at 09:00');
  expect(r.container.textContent).toContain('team = “platform”');
  expect(r.container.textContent).toContain("Won't run while it's off");
  expect(r.container.textContent).toContain('~/.config/atlas/config.toml');

  cleanup();
  vi.spyOn(api, 'jobs').mockResolvedValue({ jobs: [] });
  const empty = render(<Schedules />);
  await waitFor(() => expect(empty.getByText('No scheduled jobs.')).toBeTruthy());
});

test('Skills shows How teaching works, card grid without headings inside buttons, and name = value dry run', async () => {
  vi.spyOn(api, 'skills').mockResolvedValue({
    skills: [{
      name: 'weekly-recap',
      description: 'Collects weekly notes',
      version: 3,
      enabled: true,
      available: true,
      reason: '',
      triggers: ['weekly recap'],
      allowed_tools: ['fs_read', 'fs_write']
    }]
  });
  vi.spyOn(api, 'skill').mockResolvedValue({
    rendered: '1. Read notes\n2. Draft recap',
    versions: [1, 2, 3],
    kind: 'steps',
    version: 3
  });
  const testRun = vi.spyOn(api, 'test').mockResolvedValue({
    dry_run: true,
    steps: [
      { tool: 'fs_read', args: { path: 'notes.md' }, verdict: 'allow', reason: 'Allowed by rules' },
      { tool: 'fs_write', args: { path: 'recap.md' }, verdict: 'ask', reason: 'Needs your OK' }
    ]
  });

  const teach = vi.fn();
  const r = render(<Skills teach={teach} />);
  await waitFor(() => expect(r.getByText('weekly-recap')).toBeTruthy());
  expect(r.getByText('How teaching works')).toBeTruthy();
  expect(r.container.querySelector('button h1, button h2, button h3, button h4')).toBeNull();

  fireEvent.click(r.getByRole('button', { name: 'Teach Atlas a skill' }));
  expect(teach).toHaveBeenCalledTimes(1);

  fireEvent.click(r.getByRole('button', { name: 'weekly-recap' }));
  await waitFor(() => expect(r.getByText('Try it without doing anything (dry run)')).toBeTruthy());

  fireEvent.input(r.getByLabelText(/Inputs, one per line/), { target: { value: 'week = 48\nteam = "core"' } });
  fireEvent.click(r.getByRole('button', { name: 'Dry run' }));
  await waitFor(() => expect(testRun).toHaveBeenCalledWith('weekly-recap', { week: '48', team: 'core' }));
  await waitFor(() => expect(r.getByText('would run by itself')).toBeTruthy());
  expect(r.getByText('would need your OK')).toBeTruthy();
  expect(r.container.textContent).toContain('A dry run is a prediction');
});

test('Memory displays full text with byte size and renders pending change as a Phase 2 approval card', async () => {
  const decide = vi.fn().mockResolvedValue(undefined);
  const r = render(<MemoryBody
    memory={{ text: '# Notes\n- Short replies', size: 24, proposal_pending: true }}
    pending={[{ id: 'm1', kind: 'memory_proposal', tool: 'memory_apply', preview: '+ - Bullet lists' }]}
    decide={decide}
  />);
  expect(r.getByText('Memory file · 24 bytes')).toBeTruthy();
  expect(r.container.querySelector('pre.memory-file')?.textContent).toBe('# Notes\n- Short replies');
  expect(r.container.querySelector('pre.diff')?.textContent).toBe('+ - Bullet lists');
  fireEvent.click(r.getByRole('button', { name: 'Save change' }));
  await waitFor(() => expect(decide).toHaveBeenCalledWith('m1', 'allow'));
});

test('History supports two-step delete, shows busy 409 error inline, and renders empty state', async () => {
  const remove = vi.fn()
    .mockRejectedValueOnce(new ApiError(409, 'session busy'))
    .mockResolvedValueOnce(undefined);
  const r = render(<History
    sessions={[{ id: 's1', title: 'Launch brief', updated: 1_764_000_000, message_count: 4 }]}
    runningSessions={{ s1: true }}
    remove={remove}
  />);
  expect(r.container.textContent).toContain('4 messages · working now');
  expect(r.getByRole('link', { name: 'Open' }).getAttribute('href')).toBe('#chat/s1');

  fireEvent.click(r.getByRole('button', { name: 'Delete' }));
  expect(remove).not.toHaveBeenCalled();
  const confirmGroup = r.getByRole('group', { name: 'Confirm deletion' });
  fireEvent.click(confirmGroup.querySelector('button.danger')!);
  await waitFor(() => expect(r.getByRole('alert').textContent).toContain("Can't delete it while Atlas is working"));

  fireEvent.click(confirmGroup.querySelector('button.danger')!);
  await waitFor(() => expect(remove).toHaveBeenCalledTimes(2));

  cleanup();
  const empty = render(<History sessions={[]} remove={async () => {}} />);
  expect(empty.getByText('No conversations yet.')).toBeTruthy();
});

test('Activity filters by exact action and decision, and Spending displays monthly budget meter', async () => {
  const auditSpy = vi.spyOn(api, 'audit').mockResolvedValue({
    records: [{ ts: 1_700_000_000, tool: 'shell_run', verdict: 'deny', ok: false, args: { command: '<str:8>' } }]
  });
  vi.spyOn(api, 'usage').mockResolvedValue({
    days: 30,
    total: { calls: 1, input: 100, cached: 20, output: 40, reasoning: 10, cost_usd: 0.05, cost_complete: true },
    by_day: [],
    models: [{
      model: 'gpt-5', local: false, priced: true,
      calls: 1, input: 100, cached: 20, output: 40, reasoning: 10, cost_usd: 0.05, cost_complete: true
    }],
    sources: [],
    sessions: []
  });

  const r = render(<Audit budget={{ budget_usd: 10, spend_usd: 4.82, complete: true, warn: false, reached: false }} />);
  await waitFor(() => expect(r.getByText('Running a program')).toBeTruthy());
  expect(r.container.textContent).toContain('$4.82 of $10.00');
  expect(r.container.textContent).toContain('blocked');
  expect(r.container.textContent).toContain('command: text (8 chars)');
  expect((r.container.querySelector('.meter span') as HTMLElement).style.width).toBe('48%');

  fireEvent.change(r.getByLabelText('Action'), { target: { value: 'fs_read' } });
  await waitFor(() => expect(auditSpy).toHaveBeenCalledWith({ tool: 'fs_read', limit: '50' }));
  fireEvent.change(r.getByLabelText('How it was decided'), { target: { value: 'deny' } });
  await waitFor(() => expect(auditSpy).toHaveBeenCalledWith({ tool: 'fs_read', verdict: 'deny', limit: '50' }));
});

test('Settings renders policy rule cards, surfaces, budget, structured field-test table and settings file', async () => {
  vi.spyOn(api, 'fieldtest').mockResolvedValue({
    no_results: false,
    summary: {
      'This Mac/unit': { total: 50, pass: 48, fail: 2, skip: 0, error: 0, pass_rate: 0.96, p50_ms: 1200, p95_ms: 4800 }
    }
  });
  vi.spyOn(api, 'browserSites').mockResolvedValue({ sites: [] });

  const r = render(<Settings
    policy={{
      mode: 'normal',
      config_file: '~/.config/atlas/config.toml',
      allowed_roots: ['~/Atlas/workspace'],
      deny_paths: ['~/.ssh'],
      protected_paths: ['MEMORY.md'],
      shell_allowlist: ['git', 'pytest'],
      app_allowlist: ['imsg'],
      allow_browser: true,
      browser_allowlist: ['docs.python.org'],
      security_enabled: false,
      surfaces: { allow_mutations: ['web', 'cli'], allow_security: ['cli'] },
      provider: 'ollama',
      model: 'llama3.1',
      secrets: { web_token: 'keychain', telegram_bot_token: 'env' }
    }}
    budget={{ budget_usd: 10, spend_usd: 2.5, complete: true, warn: false, reached: false }}
  />);

  await waitFor(() => expect(r.getByText('This Mac · unit')).toBeTruthy());
  const text = r.container.textContent || '';
  expect(text).toContain('~/.config/atlas/config.toml');
  expect(text).toContain('48 (96%)');
  expect(text).toContain('1.2 s');
  expect(text).toContain('4.8 s');
  expect(text).toContain('$10.00');
  expect(text).toContain("from your Mac's keychain");
  expect(text).toContain('from an environment setting');
  expect(text).toContain('Each site includes its subdomains');
  expect(text).not.toContain('Sandbox for programs');
});

test('every task state keeps its exact full goal and server limit bounds', async () => {
  const states = ['proposed', 'queued', 'running', 'waiting', 'done', 'stopped', 'failed'] as const;
  vi.spyOn(api, 'tasks').mockResolvedValue({
    tasks: states.map((state, i) => ({ ...baseTask, id: String(i), state, goal: `Full ${state} goal\nSecond line` })),
    max_running: 4
  });
  const r = render(<Tasks tick={0} />);
  await r.findByText('To start');
  expect([...r.container.querySelectorAll('pre.task-goal')].map(p => p.textContent))
    .toEqual(states.map(state => `Full ${state} goal\nSecond line`));
  const bounds = ['minutes', 'steps', 'spend'].map(field => {
    const input = r.container.querySelector(`#p-0-${field}`) as HTMLInputElement;
    return [input.min, input.max];
  });
  expect(bounds).toEqual([['1', '480'], ['1', '500'], ['0', '50']]);
});

test('calendar uses only actual next runs and schedule labels use APScheduler weekdays', async () => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(new Date(2026, 11, 2, 12));
  try {
    vi.spyOn(api, 'jobs').mockResolvedValue({ jobs: [
      { name: 'Daily', enabled: true, cron: '0 9 * * *', next_fire_time: new Date(2026, 11, 3, 9).toISOString() },
      { name: 'Monday', enabled: true, cron: '0 9 * * 0' },
      { name: 'Tuesday', enabled: true, cron: '0 9 * * 1' },
      { name: 'Weekend', enabled: true, cron: '0 9 * * 5,6' },
      { name: 'Custom', enabled: true, cron: '0,30 9-17 * * mon-fri' },
      { name: 'Disabled', enabled: false, cron: '0 9 * * *', next_fire_time: new Date(2026, 11, 3, 9).toISOString() }
    ] });
    const r = render(<Schedules />);
    await r.findByText('Daily');
    expect(r.container.querySelectorAll('.event')).toHaveLength(1);
    const event = r.container.querySelector('.event')!;
    expect(event.textContent).toBe('09:00 Daily');
    expect(event.parentElement?.querySelector('header')?.textContent).toBe('Thu3');
    expect(r.getByText('Mondays at 09:00')).toBeTruthy();
    expect(r.getByText('Tuesdays at 09:00')).toBeTruthy();
    expect(r.getByText('Weekends at 09:00')).toBeTruthy();
    expect(r.getByText('Custom timetable')).toBeTruthy();
    expect(r.getByText('0,30 9-17 * * mon-fri').closest('details')?.querySelector('summary')?.textContent)
      .toBe('Technical details');
  } finally {
    vi.useRealTimers();
  }
});

test('dry run shows readable exact inputs and invalid inputs cannot submit a request', async () => {
  vi.spyOn(api, 'skills').mockResolvedValue({ skills: [{
    name: 'recap', description: '', enabled: true, version: 1, available: true,
    reason: '', triggers: [], allowed_tools: []
  }] });
  vi.spyOn(api, 'skill').mockResolvedValue({ rendered: 'Read the notes', version: 1 });
  const dryRun = vi.spyOn(api, 'test').mockResolvedValue({ dry_run: true, steps: [{
    tool: 'fs_write', args: { path: 'recap.md', content: 'Exact draft\nSecond line' }, verdict: 'ask'
  }] });
  const r = render(<Skills teach={() => {}} />);
  fireEvent.click(await r.findByRole('button', { name: 'recap' }));
  fireEvent.input(await r.findByLabelText(/Inputs, one per line/), { target: { value: 'missing equals' } });
  fireEvent.click(r.getByRole('button', { name: 'Dry run' }));
  await r.findByRole('alert');
  expect(dryRun).not.toHaveBeenCalled();
  fireEvent.input(r.getByLabelText(/Inputs, one per line/), { target: { value: 'week = 48' } });
  fireEvent.click(r.getByRole('button', { name: 'Dry run' }));
  await r.findByText('would need your OK');
  expect(r.getByText('Path: recap.md').closest('details')).toBeNull();
  expect(r.getByText('Content: Exact draft Second line').textContent).toBe('Content: Exact draft\nSecond line');
  expect(r.container.textContent).toContain('A dry run is a prediction');
});

test('Settings understands real secret source names and Terminal permissions without exposing values', async () => {
  vi.spyOn(api, 'browserSites').mockResolvedValue({ sites: [] });
  vi.spyOn(api, 'fieldtest').mockResolvedValue({ no_results: false, summary: {
    'Mac/safety': { total: 2, pass: 1, fail: 1, skip: 0, failures: ['case_internal_name'], p50_ms: 20, p95_ms: 30 }
  } });
  const r = render(<Settings policy={{
    surfaces: { allow_mutations: ['web'], allow_security: [] },
    secrets: { OPENAI_API_KEY: 'keyring', ATLAS_WEB_TOKEN: 'env', OTHER_KEY: 'never-show-this-value' }
  }} />);
  await r.findByText('Mac · safety');
  expect(r.getByText('OpenAI key').nextElementSibling?.textContent).toContain("from your Mac's keychain");
  expect(r.getByText('Cockpit sign-in code').nextElementSibling?.textContent).toBe('from an environment setting');
  expect(r.container.textContent).not.toContain('never-show-this-value');
  expect(r.container.textContent).not.toContain('OPENAI_API_KEY');
  expect(r.getByText('Terminal').nextElementSibling?.textContent)
    .toContain("can run security tools when they're on");
  expect(r.getByText('Terminal').nextElementSibling?.textContent).toContain('Can approve changes');
  expect(r.getByText('case_internal_name', { exact: false }).closest('details')?.querySelector('summary')?.textContent)
    .toBe('Technical details');
});

test('activity retains Older pagination and arbitrary exact-action filters', async () => {
  const audit = vi.spyOn(api, 'audit')
    .mockResolvedValueOnce({ records: Array.from({ length: 50 }, (_, i) => ({ ts: 100 - i, tool: 'fs_read' })) })
    .mockResolvedValue({ records: [] });
  vi.spyOn(api, 'usage').mockResolvedValue({ days: 30, total: { calls: 0 } } as never);
  const r = render(<Audit />);
  await r.findAllByText('Reading a file');
  fireEvent.click(r.getByRole('button', { name: 'Older' }));
  await waitFor(() => expect(audit).toHaveBeenLastCalledWith({ limit: '50', before: '51' }));
  const input = r.getByLabelText('Exact action name');
  fireEvent.input(input, { target: { value: 'security_nuclei' } });
  fireEvent.submit(input.closest('form')!);
  await waitFor(() => expect(audit).toHaveBeenLastCalledWith({ tool: 'security_nuclei', limit: '50' }));
  expect((r.getByLabelText('Action') as HTMLSelectElement).value).toBe('security_nuclei');
});

test('missing task, job, skill and browser-site lists render empty states', async () => {
  vi.spyOn(api, 'tasks').mockResolvedValue({} as never);
  vi.spyOn(api, 'jobs').mockResolvedValue({} as never);
  vi.spyOn(api, 'skills').mockResolvedValue({} as never);
  vi.spyOn(api, 'browserSites').mockResolvedValue({} as never);
  vi.spyOn(api, 'fieldtest').mockResolvedValue({ no_results: false, summary: {} });
  const r = render(<><Tasks tick={0} /><Schedules /><Skills teach={() => {}} /><Settings policy={{}} /></>);
  await r.findByText('No background tasks yet.');
  await r.findByText('No scheduled jobs.');
  await r.findByText('No skills yet.');
  await r.findByText('No field-test results yet');
  await r.findByText('None yet. Atlas asks you before its browser uses a new one.');
});
