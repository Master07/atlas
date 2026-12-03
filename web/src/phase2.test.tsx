import { afterEach, expect, test, vi } from 'vitest';
import { act, cleanup, fireEvent, render, waitFor } from '@testing-library/preact';
import { App } from './App';
import { ApprovalCard, ToolChip } from './Chat';
import { Approvals } from './Queues';
import { api } from './api';
import type { Approval, LifecycleState, Session } from './types';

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
  budget: { budget_usd: 10, spend_usd: 2.5, complete: true, warn: false, reached: false }
};

function setupApp(opts: {
  hash?: string;
  sessions?: Session[];
  policy?: Record<string, unknown>;
  approvals?: { live: Approval[]; jobs: Approval[]; memory: Approval[] };
  lifecycle?: LifecycleState;
} = {}) {
  history.replaceState(null, '', opts.hash || '#chat');
  Stream.instances = [];
  vi.stubGlobal('EventSource', Stream);
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{}', { status: 200 })));
  vi.spyOn(api, 'sessions').mockResolvedValue({ sessions: opts.sessions ?? [] });
  vi.spyOn(api, 'health').mockResolvedValue({ ok: true, model: 'llama3.1' });
  vi.spyOn(api, 'policy').mockResolvedValue(opts.policy ?? { mode: 'normal' });
  vi.spyOn(api, 'approvals').mockResolvedValue(opts.approvals ?? { live: [], jobs: [], memory: [] });
  vi.spyOn(api, 'browserState').mockResolvedValue({ open: false, taken_over: false, url: null });
  vi.spyOn(api, 'lifecycle').mockResolvedValue(opts.lifecycle ?? okLifecycle);
  vi.spyOn(api, 'tasks').mockResolvedValue({ tasks: [], max_running: 4 });
  return render(<App />);
}

test('Home shows floating face, workspace fallback, hidden recents when empty, and suggestion cards', async () => {
  const create = vi.spyOn(api, 'create').mockResolvedValue({ id: 'new-1' });
  const run = vi.spyOn(api, 'run').mockResolvedValue({ run_id: 'r1' });
  vi.spyOn(api, 'session').mockResolvedValue({ id: 'new-1', messages: [] });

  const r = setupApp();
  await waitFor(() => expect(r.getByText('Your space is ready')).toBeTruthy());
  expect(r.getByText('What shall we work on?')).toBeTruthy();
  expect(r.container.querySelector('#home .being.happy')).toBeTruthy();
  expect(r.container.textContent).toContain('Atlas works in your workspace folder.');
  expect(r.container.querySelector('.recents')).toBeNull();
  expect(r.container.querySelectorAll('.starter')).toHaveLength(4);

  // The microphone button is live (phase 8), and asks for nothing until it is tapped. This test's
  // browser has no recording API, so tapping it shows the plain "can't record" sentence.
  const mic = r.getByLabelText('Record a voice message') as HTMLButtonElement;
  expect(mic.disabled).toBe(false);
  fireEvent.click(mic);
  await waitFor(() => expect(r.getByRole('alert').textContent)
    .toBe("This browser can't record. Try a current Chrome, Edge, Firefox or Safari."));

  // Clicking a suggestion fills the message box.
  fireEvent.click(r.getByText('Summarise my files'));
  const box = r.getByLabelText('Message Atlas') as HTMLTextAreaElement;
  expect(box.value).toBe('Summarise the files in my workspace folder.');

  // Submitting from Home creates a session and runs the message.
  fireEvent.submit(box.form!);
  await waitFor(() => expect(create).toHaveBeenCalledTimes(1));
  await waitFor(() => expect(run).toHaveBeenCalledWith('new-1', 'Summarise the files in my workspace folder.'));
});

test('Home shows real workspace when available, recent sessions, and Teach Atlas a skill starts a chat', async () => {
  const create = vi.spyOn(api, 'create').mockResolvedValue({ id: 'teach-1' });
  vi.spyOn(api, 'session').mockResolvedValue({ id: 'teach-1', messages: [] });
  const r = setupApp({
    policy: { mode: 'normal', workspace: '~/Atlas/workspace' },
    sessions: [
      { id: 's1', title: 'Launch brief research', updated: 1_764_000_000, message_count: 5 },
      { id: 's2', title: 'Organise Downloads', updated: 1_764_000_100, message_count: 3 }
    ]
  });
  await waitFor(() => expect(r.container.querySelector('.recents')).toBeTruthy());
  expect(r.container.textContent).toContain('~/Atlas/workspace');
  expect(r.getByText('Launch brief research')).toBeTruthy();
  expect(r.getByText('Organise Downloads')).toBeTruthy();

  fireEvent.click(r.getByText('Teach Atlas a skill'));
  await waitFor(() => expect(create).toHaveBeenCalledTimes(1));
  await waitFor(() => {
    const box = r.getByLabelText('Message Atlas') as HTMLTextAreaElement;
    expect(box.value).toBe('Teach me a skill: ');
  });
});

test('conversation shows step statuses, verbatim output, skill markers without version, and errors', async () => {
  vi.spyOn(api, 'session').mockResolvedValue({ id: 's1', messages: [] });
  const r = setupApp({ hash: '#chat/s1' });
  await waitFor(() => expect(Stream.instances.length).toBeGreaterThan(0));
  const emit = (id: number, kind: string, data: Record<string, unknown>) => act(() => {
    Stream.instances[0].dispatchEvent(new MessageEvent(kind, {
      data: JSON.stringify({ id, kind, session_id: 's1', data })
    }));
  });

  emit(1, 'skill_start', { name: 'Research brief', version: 3 });
  emit(2, 'tool_start', { call_id: 'c1', tool: 'fs_read', args: { path: 'notes.md' } });
  emit(3, 'tool_end', { call_id: 'c1', ok: true, output: 'exact_raw_text', duration_ms: 12 });
  emit(4, 'tool_start', { call_id: 'c2', tool: 'web_fetch', args: { url: 'https://a.test' } });
  emit(5, 'tool_end', { call_id: 'c2', ok: false, output: 'Timed out' });
  emit(6, 'skill_end', { name: 'Research brief', version: 3 });
  emit(7, 'error', { error: 'Model timed out' });

  expect(r.container.textContent).toContain('Using the skill “Research brief”');
  expect(r.container.textContent).toContain('Finished the skill “Research brief”');
  expect(r.container.textContent).not.toContain('v3');
  const statuses = [...r.container.querySelectorAll('.step-status')].map(n => n.textContent);
  expect(statuses).toEqual(['done', 'error']);
  expect(r.container.querySelector('.step pre')?.textContent).toBe('exact_raw_text');
  // Internal tool names appear only inside Technical details.
  const firstStep = r.container.querySelector('.step')!;
  const tech = firstStep.querySelector('.step-tech')?.textContent || '';
  expect(tech).toContain('fs_read');
  expect((firstStep.textContent || '').replace(tech, '')).not.toContain('fs_read');
  expect(r.getByRole('alert').textContent).toContain('Model timed out');
});

test('ToolChip reports running status when not yet finished', () => {
  const r = render(<ToolChip tool={{ call_id: 'c', tool: 'fs_list', args: { path: '.' } }} />);
  expect(r.container.querySelector('.step-status')?.textContent).toBe('running');
});

test('tool_operation shows target, in-workspace, content, and 2,000-char note only when truncated', () => {
  const base: Approval = {
    id: 'op1',
    kind: 'tool_operation',
    tool: 'learned_scorer',
    display_name: 'Page scorer',
    operation: 'write a file',
    target: 'scores.md',
    in_workspace: true,
    content: '# Scores\n10/10',
    content_truncated: false,
    grantable: true
  };
  const r = render(<ApprovalCard approval={base} decide={async () => {}} />);
  expect(r.container.textContent).toContain('scores.md');
  expect(r.container.textContent).toContain('in your workspace');
  expect(r.container.querySelector('pre')?.textContent).toBe('# Scores\n10/10');
  expect(r.container.textContent).not.toContain('2,000');
  expect(r.queryByRole('button', { name: 'Allow for this conversation' })).toBeNull();

  r.rerender(<ApprovalCard approval={{ ...base, content_truncated: true }} decide={async () => {}} />);
  expect(r.container.textContent).toContain('Only the first 2,000 characters are shown.');
});

test('browser_site shows requested level as plain text with no level selector', () => {
  const r = render(<ApprovalCard approval={{
    id: 'bs1',
    kind: 'browser_site',
    tool: 'browser_allow_site',
    args: { site: 'height.app', level: 'read' },
    preview: 'Let Atlas read height.app in its browser.',
    grantable: false
  }} decide={async () => {}} />);
  expect(r.container.textContent).toContain('height.app (and its subdomains)');
  expect(r.container.textContent).toContain('Read: only look at pages');
  expect(r.container.querySelector('select, input[type="radio"]')).toBeNull();
});

test('ApprovalUrls marks every query value when tainted and unmarks when not tainted', () => {
  const approval: Approval = {
    id: 'u1',
    tool: 'web_fetch',
    tainted: true,
    query_has_tainted_text: true,
    url_parts: {
      url: {
        scheme: 'https',
        host: 'stats.example',
        port: null,
        path: '/c',
        query: [['ref', 'atlas'], ['notes', 'draft']]
      }
    }
  };
  const r = render(<ApprovalCard approval={approval} decide={async () => {}} />);
  const marks = [...r.container.querySelectorAll('.urlparts mark')].map(n => n.textContent);
  expect(marks).toEqual(['atlas', 'draft']);

  r.rerender(<ApprovalCard approval={{ ...approval, query_has_tainted_text: false }} decide={async () => {}} />);
  expect(r.container.querySelectorAll('.urlparts mark')).toHaveLength(0);
});

test('skill_propose, memory diff, scheduled job, and screenshot approval cards keep real content', () => {
  const r = render(<>
    <ApprovalCard approval={{
      id: 'sk1',
      tool: 'skill_propose',
      args: { name: 'research-brief' },
      preview: '1. Read notes',
      grantable: true
    }} decide={async () => {}} />
    <ApprovalCard approval={{
      id: 'mem1',
      kind: 'memory_proposal' as Approval['kind'],
      tool: 'memory_apply',
      preview: '+ - Weekly updates use three headings.'
    }} queueKind="memory" queue decide={async () => {}} />
    <ApprovalCard approval={{
      id: 'job1',
      tool: 'fs_write',
      surface: 'schedule',
      args: { path: '<str:14>', content: '<str:80>' }
    }} queueKind="jobs" queue decide={async () => {}} />
    <ApprovalCard approval={{
      id: 'sc1',
      tool: 'screen_capture'
    }} decide={async () => {}} />
  </>);
  expect(r.getByRole('button', { name: 'Save skill' })).toBeTruthy();
  expect(r.container.querySelector('pre.diff')?.textContent).toBe('+ - Weekly updates use three headings.');
  expect(r.getByRole('button', { name: 'Save change' })).toBeTruthy();
  expect(r.container.textContent).toContain('only the kind of each detail');
  expect(r.container.textContent).toContain('text (14 chars)');
  expect(r.container.textContent).toContain('Atlas saves a picture of your screen.');
  expect(r.queryByRole('button', { name: 'Allow for this conversation' })).toBeNull();
});

test('Waiting for you splits live queue into Conversations and Background tasks, supports arrow keys and hashes', () => {
  const convReq: Approval = {
    id: 'c1',
    tool: 'fs_write',
    session_id: 's1',
    args: { path: 'a.md' },
    grantable: true
  };
  const taskReq: Approval = {
    id: 't1',
    tool: 'fs_write',
    task_id: 'bbbbbbbbbbbb',
    task_title: 'Tidy Downloads',
    args: { path: 'b.md' },
    grantable: false
  };
  const jobReq: Approval = { id: 'j1', tool: 'fs_write', args: { path: '<str:5>' } };
  const memReq: Approval = { id: 'm1', tool: 'memory_apply', preview: '+ fact' };

  const r = render(<Approvals
    subTab="task"
    sessions={[{ id: 's1', title: 'Launch brief', updated: 1, message_count: 2 }]}
    queues={{ live: [convReq, taskReq], jobs: [jobReq], memory: [memReq] }}
    decide={async () => {}}
  />);

  const tabs = r.getAllByRole('tab');
  expect(tabs.map(t => t.textContent?.trim())).toEqual([
    'Conversations 1',
    'Background tasks 1',
    'Scheduled jobs 1',
    'Memory 1'
  ]);
  expect(tabs[1].getAttribute('aria-selected')).toBe('true');
  expect(r.container.textContent).toContain('From background task: Tidy Downloads');

  // ArrowRight moves to Scheduled jobs and focuses that tab without focus theft.
  tabs[1].focus();
  fireEvent.keyDown(tabs[1], { key: 'ArrowRight' });
  expect(tabs[2].getAttribute('aria-selected')).toBe('true');
  expect(document.activeElement).toBe(tabs[2]);
  expect(location.hash).toBe('#approvals/jobs');

  // ArrowRight again moves to Memory.
  fireEvent.keyDown(tabs[2], { key: 'ArrowRight' });
  expect(tabs[3].getAttribute('aria-selected')).toBe('true');
  expect(location.hash).toBe('#approvals/memory');

  // ArrowRight wraps to Conversations, showing session title and session grant.
  fireEvent.keyDown(tabs[3], { key: 'ArrowRight' });
  expect(tabs[0].getAttribute('aria-selected')).toBe('true');
  expect(location.hash).toBe('#approvals/conv');
  expect(r.container.textContent).toContain('Conversation: Launch brief');
  expect(r.getByRole('button', { name: 'Allow for this conversation' })).toBeTruthy();
});

test('Waiting for you shows empty state and handles missing server lists defensively', () => {
  const r = render(<Approvals
    queues={{} as never}
    decide={async () => {}}
  />);
  expect(r.container.textContent).toContain('Nothing is waiting for you.');
});
