import { render, cleanup } from '@testing-library/preact';
import { test, expect, afterEach } from 'vitest';
import { ApprovalCard } from './Chat';
import { Schedules } from './ReadScreens';
import { api } from './api';
import { vi } from 'vitest';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

test('a job card names the job and not a name from the arguments', () => {
  const r = render(<ApprovalCard
    approval={{
      id: 'j1',
      tool: 'shell_run',
      surface: 'schedule',
      job_name: 'Morning notes',
      args: { job: '<str:7>', command: '<str:4>' },
      reason: 'requires confirmation'
    } as never}
    queue
    queueKind="jobs"
    decide={async () => undefined}
  />);
  const heading = r.getByRole('heading', { level: 3 });
  expect(heading.textContent).toContain('Morning notes');
  expect(heading.textContent).toContain('Run a program');
  expect(heading.textContent).not.toContain('Payroll');
  expect(r.container.textContent).not.toContain('requires confirmation');
});

test('a job card shows the question exactly as it was sent', () => {
  const question = 'Run this program: echo hi_there\n"quoted" in /tmp/notes_dir?';
  const r = render(<ApprovalCard
    approval={{
      id: 'j2',
      tool: 'shell_run',
      surface: 'schedule',
      job_name: 'Morning notes',
      question,
      args: { command: '<str:12>', cwd: '<str:14>' },
      reason: 'requires confirmation',
    } as never}
    queue
    queueKind="jobs"
    decide={async () => undefined}
  />);
  expect(r.container.querySelector('.approval-question')?.textContent).toBe(question);
});

test('a scheduled file write and a message show every value on the card', () => {
  const write = render(<ApprovalCard
    approval={{
      id: 'w1',
      tool: 'fs_write',
      surface: 'schedule',
      job_name: 'Morning notes',
      question: 'Save this text to /work/report.txt?',
      args: {
        path: '/work/report.txt',
        content: 'the quarterly numbers',
        overwrite: false
      }
    } as never}
    queue
    queueKind="jobs"
    decide={async () => undefined}
  />);
  const writeArgs = [...write.container.querySelectorAll('[data-arg]')];
  expect(writeArgs.map(node => node.getAttribute('data-arg')).sort()).toEqual(['content', 'overwrite', 'path']);
  expect(writeArgs.find(node => node.getAttribute('data-arg') === 'content')?.textContent)
    .toBe('the quarterly numbers');
  expect(writeArgs.find(node => node.getAttribute('data-arg') === 'overwrite')?.textContent).toBe('false');
  expect(writeArgs.find(node => node.getAttribute('data-arg') === 'path')?.textContent).toBe('/work/report.txt');
  write.unmount();

  const message = render(<ApprovalCard
    approval={{
      id: 'm1',
      tool: 'imessage_send',
      surface: 'schedule',
      job_name: 'Morning notes',
      question: 'Send a Messages text to Ada?',
      args: { to: 'Ada', text: 'meet at the station\nbring the notes', service: 'auto' }
    } as never}
    queue
    queueKind="jobs"
    decide={async () => undefined}
  />);
  const messageArgs = [...message.container.querySelectorAll('[data-arg]')];
  expect(messageArgs.map(node => node.getAttribute('data-arg')).sort()).toEqual(['service', 'text', 'to']);
  expect(messageArgs.find(node => node.getAttribute('data-arg') === 'text')?.textContent)
    .toBe('meet at the station\nbring the notes');
  message.unmount();

  const secret = 'sk-' + 'c'.repeat(24);
  const masked = render(<ApprovalCard
    approval={{
      id: 's1',
      tool: 'fs_write',
      surface: 'schedule',
      job_name: 'Morning notes',
      question: 'Save this text to /work/report.txt?',
      args: { path: '/work/report.txt', content: '*'.repeat(secret.length), overwrite: true }
    } as never}
    queue
    queueKind="jobs"
    decide={async () => undefined}
  />);
  expect(masked.container.textContent).not.toContain(secret);
  expect(masked.container.querySelector('[data-arg="content"]')?.textContent).toBe('*'.repeat(secret.length));
  expect(masked.container.querySelector('[data-arg="path"]')?.textContent).toBe('/work/report.txt');
});

test('every scheduled card kind names the job in one place', () => {
  const kinds = [
    { kind: undefined, tool: 'shell_run' },
    { kind: 'learned_call', tool: 'learned_notes', display_name: 'notes' },
    { kind: 'tool_operation', tool: 'learned_notes', display_name: 'notes', operation: 'write a file', target: 'notes.txt' },
    { kind: 'tool_propose', tool: 'tool_propose', args: { name: 'notes' } },
    { kind: 'browser_action', tool: 'browser_click', operation: 'click', target: 'Save' },
    { kind: 'browser_site', tool: 'browser_allow_site', args: { site: 'example.test', level: 'read' } },
    { kind: 'memory_proposal', tool: 'memory_apply', preview: '+\n+a new fact\n' }
  ] as const;
  for (const extra of kinds) {
    const r = render(<ApprovalCard
      approval={{
        id: 'job-' + (extra.kind || 'plain'),
        surface: 'schedule',
        job_name: 'Morning notes',
        args: {},
        ...extra
      } as never}
      queue
      queueKind={extra.kind === 'memory_proposal' ? 'memory' : 'jobs'}
      decide={async () => undefined}
    />);
    const origin = r.container.querySelector('header .faint');
    expect(origin?.textContent, String(extra.kind)).toContain('Morning notes');
    r.unmount();
  }
});

test('a job line says Waiting for you only while an approval is pending', async () => {
  vi.spyOn(api, 'jobs').mockResolvedValue({
    jobs: [
      { name: 'Morning notes', cron: '0 9 * * *', enabled: true, waiting: ['j1'], instruction: 'Summarise' },
      { name: 'Evening notes', cron: '0 18 * * *', enabled: true, waiting: [] }
    ]
  });
  const r = render(<Schedules />);
  const link = await r.findByRole('link', { name: 'Waiting for you' });
  expect(link.getAttribute('href')).toBe('#approvals/jobs');
  expect(r.getAllByRole('link', { name: 'Waiting for you' })).toHaveLength(1);
});
