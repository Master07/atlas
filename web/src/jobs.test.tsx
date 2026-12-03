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
