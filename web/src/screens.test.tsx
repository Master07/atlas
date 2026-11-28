import { render, cleanup, fireEvent } from '@testing-library/preact';
import { test, expect, afterEach } from 'vitest';
import { History, Approvals } from './Queues';
const payload = '<img src=x onerror=bad()><script>bad()</script>';
afterEach(cleanup);
test('session title and queued preview are literal; memory has no session grant', () => {
  const a = {
    id: 'x',
    tool: payload,
    preview: payload,
    args: {
      text: payload
    },
    grantable: true
  };
  const {
    container,
    getByRole
  } = render(<>
    <History
      sessions={[{
        id: 's',
        title: payload,
        updated: 1,
        message_count: 2
      }]}
      remove={async () => {}}
    />
    <Approvals
      queues={{
        live: [],
        jobs: [],
        memory: [a]
      }}
      decide={async () => {}}
    />
  </>);
  fireEvent.click(getByRole('tab', {
    name: /Memory/
  }));
  expect(container.querySelector('img,script')).toBeNull();
  expect(container.textContent).toContain(payload);
  expect(container.textContent).not.toContain('Allow for this conversation');
  expect(getByRole('button', {
    name: 'Allow'
  })).toBeTruthy();
});
import { SkillBody } from './Skills';
test('skill body and dry run fields are escaped', () => {
  const {
    container
  } = render(<SkillBody
    body={payload}
    steps={[{
      tool: payload,
      args: {
        x: payload
      },
      verdict: 'ask',
      reason: payload
    }]}
  />);
  expect(container.querySelector('img,script')).toBeNull();
  expect(container.textContent).toContain(payload);
  expect(container.textContent).toContain('Dry run: nothing was executed');
});
import { MemoryBody, AuditTable, SettingsBody } from './ReadScreens';
test('memory, audit fields, settings and argument shapes stay text', () => {
  const {
    container
  } = render(<>
    <MemoryBody memory={{
      text: payload,
      size: 123,
      proposal_pending: true
    }} />
    <AuditTable records={[{
      ts: 1,
      session_id: payload,
      surface: payload,
      tool: payload,
      verdict: payload,
      approval: payload,
      error: payload,
      args: {
        x: payload
      }
    }]} />
    <SettingsBody
      policy={{
        mode: payload,
        secrets: {
          web_token: payload
        }
      }}
      summary={{
        summary: {
          x: payload
        },
        no_results: false
      }}
    />
  </>);
  expect(container.querySelector('img,script')).toBeNull();
  expect(container.textContent).toContain(payload);
});
import { vi } from 'vitest';
import { waitFor } from '@testing-library/preact';
import { Skills } from './Skills';
import { api } from './api';
afterEach(() => vi.restoreAllMocks());
test('skill metadata including validation errors stays literal', async () => {
  vi.spyOn(api, 'skills').mockResolvedValue({
    skills: [{
      name: payload,
      description: payload,
      version: 1,
      enabled: false,
      available: false,
      reason: payload,
      triggers: [payload],
      allowed_tools: [payload],
      error: payload
    }]
  });
  const r = render(<Skills teach={() => {}} />);
  await waitFor(() => expect(r.getAllByText(payload).length).toBeGreaterThan(2));
  expect(r.container.querySelector('img,script')).toBeNull();
});
test('stale approval reason is shown inline', async () => {
  const {
    ApiError
  } = await import('./api');
  const r = render(<Approvals
    queues={{
      live: [],
      jobs: [{
        id: 'stale',
        preview: payload
      }],
      memory: []
    }}
    decide={async () => {
      throw new ApiError(409, 'The proposal changed. Review it again.');
    }}
  />);
  fireEvent.click(r.getByRole('tab', {
    name: /Jobs/
  }));
  fireEvent.click(r.getByRole('button', {
    name: 'Allow'
  }));
  await waitFor(() => expect(r.getByRole('alert').textContent).toContain('The proposal changed. Review it again.'));
});
test('settings renders roots and allowlists as readable lists', () => {
  const r = render(<SettingsBody
    policy={{
      allowed_roots: ['/workspace', '/extra'],
      shell_allowlist: ['echo', 'cat']
    }}
    summary={undefined}
  />);
  const items = [...r.container.querySelectorAll('li')].map(n => n.textContent);
  expect(items).toEqual(['/workspace', '/extra', 'echo', 'cat']);
  expect(r.container.textContent).not.toContain('[\n');
});
test('audit time is compact and carries the full date in its tooltip', () => {
  const r = render(<AuditTable records={[{
    ts: 1700000000
  }]} />);
  const time = r.container.querySelector('time')!;
  expect(time.textContent).toMatch(/^\d{2}:\d{2}:\d{2}$/);
  expect(time.title).toBe(new Date(1700000000000).toLocaleString());
  expect(r.container.querySelector('table')!.classList.contains('audit-table')).toBe(true);
});
import { Schedules } from './ReadScreens';
test('schedules screen loads schedule, instruction and last result', async () => {
  vi.spyOn(api, 'jobs').mockResolvedValue({
    jobs: [{
      name: 'Nightly summary',
      cron: '0 2 * * *',
      instruction: 'Summarize notes',
      last_result: 'Complete',
      enabled: true
    }]
  });
  const r = render(<Schedules />);
  await waitFor(() => expect(r.getByText('Nightly summary')).toBeTruthy());
  expect(r.getByText('Summarize notes')).toBeTruthy();
  expect(r.getByText('Complete')).toBeTruthy();
});

import {Memory, Audit, Settings} from './ReadScreens';
test('memory screen loads and displays its document', async () => {
  vi.spyOn(api, 'memory').mockResolvedValue({text: 'Remember this note', size: 18, proposal_pending: false});
  const r = render(<Memory />);
  await waitFor(() => expect(r.getByText('Remember this note')).toBeTruthy());
});
test('audit screen loads and displays records', async () => {
  vi.spyOn(api, 'audit').mockResolvedValue({records: [{tool: 'fs_read', verdict: 'allow'}]});
  const r = render(<Audit />);
  await waitFor(() => expect(r.getByText('fs_read')).toBeTruthy());
});
test('settings screen loads the field-test summary', async () => {
  vi.spyOn(api, 'fieldtest').mockResolvedValue({summary: {}, no_results: true});
  const r = render(<Settings policy={{mode: 'readonly'}} />);
  await waitFor(() => expect(r.getByText('No field-test results yet')).toBeTruthy());
  expect(r.getByText('readonly')).toBeTruthy();
});


test('skill front matter preserves exact text separately from safe Markdown body', () => {
  const header = '---\nname: test\nsteps:\n  - tool: fs_read\n---\n';
  const r = render(<SkillBody body={header + 'A **separate** body <script>bad()</script>'} steps={null} />);
  expect(r.container.querySelector('.skill-frontmatter')?.textContent).toBe(header);
  expect(r.container.querySelector('.markdown p')?.textContent).toContain('A separate body');
  expect(r.container.querySelector('script')).toBeNull();
});
