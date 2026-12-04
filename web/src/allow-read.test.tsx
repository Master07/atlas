import { render, fireEvent, cleanup, waitFor } from '@testing-library/preact';
import { test, expect, afterEach, vi } from 'vitest';
import { ApprovalCard } from './Chat';

afterEach(cleanup);

test('Allow reading only is on an act site card and not on a read card', async () => {
  const decide = vi.fn(async () => undefined);
  const act = render(<ApprovalCard
    approval={{
      id: 's1', kind: 'browser_site', tool: 'browser_allow_site',
      args: { site: 'example.test', level: 'act' }, reason: 'Giving Atlas a site needs your OK'
    } as never}
    decide={decide}
  />);
  fireEvent.click(act.getByRole('button', { name: 'Allow reading only' }));
  await waitFor(() => expect(decide).toHaveBeenCalledWith('s1', 'allow_read'));
  await waitFor(() => expect(act.container.textContent).toContain('Decision: Allowed for reading only'));
  expect(act.container.querySelector('.pill.ok')?.textContent).toContain('Allowed for reading only');
  expect(act.container.textContent).not.toContain('Not allowed');
  act.unmount();
  const read = render(<ApprovalCard
    approval={{
      id: 's2', kind: 'browser_site', tool: 'browser_allow_site',
      args: { site: 'example.test', level: 'read' }
    } as never}
    decide={async () => undefined}
  />);
  expect(read.queryByRole('button', { name: 'Allow reading only' })).toBeNull();
});
