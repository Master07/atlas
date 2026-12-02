import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, render } from '@testing-library/preact';
import { ApprovalCard } from './Chat';
afterEach(cleanup);
test('operation review leads with its target and content, with two decisions', () => {
  const r = render(<ApprovalCard approval={{id: 'op', kind: 'tool_operation' as never,
    tool: 'learned_spending', display_name: 'spending', operation: 'write a file',
    target: 'reports/spending.txt', in_workspace: true, content: '<hello>', grantable: true}}
    decide={vi.fn()} />);
  expect(r.getByRole('heading', {name: 'Your spending tool wants to write a file'})).toBeTruthy();
  expect(r.getByText('reports/spending.txt')).toBeTruthy();
  expect(r.getByText('in your workspace')).toBeTruthy();
  expect(r.getByText('Exactly what it would write')).toBeTruthy();
  expect(r.getByText('<hello>')).toBeTruthy();
  expect(r.getAllByRole('button')).toHaveLength(2);
});
