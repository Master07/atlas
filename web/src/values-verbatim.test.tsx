import { render, cleanup } from '@testing-library/preact';
import { test, expect, afterEach } from 'vitest';
import { MessageView } from './Chat';
import { toolError } from './ToolLanguage';
afterEach(cleanup);

// The plain-English rule is for Atlas's own words. A tool's output and any value it carries are the user's data,
// and must be shown exactly as returned, or the chat misreports what happened.
test('tool output is shown verbatim, underscores and JSON included', () => {
  const output = 'my_var = 1\nreport_2026.txt\n{"total_due": 42}';
  const r = render(<MessageView
    message={{role: 'assistant', text: '', message_index: 1,
      tool_calls: [{id: 'c', tool: 'fs_read', args: {path: 'notes/my_file.txt'}}]} as never}
    results={[{role: 'tool', call_id: 'c', text: output, message_index: 2} as never]}
  />);
  expect(r.container.textContent).toContain('my_var = 1');
  expect(r.container.textContent).toContain('report_2026.txt');
  expect(r.container.textContent).toContain('{"total_due": 42}');
});

test('only Atlas internal names are translated in its own messages', () => {
  expect(toolError('learned_spending could not finish')).toBe('your spending tool could not finish');
  expect(toolError('tool_propose is waiting')).toBe('saving a new tool is waiting');
  expect(toolError('could not read notes/my_file.txt')).toBe('could not read notes/my_file.txt');
  expect(toolError('variable user_id is missing')).toBe('variable user_id is missing');
});
