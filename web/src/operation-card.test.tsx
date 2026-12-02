import { render, cleanup } from '@testing-library/preact';
import { test, expect, afterEach } from 'vitest';
import { ApprovalCard } from './Chat';
import { SandboxState } from './ToolReview';
afterEach(cleanup);

test('a network request card shows the full address and the data it would send', () => {
  const r = render(<ApprovalCard approval={{
    id: 'op', kind: 'tool_operation', tool: 'learned_lights', display_name: 'lights', operation: 'send data',
    target: 'http://127.0.0.1:9/lights/1?room=living', content: '{"brightness": 30}', args: {}
  } as never} decide={async () => {}} />);
  const text = r.container.textContent || '';
  expect(text).toContain('Address');
  expect(text).toContain('http://127.0.0.1:9/lights/1?room=living');
  expect(text).toContain('Exactly what it would send');
  expect(text).toContain('{"brightness": 30}');
});

test('extra protection wording does not contradict a network permission', () => {
  const r = render(<SandboxState sandbox={{state: 'on', reason: 'macOS deny-by-default sandbox-exec'} as never} />);
  expect(r.container.textContent).toContain('only through Atlas');
  expect(r.container.textContent).not.toContain('away from the network');
});
