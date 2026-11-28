import { afterEach, expect, test, vi } from 'vitest';
import { act, cleanup, fireEvent, render, waitFor } from '@testing-library/preact';
import { App } from './App';
import { api } from './api';
import { connect } from './store';
import { Skills } from './Skills';
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });
class Stream extends EventTarget {
  static current: Stream;
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  close = vi.fn();
  constructor() { super(); Stream.current = this; }
}
function setup() {
  history.replaceState(null, '', '#chat/s');
  vi.stubGlobal('EventSource', Stream);
  vi.spyOn(api, 'sessions').mockResolvedValue({ sessions: [] });
  vi.spyOn(api, 'health').mockResolvedValue({});
  vi.spyOn(api, 'policy').mockResolvedValue({});
  vi.spyOn(api, 'approvals').mockResolvedValue({ live: [], jobs: [], memory: [] });
}
test('a partial live timeline cannot hide later saved messages', async () => {
  setup();
  const session = vi.spyOn(api, 'session').mockResolvedValue({id: 's', messages: []});
  const r = render(<App />);
  await waitFor(() => expect(session).toHaveBeenCalled());
  act(() => void Stream.current.dispatchEvent(new MessageEvent('message', {data: JSON.stringify({
    id: 1, kind: 'message', session_id: 's', data: {role: 'user', text: 'first', message_index: 1}
  })})));
  session.mockResolvedValue({id: 's', messages: [
    {role: 'user', text: 'first', message_index: 1},
    {role: 'assistant', text: 'Recovered reply', message_index: 2}
  ]});
  act(() => void Stream.current.dispatchEvent(new MessageEvent('lagged', {data: JSON.stringify({
    id: 2, kind: 'lagged', session_id: 's', data: {}
  })})));
  await waitFor(() => expect(r.getByText('Recovered reply')).toBeTruthy());
  expect(r.getAllByText('first')).toHaveLength(1);
});

test('a successful approval cannot return while the next queue read is stale', async () => {
  setup();
  const approval = {id: 'a', session_id: 's', tool: 'fs_write', args: {path: 'x'}};
  vi.mocked(api.approvals).mockResolvedValue({live: [approval], jobs: [], memory: []});
  vi.spyOn(api, 'session').mockResolvedValue({id: 's', messages: []});
  vi.spyOn(api, 'decide').mockResolvedValue({ok: true});
  const r = render(<App />);
  const allow = await r.findByRole('button', {name: 'Allow this time'});
  expect(r.container.querySelector('.inspector')!.textContent).toContain('1 request needs your decision.');
  fireEvent.click(allow);
  await r.findByText('Decision: Allowed this time');
  expect(r.container.querySelector('.inspector')!.textContent).toContain('Nothing needs your attention.');
});

test('opening a session already running disables its composer', async () => {
  setup();
  vi.spyOn(api, 'session').mockResolvedValue({id: 's', messages: [], running: true} as never);
  const r = render(<App />);
  await waitFor(() => expect((r.getByLabelText('Ask Atlas') as HTMLTextAreaElement).disabled).toBe(true));
});

test.each([false, true])('approval stays at its tool before the reply (saved: %s)', async saved => {
  setup();
  const approval = {id: 'a', call_id: 'call', session_id: 's', tool: 'fs_write', args: {path: 'x'}};
  vi.mocked(api.approvals).mockResolvedValue({live: [approval], jobs: [], memory: []});
  const session = vi.spyOn(api, 'session').mockResolvedValue({id: 's', messages: saved ? [
    {role: 'assistant', text: '', message_index: 1,
      tool_calls: [{id: 'call', tool: 'fs_write', args: {path: 'x'}}]},
    {role: 'assistant', text: 'Final reply', message_index: 2}
  ] : []});
  vi.spyOn(api, 'decide').mockResolvedValue({ok: true});
  const r = render(<App />);
  await waitFor(() => expect(session).toHaveBeenCalled());
  if (!saved) {
    for (const [id, kind, data] of [
      [1, 'tool_start', {call_id: 'call', tool: 'fs_write', args: {path: 'x'}}],
      [2, 'message', {role: 'assistant', text: 'Final reply', message_index: 2}]
    ] as const) {
      act(() => void Stream.current.dispatchEvent(new MessageEvent(kind, {data: JSON.stringify({
        id, kind, session_id: 's', data
      })})));
    }
  }
  fireEvent.click(await r.findByRole('button', {name: 'Allow this time'}));
  await r.findByText('Decision: Allowed this time');
  const card = r.container.querySelector('.approval')!;
  const reply = r.getByText('Final reply');
  expect(card.compareDocumentPosition(reply) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(r.container.querySelectorAll('.approval')).toHaveLength(1);
});

test('operation follows the answered tool approval and is the last card', async () => {
  setup();
  const common = {call_id: 'call', session_id: 's', tool: 'learned_spending'};
  vi.spyOn(api, 'session').mockResolvedValue({id: 's', messages: [
    {role: 'assistant', text: '', tool_calls: [{id: 'call', tool: 'learned_spending', args: {}}]}
  ]});
  vi.mocked(api.approvals).mockResolvedValue({live: [{...common, id: 'use', kind: 'learned_call'}],
    jobs: [], memory: []});
  vi.spyOn(api, 'decide').mockResolvedValue({ok: true});
  const r = render(<App />);
  fireEvent.click(await r.findByRole('button', {name: 'Allow this time'}));
  await r.findByText('Decision: Allowed this time');
  act(() => void Stream.current.dispatchEvent(new MessageEvent('message', {data: JSON.stringify({
    id: 20, kind: 'approval', session_id: 's', data: {...common, id: 'operation', kind: 'tool_operation'}
  })})));
  await waitFor(() => expect(r.container.querySelectorAll('article.approval')).toHaveLength(2));
  expect(r.container.querySelectorAll('article.approval')[1].classList.contains('resolved')).toBe(false);
});
