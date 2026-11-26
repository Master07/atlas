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
  fireEvent.click(await r.findByRole('button', {name: 'Allow once'}));
  await r.findByText('Decision: Allowed once');
  expect(r.container.querySelector('.inspector')!.textContent).toContain('0 waiting');
});

test('opening a session already running disables its composer', async () => {
  setup();
  vi.spyOn(api, 'session').mockResolvedValue({id: 's', messages: [], running: true} as never);
  const r = render(<App />);
  await waitFor(() => expect((r.getByLabelText('Ask Atlas') as HTMLTextAreaElement).disabled).toBe(true));
});
