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
  onerror: ((event?: Event) => void) | null = null;
  close = vi.fn();
  constructor() { super(); Stream.current = this; }
}
test('a named "error" SSE event reaches the reducer like any other kind', () => {
  vi.stubGlobal('EventSource', Stream);
  const receive = vi.fn();
  const stop = connect(receive, vi.fn(), vi.fn());
  const envelope = { id: 9, kind: 'error', session_id: 's', data: { error: 'boom', category: 'auth' } };
  Stream.current.dispatchEvent(new MessageEvent('error', { data: JSON.stringify(envelope) }));
  expect(receive).toHaveBeenCalledWith(envelope);
  stop();
});
test('a server "error" event delivered to onerror (as a real browser would) is not treated as a connection failure', () => {
  // A real EventSource invokes `onerror` for BOTH a genuine connection
  // failure (a plain Event) and a server-sent named "error" event (a
  // MessageEvent) — they share the same event type. Only the former should
  // trigger the reconnect/backoff path.
  vi.stubGlobal('EventSource', Stream);
  const reload = vi.fn();
  const receive = vi.fn();
  const stop = connect(receive, reload, vi.fn());
  const envelope = { id: 9, kind: 'error', session_id: 's', data: { error: 'boom', category: 'auth' } };
  Stream.current.onerror!(new MessageEvent('error', { data: JSON.stringify(envelope) }));
  expect(Stream.current.close).not.toHaveBeenCalled();
  expect(reload).not.toHaveBeenCalled();
  // A genuine connection failure (no event, as the other tests here already
  // simulate) still reconnects.
  Stream.current.onerror!();
  expect(Stream.current.close).toHaveBeenCalled();
  expect(reload).toHaveBeenCalledTimes(1);
  stop();
});
function setup() {
  history.replaceState(null, '', '#chat/s');
  vi.stubGlobal('EventSource', Stream);
  vi.spyOn(api, 'sessions').mockResolvedValue({ sessions: [] });
  vi.spyOn(api, 'health').mockResolvedValue({});
  vi.spyOn(api, 'policy').mockResolvedValue({});
  vi.spyOn(api, 'approvals').mockResolvedValue({ live: [], jobs: [], memory: [] });
}
test('a closed stream and its delayed health check cannot affect the next login', async () => {
  vi.stubGlobal('EventSource', Stream);
  let finish!: (r: Response) => void;
  vi.stubGlobal('fetch', vi.fn(() => new Promise<Response>(resolve => { finish = resolve; })));
  const unauthorized = vi.fn();
  const receive = vi.fn();
  const stop = connect(receive, vi.fn(), unauthorized);
  Stream.current.onerror!();
  stop();
  Stream.current.dispatchEvent(new MessageEvent('message', {data: '{"id":1}'}));
  finish(new Response('{}', {status: 401}));
  await Promise.resolve();
  expect(unauthorized).not.toHaveBeenCalled();
  expect(receive).not.toHaveBeenCalled();
});
