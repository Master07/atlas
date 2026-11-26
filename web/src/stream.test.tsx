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
