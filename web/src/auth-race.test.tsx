import { afterEach, expect, test, vi } from 'vitest';
import { api, request } from './api';
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); });
test('an old read cannot expire a new authenticated cockpit', async () => {
  let finish!: (r: Response) => void;
  vi.stubGlobal('fetch', vi.fn((path: string) => path.endsWith('/login')
    ? Promise.resolve(new Response('{}'))
    : new Promise<Response>(resolve => { finish = resolve; })));
  const unauthorized = vi.fn();
  window.addEventListener('atlas:unauthorized', unauthorized);
  try {
    const old = request('sessions').catch(e => e);
    await api.login('B');
    finish(new Response('{}', {status: 401}));
    await old;
    expect(unauthorized).not.toHaveBeenCalled();
  } finally {
    window.removeEventListener('atlas:unauthorized', unauthorized);
  }
});

import { act, cleanup, render } from '@testing-library/preact';
import { App } from './App';
afterEach(cleanup);
test('an obsolete fragment login cannot replace a newer successful login', async () => {
  class Stream { close() {} addEventListener() {} }
  vi.stubGlobal('EventSource', Stream);
  vi.spyOn(api, 'sessions').mockResolvedValue({sessions: []});
  vi.spyOn(api, 'approvals').mockResolvedValue({live: [], jobs: [], memory: []});
  vi.spyOn(api, 'health').mockResolvedValue({});
  vi.spyOn(api, 'policy').mockResolvedValue({});
  const logins: {resolve: (v: unknown) => void; reject: (e: Error) => void}[] = [];
  vi.spyOn(api, 'login').mockImplementation(() => new Promise((resolve, reject) => logins.push({resolve, reject})));
  history.replaceState(null, '', '#chat');
  const r = render(<App />);
  for (const token of ['A', 'B']) {
    await act(async () => {
      history.replaceState(null, '', '#token=' + token);
      window.dispatchEvent(new Event('hashchange'));
    });
  }
  await act(async () => logins[1].resolve({}));
  await act(async () => {
    logins[0].reject(new Error('obsolete'));
    await new Promise(resolve => setTimeout(resolve, 0));
  });
  expect(r.queryByLabelText('Login token')).toBeNull();
});
