import { expect, test, vi, afterEach } from 'vitest';
import { consumeFragment, api } from './api';
import { initial, reduce } from './store';
afterEach(() => vi.restoreAllMocks());
test('fragment is removed before login and never persisted', async () => {
  history.replaceState(null, '', '/#token=private');
  const spy = vi.spyOn(api, 'login').mockImplementation(async () => {
    expect(location.hash).toBe('');
    return {};
  });
  const local = vi.spyOn(Storage.prototype, 'setItem');
  await consumeFragment();
  expect(spy).toHaveBeenCalledWith('private');
  expect(local).not.toHaveBeenCalled();
});
test('ordered events pair tools, resolve approvals and reload on lag', () => {
  const event = (id: number, kind: string, data = {}) => ({
    id,
    kind,
    data,
    session_id: 's'
  });
  let s = reduce(initial, event(1, 'tool_start', {
    call_id: 'c',
    tool: 'read',
    args: {}
  }));
  expect(reduce(s, event(1, 'tool_start'))).toBe(s);
  s = reduce(s, event(2, 'tool_end', {
    call_id: 'c',
    ok: true,
    output: 'done'
  }));
  expect(s.tools.s[0].output).toBe('done');
  s = reduce(s, event(3, 'approval', {
    id: 'a'
  }));
  s = reduce(s, event(4, 'approval_resolved', {
    id: 'a',
    decision: 'deny'
  }));
  expect(s.approvals).toEqual([]);
  expect(s.decisions.a).toBe('deny');
  expect(reduce(s, event(0, 'lagged')).reload).toBe(s.reload + 1);
});
import { connect } from './store';
import { act, render, waitFor, cleanup, fireEvent } from '@testing-library/preact';
import { App } from './App';
import { ApiError, request } from './api';
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});
class Stream extends EventTarget {
  static instances: Stream[] = [];
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  close = vi.fn();
  constructor(public url: string) {
    super();
    Stream.instances.push(this);
  }
}
test('401 anywhere opens login, clears pasted token on submit', async () => {
  vi.stubGlobal('EventSource', Stream);
  vi.stubGlobal('fetch', vi.fn(async () => new Response('{}', {
    status: 401
  })));
  const r = render(<App />);
  await waitFor(() => expect(r.getByLabelText('Login token')).toBeTruthy());
  fireEvent.input(r.getByLabelText('Login token'), {
    target: {
      value: 'private'
    }
  });
  fireEvent.submit(r.getByLabelText('Login token').closest('form')!);
  expect((r.getByLabelText('Login token') as HTMLInputElement).value).toBe('');
});
test('client keeps status, JSON, same-origin credentials and useful invalid-input errors', async () => {
  const fetcher = vi.fn(async () => new Response('{}', {
    status: 422
  }));
  vi.stubGlobal('fetch', fetcher);
  await expect(request('sessions', 'POST', {})).rejects.toMatchObject({
    status: 422
  });
  expect(fetcher).toHaveBeenCalledWith('/api/sessions', expect.objectContaining({
    credentials: 'same-origin',
    body: '{}',
    headers: {
      'Content-Type': 'application/json'
    }
  }));
});
test('one stream, backoff reconnect, resynchronization and cleanup', async () => {
  vi.useFakeTimers();
  Stream.instances = [];
  vi.stubGlobal('EventSource', Stream);
  vi.stubGlobal('fetch', vi.fn(async () => new Response('{}', {
    status: 200
  })));
  const reload = vi.fn();
  const unauth = vi.fn();
  const receive = vi.fn();
  const stop = connect(receive, reload, unauth);
  expect(Stream.instances.length).toBe(1);
  expect(Stream.instances[0].url).toBe('/api/events');
  Stream.instances[0].onopen!();
  Stream.instances[0].dispatchEvent(new MessageEvent('message', {
    data: JSON.stringify({
      id: 1,
      kind: 'message',
      session_id: 's',
      data: {
        text: 'hello'
      }
    })
  }));
  expect(receive).toHaveBeenCalledTimes(1);
  Stream.instances[0].onerror!();
  expect(Stream.instances[0].close).toHaveBeenCalled();
  expect(reload).toHaveBeenCalledTimes(1);
  await vi.advanceTimersByTimeAsync(1000);
  expect(Stream.instances.length).toBe(2);
  Stream.instances[1].onerror!();
  await vi.advanceTimersByTimeAsync(1000);
  expect(Stream.instances.length).toBe(2);
  await vi.advanceTimersByTimeAsync(1000);
  expect(Stream.instances.length).toBe(3);
  Stream.instances[2].onopen!();
  expect(reload).toHaveBeenCalledTimes(3);
  stop();
  expect(Stream.instances[2].close).toHaveBeenCalled();
});
test('reconnect accepts ids from a restarted server and reloads data', () => {
  let s = reduce(initial, {
    id: 500,
    kind: 'run_started',
    session_id: 's',
    data: {}
  });
  s = reduce(s, {
    id: 0,
    kind: 'reconnected',
    session_id: null,
    data: {}
  });
  expect(s.reload).toBe(1);
  s = reduce(s, {
    id: 1,
    kind: 'message',
    session_id: 's',
    data: {
      role: 'assistant',
      text: 'new'
    }
  });
  expect(s.messages.s[0].text).toBe('new');
});
test('chat preserves live chronology, tool outputs and decisions after snapshot reload', async () => {
  history.replaceState(null, '', '#chat/s');
  Stream.instances = [];
  vi.stubGlobal('EventSource', Stream);
  let messages: import('./types').Message[] = [{
    role: 'user',
    text: 'Earlier'
  }, {
    role: 'assistant',
    text: 'Earlier reply'
  }];
  const approval = {
    id: 'a',
    session_id: 's',
    tool: 'fs_write',
    args: {
      path: 'file'
    },
    grantable: true
  };
  let pending = [approval];
  vi.spyOn(api, 'sessions').mockResolvedValue({
    sessions: []
  });
  vi.spyOn(api, 'health').mockResolvedValue({
    model: 'fake'
  });
  vi.spyOn(api, 'policy').mockResolvedValue({
    mode: 'normal'
  });
  vi.spyOn(api, 'approvals').mockImplementation(async () => ({
    live: pending,
    jobs: [],
    memory: []
  }));
  vi.spyOn(api, 'session').mockImplementation(async () => ({
    id: 's',
    messages: messages.map((m, i) => ({
      ...m,
      message_index: i + 1
    }))
  }));
  vi.spyOn(api, 'decide').mockImplementation(async () => {
    pending = [];
    return {
      ok: true
    };
  });
  const r = render(<App />);
  await waitFor(() => expect(r.getByText('Earlier reply')).toBeTruthy());
  const emit = (id: number, kind: string, data: Record<string, unknown>) => act(() => {
    Stream.instances[0].dispatchEvent(new MessageEvent(kind, {
      data: JSON.stringify({
        id,
        kind,
        session_id: 's',
        data
      })
    }));
  });
  emit(1, 'run_started', {});
  expect((r.getByLabelText('Message Atlas') as HTMLTextAreaElement).disabled).toBe(true);
  emit(2, 'message', {
    role: 'user',
    text: 'Now',
    message_index: 3
  });
  emit(3, 'tool_start', {
    call_id: 'c',
    tool: 'fs_read',
    args: {
      path: 'file'
    }
  });
  emit(4, 'tool_end', {
    call_id: 'c',
    ok: true,
    output: 'Full output',
    duration_ms: 12
  });
  emit(5, 'message', {
    role: 'assistant',
    text: 'Finished',
    message_index: 6
  });
  messages = [...messages, {
    role: 'user',
    text: 'Now'
  }, {
    role: 'assistant',
    text: '',
    tool_calls: [{
      id: 'c',
      tool: 'fs_read',
      args: {
        path: 'file'
      }
    }]
  }, {
    role: 'tool',
    call_id: 'c',
    text: 'Full output'
  }, {
    role: 'assistant',
    text: 'Finished'
  }];
  emit(6, 'done', {
    reply: 'Finished'
  });
  await waitFor(() => expect(r.getAllByText('Finished').length).toBe(1));
  expect(r.getByText('Full output')).toBeTruthy();
  expect(r.container.textContent!.indexOf('fs_read')).toBeLessThan(r.container.textContent!.indexOf('Finished'));
  fireEvent.click(r.getByRole('button', {
    name: 'Allow once'
  }));
  await waitFor(() => expect(r.getByText('Decision: Allowed once')).toBeTruthy());
});
test('409 composer says session busy and keeps the draft', async () => {
  history.replaceState(null, '', '#chat/s');
  vi.stubGlobal('EventSource', Stream);
  vi.spyOn(api, 'sessions').mockResolvedValue({
    sessions: []
  });
  vi.spyOn(api, 'health').mockResolvedValue({});
  vi.spyOn(api, 'policy').mockResolvedValue({});
  vi.spyOn(api, 'approvals').mockResolvedValue({
    live: [],
    jobs: [],
    memory: []
  });
  vi.spyOn(api, 'session').mockResolvedValue({
    id: 's',
    messages: []
  });
  vi.spyOn(api, 'run').mockRejectedValue(new ApiError(409, 'busy'));
  const r = render(<App />);
  const composer = r.getByLabelText('Message Atlas');
  fireEvent.input(composer, {
    target: {
      value: 'Keep this draft'
    }
  });
  fireEvent.click(r.getByRole('button', {
    name: 'Send'
  }));
  await waitFor(() => expect(r.getByText('This session is busy')).toBeTruthy());
  expect((composer as HTMLTextAreaElement).value).toBe('Keep this draft');
});
test('memory approval route never treats the tab name as a session id', async () => {
  history.replaceState(null, '', '#approvals/memory');
  vi.stubGlobal('EventSource', Stream);
  vi.spyOn(api, 'sessions').mockResolvedValue({
    sessions: []
  });
  vi.spyOn(api, 'health').mockResolvedValue({});
  vi.spyOn(api, 'policy').mockResolvedValue({});
  vi.spyOn(api, 'approvals').mockResolvedValue({
    live: [],
    jobs: [],
    memory: []
  });
  const session = vi.spyOn(api, 'session');
  const r = render(<App />);
  await waitFor(() => expect(r.getByText('Nothing is waiting for you.')).toBeTruthy());
  expect(session).not.toHaveBeenCalled();
});
test('hash and history token navigation consumes credentials without rendering or storage', async () => {
  history.replaceState(null, '', '#chat');
  vi.stubGlobal('EventSource', Stream);
  vi.spyOn(api, 'sessions').mockResolvedValue({
    sessions: []
  });
  vi.spyOn(api, 'health').mockResolvedValue({});
  vi.spyOn(api, 'policy').mockResolvedValue({});
  vi.spyOn(api, 'approvals').mockResolvedValue({
    live: [],
    jobs: [],
    memory: []
  });
  const login = vi.spyOn(api, 'login').mockImplementation(async () => {
    expect(location.hash).toBe('');
    return {};
  });
  const storage = vi.spyOn(Storage.prototype, 'setItem');
  const r = render(<App />);
  for (const event of ['hashchange', 'popstate']) {
    await act(async () => {
      history.replaceState(null, '', '#token=abc');
      window.dispatchEvent(new Event(event));
    });
    expect(location.hash).toBe('');
    expect(r.container.textContent).not.toContain('abc');
  }
  expect(login).toHaveBeenCalledTimes(2);
  expect(storage).not.toHaveBeenCalled();
  for (const hash of ['<script>bad()</script>', 'something-unknown']) {
    await act(async () => {
      history.replaceState(null, '', '#' + hash);
      window.dispatchEvent(new Event('hashchange'));
    });
    expect(r.container.textContent).not.toContain(hash);
    expect(r.getByRole('heading', {
      level: 1
    }).textContent).toBe('Screen not found');
  }
});
for (const boundary of ['logout', '401']) test(`${boundary} discards A data before B fetches finish`, async () => {
  history.replaceState(null, '', '#chat/s');
  vi.stubGlobal('EventSource', Stream);
  const sessions = vi.spyOn(api, 'sessions').mockResolvedValue({
    sessions: [{
      id: 's',
      title: 'A secret title',
      updated: 1,
      message_count: 1
    }]
  });
  const health = vi.spyOn(api, 'health').mockResolvedValue({
    model: 'A secret model'
  });
  const policy = vi.spyOn(api, 'policy').mockResolvedValue({
    mode: 'A secret policy'
  });
  const queues = vi.spyOn(api, 'approvals').mockResolvedValue({
    live: [],
    jobs: [],
    memory: []
  });
  const session = vi.spyOn(api, 'session').mockResolvedValue({
    id: 's',
    messages: [{
      role: 'assistant',
      text: 'A secret chat'
    }]
  });
  vi.spyOn(api, 'logout').mockResolvedValue({});
  vi.spyOn(api, 'login').mockResolvedValue({});
  const r = render(<App />);
  await waitFor(() => expect(r.getByText('A secret chat')).toBeTruthy());
  if (boundary === 'logout') {
    fireEvent.click(r.getByRole('button', {
      name: 'Sign out of this browser'
    }));
  } else {
    act(() => {
      window.dispatchEvent(new Event('atlas:unauthorized'));
    });
  }
  await waitFor(() => expect(r.getByLabelText('Login token')).toBeTruthy());
  sessions.mockImplementation(() => new Promise<never>(() => {}));
  health.mockImplementation(() => new Promise<never>(() => {}));
  policy.mockImplementation(() => new Promise<never>(() => {}));
  queues.mockImplementation(() => new Promise<never>(() => {}));
  session.mockImplementation(() => new Promise<never>(() => {}));
  fireEvent.input(r.getByLabelText('Login token'), {
    target: {
      value: 'B'
    }
  });
  fireEvent.submit(r.getByLabelText('Login token').closest('form')!);
  await waitFor(() => expect(r.queryByLabelText('Login token')).toBeNull());
  expect(r.container.textContent).not.toContain('A secret');
});
test('sidebar reads independently and retains the last successful sessions on error', async () => {
  history.replaceState(null, '', '#history');
  Stream.instances = [];
  vi.stubGlobal('EventSource', Stream);
  const sessions = vi.spyOn(api, 'sessions').mockResolvedValue({
    sessions: [{
      id: 's',
      title: 'Keep recent session',
      updated: 1,
      message_count: 1
    }]
  });
  vi.spyOn(api, 'health').mockRejectedValue(new Error('health unavailable'));
  vi.spyOn(api, 'policy').mockResolvedValue({});
  vi.spyOn(api, 'approvals').mockResolvedValue({
    live: [],
    jobs: [],
    memory: []
  });
  const r = render(<App />);
  await waitFor(() => expect(r.getByText('Keep recent session')).toBeTruthy());
  sessions.mockRejectedValue(new Error('sessions unavailable'));
  act(() => {
    Stream.instances[0].dispatchEvent(new MessageEvent('lagged', {
      data: JSON.stringify({
        id: 0,
        kind: 'lagged',
        data: {}
      })
    }));
  });
  await waitFor(() => expect(sessions).toHaveBeenCalledTimes(2));
  expect(r.getByText('Keep recent session')).toBeTruthy();
});
test('a failed run shows an Atlas error message in the chat and re-enables the composer', async () => {
  history.replaceState(null, '', '#chat/s');
  Stream.instances = [];
  vi.stubGlobal('EventSource', Stream);
  vi.spyOn(api, 'sessions').mockResolvedValue({ sessions: [] });
  vi.spyOn(api, 'health').mockResolvedValue({});
  vi.spyOn(api, 'policy').mockResolvedValue({});
  vi.spyOn(api, 'approvals').mockResolvedValue({ live: [], jobs: [], memory: [] });
  vi.spyOn(api, 'session').mockResolvedValue({ id: 's', messages: [{ role: 'user', text: 'hi' }] });
  const r = render(<App />);
  await waitFor(() => expect(r.getByText('hi')).toBeTruthy());
  const emit = (id: number, kind: string, data: Record<string, unknown>) => act(() => {
    Stream.instances[0].dispatchEvent(new MessageEvent(kind, {
      data: JSON.stringify({ id, kind, session_id: 's', data })
    }));
  });
  emit(1, 'run_started', {});
  expect((r.getByLabelText('Message Atlas') as HTMLTextAreaElement).disabled).toBe(true);
  emit(2, 'error', {
    error: "The model provider rejected the request: the API key is missing or invalid. "
      + 'Check your API key with `atlas secrets set OPENAI_API_KEY`.',
    category: 'auth'
  });
  await waitFor(() => expect(r.getByRole('alert')).toBeTruthy());
  expect(r.getByText(/Check your API key with/)).toBeTruthy();
  expect((r.getByLabelText('Message Atlas') as HTMLTextAreaElement).disabled).toBe(false);
});
test('three identical exchanges retain their distinct saved sequence positions', async () => {
  history.replaceState(null, '', '#chat/s');
  Stream.instances = [];
  vi.stubGlobal('EventSource', Stream);
  vi.spyOn(api, 'sessions').mockResolvedValue({
    sessions: []
  });
  vi.spyOn(api, 'health').mockResolvedValue({});
  vi.spyOn(api, 'policy').mockResolvedValue({});
  vi.spyOn(api, 'approvals').mockResolvedValue({
    live: [],
    jobs: [],
    memory: []
  });
  const messages = [1, 2, 3, 4].map(message_index => ({
    role: message_index % 2 ? 'user' : 'assistant',
    text: message_index % 2 ? 'ok' : 'thanks',
    message_index
  }));
  vi.spyOn(api, 'session').mockResolvedValue({
    id: 's',
    messages
  });
  const r = render(<App />);
  await waitFor(() => expect(r.getAllByText('thanks')).toHaveLength(2));
  act(() => {
    for (const [id, role, text, message_index] of [[1, 'user', 'ok', 5], [2, 'assistant', 'thanks', 6]]) {
      Stream.instances[0].dispatchEvent(new MessageEvent('message', {
        data: JSON.stringify({
          id,
          kind: 'message',
          session_id: 's',
          data: {
            role,
            text,
            message_index
          }
        })
      }));
    }
  });
  expect(r.getAllByText('ok')).toHaveLength(3);
  expect(r.getAllByText('thanks')).toHaveLength(3);
});
test('three failed stream attempts show Reconnecting and success clears it', async () => {
  history.replaceState(null, '', '#chat');
  Stream.instances = [];
  vi.stubGlobal('EventSource', Stream);
  vi.stubGlobal('fetch', vi.fn(async () => new Response('{}')));
  vi.spyOn(api, 'sessions').mockResolvedValue({
    sessions: []
  });
  vi.spyOn(api, 'health').mockResolvedValue({});
  vi.spyOn(api, 'policy').mockResolvedValue({});
  vi.spyOn(api, 'approvals').mockResolvedValue({
    live: [],
    jobs: [],
    memory: []
  });
  vi.useFakeTimers();
  const r = render(<App />);
  for (let n = 0; n < 3; n++) {
    await act(async () => {
      Stream.instances[n].onerror!();
      await vi.advanceTimersByTimeAsync(1000 * 2 ** n);
    });
    expect(Boolean(r.queryByText(/Reconnecting…/))).toBe(n === 2);
  }
  await act(async () => Stream.instances.at(-1)!.onopen!());
  expect(r.queryByText(/Reconnecting…/)).toBeNull();
});
