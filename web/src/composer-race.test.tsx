import { afterEach, expect, test, vi } from 'vitest';
import { act, cleanup, fireEvent, render, waitFor } from '@testing-library/preact';
import { App } from './App';
import { api } from './api';
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });
test('a send finishing in another session cannot clear the current draft', async () => {
  class Stream { close() {} addEventListener() {} }
  vi.stubGlobal('EventSource', Stream);
  history.replaceState(null, '', '#chat/a');
  vi.spyOn(api, 'sessions').mockResolvedValue({sessions: []});
  vi.spyOn(api, 'approvals').mockResolvedValue({live: [], jobs: [], memory: []});
  vi.spyOn(api, 'health').mockResolvedValue({});
  vi.spyOn(api, 'policy').mockResolvedValue({});
  vi.spyOn(api, 'session').mockImplementation(async id => ({id, messages: []}));
  let finish!: (r: {run_id: string}) => void;
  const run = vi.spyOn(api, 'run').mockImplementation(() => new Promise(resolve => { finish = resolve; }));
  const r = render(<App />);
  fireEvent.input(r.getByLabelText('Message Atlas'), {target: {value: 'A draft'}});
  fireEvent.click(r.getByRole('button', {name: 'Send'}));
  await waitFor(() => expect(run).toHaveBeenCalled());
  await act(async () => {
    history.replaceState(null, '', '#chat/b');
    window.dispatchEvent(new Event('hashchange'));
  });
  fireEvent.input(r.getByLabelText('Message Atlas'), {target: {value: 'B draft'}});
  await act(async () => finish({run_id: 'accepted'}));
  const composer = r.getByLabelText('Message Atlas') as HTMLTextAreaElement;
  expect(composer.value).toBe('B draft');
  expect(composer.disabled).toBe(false);
});
