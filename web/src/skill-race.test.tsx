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
test('latest skill version wins when reads finish out of order', async () => {
  vi.spyOn(api, 'skills').mockResolvedValue({skills: [{
    name: 'demo', description: '', version: 2, enabled: true, available: true,
    reason: '', triggers: [], allowed_tools: []
  }]});
  vi.spyOn(api, 'skill').mockResolvedValue({rendered: 'Current body', versions: [1, 2]});
  let finish!: (v: {rendered: string}) => void;
  vi.spyOn(api, 'version').mockImplementation(() => new Promise(resolve => { finish = resolve; }));
  const r = render(<Skills teach={() => {}} />);
  fireEvent.click(await r.findByRole('button', {name: 'demo'}));
  await r.findByText('Current body');
  fireEvent.change(r.getByLabelText('Version'), {target: {value: '1'}});
  fireEvent.change(r.getByLabelText('Version'), {target: {value: 'current'}});
  await act(async () => {});
  await act(async () => finish({rendered: 'Obsolete body'}));
  expect(r.queryByText('Obsolete body')).toBeNull();
  expect(r.getByText('Current body')).toBeTruthy();
});
