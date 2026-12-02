import { afterEach, expect, test, vi } from 'vitest';
import { act, cleanup, fireEvent, render, waitFor } from '@testing-library/preact';
import { App } from './App';
import { api } from './api';
import { LIVE_LIMIT, appendLive, initial, reduce } from './store';
import { elapsed } from './LiveOutput';
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.useRealTimers(); });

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
const event = (id: number, kind: string, data: Record<string, unknown> = {}) => ({
  id, kind, data, session_id: 's'
});
const out = (id: number, seq: number, text: string, extra: Record<string, unknown> = {}) =>
  event(id, 'tool_output', { call_id: 'c', stream: 'stdout', text, seq, skipped_bytes: 0, ...extra });

test('tool_output events build the live text, in order, and drop repeats', () => {
  let s = reduce(initial, event(1, 'tool_start', { call_id: 'c', tool: 'shell_run', args: { command: 'x' } }));
  s = reduce(s, out(2, 1, 'one'));
  s = reduce(s, out(3, 2, 'two\nthree'));
  const again = reduce(s, out(4, 2, 'two\nthree'));
  expect(again.output.s.c).toBe(s.output.s.c);
  s = reduce(s, out(5, 3, 'oops', { stream: 'stderr' }));
  expect(s.output.s.c.parts).toEqual([
    { stream: 'stdout', text: 'one\ntwo\nthree' },
    { stream: 'stderr', text: '\noops' }
  ]);
  expect(s.output.s.c.stderr).toBe(true);
  expect(s.output.s.c.skipped).toBe(false);
  s = reduce(s, out(6, 4, 'more', { skipped_bytes: 10 }));
  expect(s.output.s.c.skipped).toBe(true);
  // The final output replaces the live text.
  s = reduce(s, event(7, 'tool_end', { call_id: 'c', ok: true, output: 'exit=0\none' }));
  expect(s.output.s.c).toBeUndefined();
  expect(s.tools.s[0].output).toBe('exit=0\none');
});

test('the live text keeps the newest 16 KB', () => {
  let live = appendLive(undefined, { stream: 'stdout', text: 'a'.repeat(LIVE_LIMIT), seq: 1 });
  live = appendLive(live, { stream: 'stderr', text: 'b'.repeat(100), seq: 2 });
  const text = live.parts.map(p => p.text).join('');
  expect(text.length).toBe(LIVE_LIMIT);
  expect(text.endsWith('\n' + 'b'.repeat(100))).toBe(true);
  live = appendLive(live, { stream: 'stdout', text: 'c'.repeat(LIVE_LIMIT * 2), seq: 3 });
  expect(live.parts).toEqual([{ stream: 'stdout', text: 'c'.repeat(LIVE_LIMIT) }]);
});

test('the timer reads like a clock', () => {
  expect(elapsed(0)).toBe('0:00');
  expect(elapsed(42_000)).toBe('0:42');
  expect(elapsed(65_000)).toBe('1:05');
  expect(elapsed(3_903_000)).toBe('1:05:03');
});

function cockpit() {
  history.replaceState(null, '', '#chat/s');
  Stream.instances = [];
  vi.stubGlobal('EventSource', Stream);
  vi.spyOn(api, 'sessions').mockResolvedValue({ sessions: [] });
  vi.spyOn(api, 'health').mockResolvedValue({});
  vi.spyOn(api, 'policy').mockResolvedValue({});
  vi.spyOn(api, 'approvals').mockResolvedValue({ live: [], jobs: [], memory: [] });
  vi.spyOn(api, 'session').mockResolvedValue({ id: 's', messages: [{ role: 'user', text: 'Start', message_index: 1 }] });
  const stop = vi.spyOn(api, 'stop').mockResolvedValue({ stopped: true });
  const r = render(<App />);
  const emit = (e: ReturnType<typeof event>) => act(() => {
    Stream.instances[0].dispatchEvent(new MessageEvent(e.kind, { data: JSON.stringify(e) }));
  });
  return { r, emit, stop };
}

test('a running command shows its output verbatim as it arrives, then the final output', async () => {
  const { r, emit } = cockpit();
  await waitFor(() => expect(r.getByText('Start')).toBeTruthy());
  emit(event(1, 'run_started'));
  emit(event(2, 'tool_start', { call_id: 'c', tool: 'shell_run', args: { command: 'uv run pytest -q' } }));
  const pane = () => r.container.querySelector('.live-output') as HTMLElement;
  expect(pane()).toBeTruthy();
  expect(pane().textContent).toContain('Running · 0:00');
  expect(pane().textContent).toContain('uv run pytest -q');
  emit(out(3, 1, 'my_file.txt {"a_b": 1}'));
  emit(out(4, 2, 'Traceback (most recent call last):\n  File "x_y.py", line 1', { stream: 'stderr' }));
  const text = (r.container.querySelector('.live-text') as HTMLElement).textContent;
  expect(text).toBe('my_file.txt {"a_b": 1}\nTraceback (most recent call last):\n  File "x_y.py", line 1');
  expect(r.container.querySelector('.live-stderr')?.textContent).toContain('Traceback');
  expect(r.getByText('Lines in red came from the command\'s error output.')).toBeTruthy();
  expect(r.getByText('Arrives as it runs. Keeps the last 16 KB, with secrets hidden as usual.')).toBeTruthy();
  expect(r.queryByText('Some output went by too fast to show here.')).toBeNull();
  emit(out(5, 3, 'x', { skipped_bytes: 4000 }));
  expect(r.getByText('Some output went by too fast to show here.')).toBeTruthy();
  emit(event(6, 'tool_end', { call_id: 'c', ok: true, output: 'exit=0\nmy_file.txt {"a_b": 1}', duration_ms: 5 }));
  expect(pane()).toBeNull();
  expect(r.container.querySelector('.tool pre')?.textContent).toBe('exit=0\nmy_file.txt {"a_b": 1}');
});

test('the timer counts while the command runs', async () => {
  vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval', 'Date'] });
  const { r, emit } = cockpit();
  await vi.waitFor(() => expect(r.getByText('Start')).toBeTruthy());
  emit(event(1, 'run_started'));
  emit(event(2, 'tool_start', { call_id: 'c', tool: 'shell_run', args: { command: 'sleep 60' } }));
  act(() => { vi.advanceTimersByTime(42_000); });
  expect(r.container.querySelector('.live-time')?.textContent).toBe('0:42');
});

test('Hide output and Show output', async () => {
  const { r, emit } = cockpit();
  await waitFor(() => expect(r.getByText('Start')).toBeTruthy());
  emit(event(1, 'run_started'));
  emit(event(2, 'tool_start', { call_id: 'c', tool: 'shell_run', args: { command: 'make' } }));
  emit(out(3, 1, 'building'));
  fireEvent.click(r.getByText('Hide output'));
  expect(r.container.querySelector('.live-text')).toBeNull();
  fireEvent.click(r.getByText('Show output'));
  expect(r.container.querySelector('.live-text')?.textContent).toBe('building');
});

test('Stop asks once, shows Stopping…, and goes away when the run ends', async () => {
  const { r, emit, stop } = cockpit();
  await waitFor(() => expect(r.getByText('Start')).toBeTruthy());
  expect(r.queryByLabelText('Stop this run')).toBeNull();
  emit(event(1, 'run_started'));
  emit(event(2, 'tool_start', { call_id: 'c', tool: 'shell_run', args: { command: 'sleep 60' } }));
  const composerStop = r.getByLabelText('Stop this run');
  fireEvent.click(composerStop);
  await waitFor(() => expect(r.getAllByText('Stopping…').length).toBe(2));
  fireEvent.click(r.getAllByText('Stopping…')[0]);
  expect(stop).toHaveBeenCalledTimes(1);
  expect(stop).toHaveBeenCalledWith('s');
  emit(event(3, 'tool_end', { call_id: 'c', ok: false, output: 'STOPPED by you after 3 s. Output so far:\n' }));
  emit(event(4, 'message', { role: 'assistant', text: 'Stopped at your request.', message_index: 4 }));
  emit(event(5, 'done', { reply: 'Stopped at your request.', stopped: true }));
  await waitFor(() => expect(r.queryByLabelText('Stop this run')).toBeNull());
  expect(r.queryByText('Stopping…')).toBeNull();
  expect(r.getByText('Stopped at your request.')).toBeTruthy();
  // The card says what happened: stopped, not an error.
  expect(r.container.querySelector('.tool .step-status')?.textContent?.trim()).toBe('stopped');
});

test('a failed Stop comes back so it can be tried again', async () => {
  const { r, emit, stop } = cockpit();
  await waitFor(() => expect(r.getByText('Start')).toBeTruthy());
  stop.mockRejectedValueOnce(new Error('Atlas is not reachable'));
  emit(event(1, 'run_started'));
  fireEvent.click(r.getByLabelText('Stop this run'));
  await waitFor(() => expect(r.getByText('Stop')).toBeTruthy());
  expect(r.getByText(/Atlas is not reachable/)).toBeTruthy();
});

test('output for a command started before a reload gets its own pane', async () => {
  const { r, emit } = cockpit();
  await waitFor(() => expect(r.getByText('Start')).toBeTruthy());
  emit(event(1, 'run_started'));
  emit(out(2, 7, 'still going'));
  const pane = r.container.querySelector('.live-output') as HTMLElement;
  expect(pane.textContent).toContain('Earlier output isn\'t shown after a reload. New output appears here.');
  expect(pane.querySelector('.live-text')?.textContent).toBe('still going');
  expect(pane.querySelector('.live-time')).toBeNull();
});
