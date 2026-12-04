// The draft rule through the real App (rule 9): after a transcription the only request is the
// upload, the text is added to the draft of the conversation where recording started (old text +
// a space + the new text), the box gets focus, and no message is sent. Switching conversation
// during the transcription still puts the text in the first one's draft.
import { afterEach, expect, test, vi } from 'vitest';
import { act, cleanup, fireEvent, render, waitFor } from '@testing-library/preact';
import { App } from '../App';
import { api } from '../api';
import { activeSeam } from './MicButton';
import type { RecorderCallbacks } from './recorder';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  activeSeam.current = null;
});

class Stream extends EventTarget {
  onopen: (() => void) | null = null;
  onerror: ((event?: Event) => void) | null = null;
  close = vi.fn();
}

// A recorder the test drives: onDone ends it as the browser would. start() is only called by a tap.
function stubSeam() {
  const held: RecorderCallbacks[] = [];
  const seam = {
    calls: 0,
    pickType: () => 'audio/webm;codecs=opus',
    async start(_type: string, callbacks: RecorderCallbacks) {
      seam.calls += 1;
      held.push(callbacks);
      let stopped = false;
      return {
        get stopped() { return stopped; },
        stop() { stopped = true; },
        cancel() { stopped = true; }
      };
    }
  };
  return { seam, held };
}

function setupApp() {
  history.replaceState(null, '', '#chat/chat-a');
  vi.stubGlobal('EventSource', Stream);
  vi.spyOn(api, 'sessions').mockResolvedValue({ sessions: [] });
  vi.spyOn(api, 'health').mockResolvedValue({ ok: true });
  vi.spyOn(api, 'policy').mockResolvedValue({ mode: 'normal' });
  vi.spyOn(api, 'approvals').mockResolvedValue({ live: [], jobs: [], memory: [] });
  vi.spyOn(api, 'browserState').mockResolvedValue({ open: false, taken_over: false, url: null });
  vi.spyOn(api, 'lifecycle').mockResolvedValue({
    suspended: false, since: null, reason: '', by: '', trigger: '',
    budget: { budget_usd: 10, spend_usd: 0, complete: true, warn: false, reached: false }
  });
  vi.spyOn(api, 'tasks').mockResolvedValue({ tasks: [], max_running: 4 });
  vi.spyOn(api, 'voice').mockResolvedValue({ on: true });
  vi.spyOn(api, 'session').mockResolvedValue({ id: 'chat-a', messages: [] });
  const run = vi.spyOn(api, 'run');
  return { run };
}

test('the text is added after what was typed, unsent, and /run is never called', async () => {
  const { run } = setupApp();
  const { seam, held } = stubSeam();
  activeSeam.current = seam;
  const upload = vi.spyOn(api, 'transcribe').mockResolvedValue({ text: 'and this too', seconds: 4 });
  const r = render(<App />);
  await waitFor(() => expect(r.getByLabelText('Message Atlas')).toBeTruthy());
  const box = r.getByLabelText('Message Atlas') as HTMLTextAreaElement;
  fireEvent.input(box, { target: { value: 'Here is my note' } });
  fireEvent.click(await r.findByLabelText('Record a voice message'));
  await waitFor(() => expect(held).toHaveLength(1));
  await act(async () => { held[0].onDone(new Blob(['x'], { type: 'audio/webm' }), 4); });
  await waitFor(() => expect(upload).toHaveBeenCalledTimes(1));
  await waitFor(() => expect((r.getByLabelText('Message Atlas') as HTMLTextAreaElement).value)
    .toBe('Here is my note and this too'));
  expect(document.activeElement).toBe(r.getByLabelText('Message Atlas'));
  expect(run).not.toHaveBeenCalled();          // nothing is sent by itself
  expect(upload).toHaveBeenCalledTimes(1);     // the only request the recording makes
});

test('switching conversation mid-transcription does not focus the other conversation’s box', async () => {
  // Finding I: the button captured the session id from the render that started the recording, so
  // it focused whatever box was on screen after a switch. Only the conversation on screen now may
  // take focus.
  setupApp();
  vi.spyOn(api, 'session').mockImplementation(async id => ({ id, messages: [] }));
  const { seam, held } = stubSeam();
  activeSeam.current = seam;
  let finish!: (value: { text: string; seconds: number }) => void;
  vi.spyOn(api, 'transcribe').mockImplementation(() => new Promise(resolve => { finish = resolve; }));
  const r = render(<App />);
  await waitFor(() => expect(r.getByLabelText('Message Atlas')).toBeTruthy());
  fireEvent.click(await r.findByLabelText('Record a voice message'));
  await waitFor(() => expect(held).toHaveLength(1));
  await act(async () => { held[0].onDone(new Blob(['x'], { type: 'audio/webm' }), 3); });
  await act(async () => {
    history.replaceState(null, '', '#chat/chat-b');
    window.dispatchEvent(new Event('hashchange'));
  });
  await waitFor(() => expect(r.getByLabelText('Message Atlas')).toBeTruthy());
  await act(async () => { finish({ text: 'spoken words', seconds: 3 }); });
  expect(document.activeElement).not.toBe(r.getByLabelText('Message Atlas'));
});

test('leaving the chat view mid-transcription still delivers the text to the starting draft', async () => {
  // Finding I: unmounting the button mid-transcription dropped the transcript. It must still reach
  // the starting conversation's draft, without touching the unmounted component's state.
  setupApp();
  vi.spyOn(api, 'session').mockImplementation(async id => ({ id, messages: [] }));
  const { seam, held } = stubSeam();
  activeSeam.current = seam;
  let finish!: (value: { text: string; seconds: number }) => void;
  vi.spyOn(api, 'transcribe').mockImplementation(() => new Promise(resolve => { finish = resolve; }));
  const r = render(<App />);
  await waitFor(() => expect(r.getByLabelText('Message Atlas')).toBeTruthy());
  fireEvent.input(r.getByLabelText('Message Atlas'), { target: { value: 'first note' } });
  fireEvent.click(await r.findByLabelText('Record a voice message'));
  await waitFor(() => expect(held).toHaveLength(1));
  await act(async () => { held[0].onDone(new Blob(['x'], { type: 'audio/webm' }), 3); });
  // Leave the chat view entirely, which unmounts the microphone button.
  await act(async () => {
    history.replaceState(null, '', '#tasks');
    window.dispatchEvent(new Event('hashchange'));
  });
  await act(async () => { finish({ text: 'spoken words', seconds: 3 }); });
  // Back to the conversation: its draft holds the text.
  await act(async () => {
    history.replaceState(null, '', '#chat/chat-a');
    window.dispatchEvent(new Event('hashchange'));
  });
  await waitFor(() => expect((r.getByLabelText('Message Atlas') as HTMLTextAreaElement).value)
    .toBe('first note spoken words'));
});

test('switching conversation during transcription puts the text in the first one’s draft', async () => {
  setupApp();
  const { seam, held } = stubSeam();
  activeSeam.current = seam;
  let finish!: (value: { text: string; seconds: number }) => void;
  vi.spyOn(api, 'transcribe').mockImplementation(() => new Promise(resolve => { finish = resolve; }));
  vi.spyOn(api, 'session').mockImplementation(async id => ({ id, messages: [] }));
  const r = render(<App />);
  await waitFor(() => expect(r.getByLabelText('Message Atlas')).toBeTruthy());
  fireEvent.input(r.getByLabelText('Message Atlas'), { target: { value: 'first note' } });
  fireEvent.click(await r.findByLabelText('Record a voice message'));
  await waitFor(() => expect(held).toHaveLength(1));
  await act(async () => { held[0].onDone(new Blob(['x'], { type: 'audio/webm' }), 3); });
  // Switch to another conversation while the transcription is still running.
  await act(async () => {
    history.replaceState(null, '', '#chat/chat-b');
    window.dispatchEvent(new Event('hashchange'));
  });
  await act(async () => { finish({ text: 'spoken words', seconds: 3 }); });
  // Back to the first conversation: its draft holds the text.
  await act(async () => {
    history.replaceState(null, '', '#chat/chat-a');
    window.dispatchEvent(new Event('hashchange'));
  });
  await waitFor(() => expect((r.getByLabelText('Message Atlas') as HTMLTextAreaElement).value)
    .toBe('first note spoken words'));
});

test('when the computer says voice is off, the button explains why and nothing is recorded', async () => {
  setupApp();
  vi.spyOn(api, 'voice').mockResolvedValue({ on: false });
  const { seam, held } = stubSeam();
  activeSeam.current = seam;
  const upload = vi.spyOn(api, 'transcribe');
  const r = render(<App />);
  await waitFor(() => expect(r.getByLabelText('Message Atlas')).toBeTruthy());
  fireEvent.click(await r.findByLabelText('Voice messages are switched off'));
  await waitFor(() => expect(r.getByRole('alert').textContent).toContain('switched off'));
  expect(held).toHaveLength(0);
  expect(upload).not.toHaveBeenCalled();
});
