// The microphone button: the states, the draft rule, Escape, switching conversation, the limit,
// the microphone only on a tap and released at every ending, and the label for screen readers
// (rules 9, 11). A stub seam and a stub upload, so no test opens a real microphone or reaches the
// service.
import { afterEach, expect, test, vi } from 'vitest';
import { act, cleanup, fireEvent, render, waitFor } from '@testing-library/preact';
import { MicButton } from './MicButton';
import { MESSAGES, type Recording, type RecorderCallbacks, type Seam } from './recorder';

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

type Stub = Seam & {
  calls: { type: string }[];
  held: (RecorderCallbacks & { stopped: boolean; stop: () => void }) | null;
  heldList: RecorderCallbacks[];
  allStopped: () => boolean;
};

// A recorder the test drives by hand: `finish()` ends it as the browser would (onDone), `stop()`
// marks every track stopped. `start` is only called by a tap.
function seam(opts: { type?: string | null; fail?: string } = {}): Stub {
  const heldList: RecorderCallbacks[] = [];
  let tracksStopped = 0;
  let started = 0;
  const stub: Stub = {
    calls: [],
    held: null,
    heldList,
    pickType: () => (opts.type === undefined ? 'audio/webm;codecs=opus' : opts.type),
    async start(type, callbacks) {
      started += 1;
      stub.calls.push({ type });
      heldList.push(callbacks);
      if (opts.fail) {
        callbacks.onError(opts.fail);
        return { stopped: true, stop() {}, cancel() {} };
      }
      let stopped = false;
      const recording: Recording = {
        get stopped() {
          return stopped;
        },
        stop() {
          if (stopped) return;
          stopped = true;
          tracksStopped += 1;
        },
        cancel() {
          if (stopped) return;
          stopped = true;
          tracksStopped += 1;
        }
      };
      stub.held = Object.assign(callbacks, { get stopped() { return stopped; }, stop: recording.stop });
      return recording;
    },
    allStopped: () => tracksStopped === started
  };
  return stub;
}

const blob = (size = 1000, type = 'audio/webm;codecs=opus') =>
  Object.assign(new Blob([new Uint8Array(size)], { type }), {});

// A browser whose MediaRecorder delivers its whole recording whenever anything stops it, as a
// real one does: `stop()` fires ondataavailable and then onstop. The button's default seam is
// used, so these tests exercise the real recorder, not a stub.
function stubBrowser() {
  const tracks: { stopped: boolean; stop(): void }[] = [];
  const recorders: {
    state: string; onstop: (() => void) | null; ondataavailable: ((e: { data?: Blob }) => void) | null;
    onerror: (() => void) | null; start(): void; stop(): void;
  }[] = [];
  class MediaRecorder {
    static isTypeSupported() {
      return true;
    }
    state = 'recording';
    onstop: (() => void) | null = null;
    ondataavailable: ((e: { data?: Blob }) => void) | null = null;
    onerror: (() => void) | null = null;
    constructor(_stream: unknown, _cfg: { mimeType: string }) {
      recorders.push(this);
    }
    start() {
      // recording
    }
    stop() {
      this.state = 'inactive';
      this.ondataavailable?.({ data: new Blob(['clip'], { type: 'audio/webm' }) });
      this.onstop?.();
    }
  }
  const getUserMedia = async () => {
    const track = { stopped: false, stop() { this.stopped = true; } };
    tracks.push(track);
    return { getTracks: () => [track] };
  };
  vi.stubGlobal('MediaRecorder', MediaRecorder);
  vi.stubGlobal('navigator', { mediaDevices: { getUserMedia } });
  return { tracks, recorders };
}

// A seam whose start() resolves only when the test says so: the microphone prompt is still open.
function pendingSeam() {
  const tracks: { stopped: boolean; stop(): void }[] = [];
  let callbacks: RecorderCallbacks | null = null;
  let deliver!: (recording: Recording) => void;
  let made: { stops: number; cancels: number; stopped: boolean } | null = null;
  const seam = {
    calls: 0,
    pickType: () => 'audio/webm;codecs=opus',
    start(_type: string, cb: RecorderCallbacks) {
      seam.calls += 1;
      callbacks = cb;
      return new Promise<Recording>(resolve => { deliver = resolve; });
    }
  };
  const release = () => {
    const track = { stopped: false, stop() { this.stopped = true; } };
    tracks.push(track);
    const state = { stops: 0, cancels: 0, stopped: false };
    made = state;
    const settle = () => {
      if (state.stopped) return false;
      state.stopped = true;
      track.stop();
      return true;
    };
    deliver({
      get stopped() { return state.stopped; },
      stop() {
        state.stops += 1;
        if (settle()) callbacks?.onDone(new Blob(['clip'], { type: 'audio/webm' }), 1);
      },
      cancel() {
        state.cancels += 1;
        settle();
      }
    } as Recording);
  };
  return { seam, release, tracks, made: () => made };
}

function renderButton(props: Partial<Parameters<typeof MicButton>[0]> = {}) {
  const onText = vi.fn();
  const r = render(<MicButton sessionId="a" suspended={false} disabled={false} onText={onText} {...props} />);
  return { r, onText };
}

test('the note is rendered and never hidden on a phone', async () => {
  // Finding A: a <= 480 px rule once hid `.voice-note`, so every error and "Transcribing…" vanished
  // from a phone. The note must render and reach the accessibility tree. (The stylesheet rule
  // itself is checked in phone-layout.test.ts at the web root; a `?raw` import to a .css file comes
  // through empty under this test setup, so it is read from disk there.)
  const s = seam();
  const upload = vi.fn().mockRejectedValue(new Error(MESSAGES.unknown));
  const { r } = renderButton({ seam: s, upload });
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(s.calls).toHaveLength(1));
  await act(async () => { s.heldList[0].onDone(blob(), 3); });
  const note = await waitFor(() => r.getByRole('alert'));
  expect(note.textContent).toBe(MESSAGES.unknown);
});

test('loading and rendering make no microphone call', async () => {
  const s = seam();
  const get = vi.fn();
  vi.stubGlobal('navigator', { mediaDevices: { getUserMedia: get } });
  const { r } = renderButton({ seam: s });
  await waitFor(() => expect(r.container.querySelector('button')).toBeTruthy());
  expect(s.calls).toHaveLength(0);
  expect(get).not.toHaveBeenCalled();
  vi.unstubAllGlobals();
});

test('one tap makes exactly one microphone call, and the button turns into a Stop with the time', async () => {
  const s = seam();
  const { r } = renderButton({ seam: s });
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(s.calls).toHaveLength(1));
  expect(s.calls[0].type).toBe('audio/webm;codecs=opus');
  expect(r.getByLabelText('Stop recording (0:00 of 1:00)')).toBeTruthy();
  expect(r.container.textContent).toContain('0:00 of 1:00');
});

test('the limit stops the recording by itself, and the text lands in the draft unsent', async () => {
  vi.useFakeTimers();
  const s = seam();
  const upload = vi.fn().mockResolvedValue({ text: 'hello there', seconds: 60 });
  const { r, onText } = renderButton({ seam: s, upload });
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await act(async () => { await vi.advanceTimersByTimeAsync(0); });
  expect(s.calls).toHaveLength(1);
  // The limit fires by itself (fake timers drive the button's own clock).
  await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
  expect(s.allStopped()).toBe(true);              // the track was stopped at the limit
  // The recorder ended on its own (the seam's onDone) once the button stopped it.
  await act(async () => { s.heldList[0].onDone(blob(), 60); });
  await waitFor(() => expect(upload).toHaveBeenCalledTimes(1));
  await waitFor(() => expect(onText).toHaveBeenCalledWith('a', 'hello there'));
  expect(r.container.textContent).not.toContain('Transcribing'); // back to idle
  // Nothing was sent: the only request the button makes is the upload, never a run.
  expect(upload).toHaveBeenCalledTimes(1);
});

test('Escape throws the recording away, frees the microphone and uploads nothing', async () => {
  const s = seam();
  const upload = vi.fn();
  const { r, onText } = renderButton({ seam: s, upload });
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(s.calls).toHaveLength(1));
  await act(async () => {
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  });
  await waitFor(() => expect(r.getByLabelText('Record a voice message')).toBeTruthy());
  expect(s.allStopped()).toBe(true);
  expect(upload).not.toHaveBeenCalled();
  expect(onText).not.toHaveBeenCalled();
});

test('switching conversation mid-recording throws it away and frees the microphone', async () => {
  const s = seam();
  const upload = vi.fn();
  const onText = vi.fn();
  const r = render(<MicButton sessionId="a" suspended={false} disabled={false} onText={onText} seam={s} upload={upload} />);
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(s.calls).toHaveLength(1));
  r.rerender(<MicButton sessionId="b" suspended={false} disabled={false} onText={onText} seam={s} upload={upload} />);
  await waitFor(() => expect(s.allStopped()).toBe(true));
  expect(upload).not.toHaveBeenCalled();
});

test('switching conversation mid-transcription puts the text in the first one’s draft', async () => {
  const s = seam();
  let finish!: (value: { text: string; seconds: number }) => void;
  const upload = vi.fn().mockImplementation(() => new Promise(resolve => { finish = resolve; }));
  const onText = vi.fn();
  const r = render(<MicButton sessionId="first" suspended={false} disabled={false} onText={onText} seam={s} upload={upload} />);
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(s.calls).toHaveLength(1));
  await act(async () => { s.heldList[0].onDone(blob(), 3); });
  await waitFor(() => expect(upload).toHaveBeenCalled());
  r.rerender(<MicButton sessionId="second" suspended={false} disabled={false} onText={onText} seam={s} upload={upload} />);
  await act(async () => { finish({ text: 'from the first', seconds: 3 }); });
  await waitFor(() => expect(onText).toHaveBeenCalledWith('first', 'from the first'));
});

test('unmounting while recording stops every track', async () => {
  const s = seam();
  const r = render(<MicButton sessionId="a" suspended={false} disabled={false} onText={() => {}} seam={s} />);
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(s.held).not.toBeNull());
  r.unmount();
  // begin() assigns the held recording after its await, so the stop lands a microtask later.
  await waitFor(() => expect(s.allStopped()).toBe(true));
});

test('a refused microphone shows the fixed sentence next to the button', async () => {
  const s = seam({ fail: MESSAGES.refused });
  const { r } = renderButton({ seam: s });
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(r.getByRole('alert').textContent).toBe(MESSAGES.refused));
  expect(r.getByRole('alert').textContent).toContain('browser');
});

test('a browser that cannot record says so, and makes no microphone request', async () => {
  const s = seam({ type: null });
  const { r } = renderButton({ seam: s });
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(r.getByRole('alert').textContent).toBe(MESSAGES.unsupported));
  expect(s.calls).toHaveLength(0);
});

test('a recording over the size limit is refused without uploading', async () => {
  const s = seam();
  const upload = vi.fn();
  const { r } = renderButton({ seam: s, upload });
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(s.calls).toHaveLength(1));
  await act(async () => { s.heldList[0].onDone(blob(2 * 1024 * 1024 + 1), 60); });
  await waitFor(() => expect(r.getByRole('alert').textContent).toBe(MESSAGES.tooBig));
  expect(upload).not.toHaveBeenCalled();
});

test('the upload’s own plain sentence is shown when it fails', async () => {
  const s = seam();
  const upload = vi.fn().mockRejectedValue(new Error("Atlas didn't hear any words. Try again, a little closer to the microphone."));
  const { r, onText } = renderButton({ seam: s, upload });
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(s.calls).toHaveLength(1));
  await act(async () => { s.heldList[0].onDone(blob(), 3); });
  await waitFor(() => expect(r.getByRole('alert').textContent).toContain("didn't hear any words"));
  expect(onText).not.toHaveBeenCalled();
});

test('the label says the state for screen readers', async () => {
  const s = seam();
  const { r } = renderButton({ seam: s });
  expect(r.getByLabelText('Record a voice message')).toBeTruthy();
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(r.getByLabelText('Stop recording (0:00 of 1:00)')).toBeTruthy());
});

test('a suspended Atlas refuses before asking for the microphone', async () => {
  const s = seam();
  const { r } = renderButton({ seam: s, suspended: true });
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(r.getByRole('alert').textContent).toContain('suspended'));
  expect(s.calls).toHaveLength(0);
});

// Rule 11: a thrown-away recording is never uploaded and its text never reaches a draft. The
// seam below is the real recorder over a stub browser: stopping it delivers its onstop, as a
// MediaRecorder does, so a plain stop() would upload what the person threw away.
test('Escape throws the recording away: nothing uploaded, no text, the microphone freed', async () => {
  const { tracks } = stubBrowser();
  const upload = vi.fn().mockResolvedValue({ text: 'spoken words', seconds: 3 });
  const onText = vi.fn();
  const r = render(<MicButton sessionId="a" suspended={false} disabled={false} onText={onText} upload={upload} />);
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(r.getByLabelText('Stop recording (0:00 of 1:00)')).toBeTruthy());
  await act(async () => {
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  });
  await waitFor(() => expect(r.getByLabelText('Record a voice message')).toBeTruthy());
  await act(async () => { await Promise.resolve(); });
  expect(tracks.every(t => t.stopped)).toBe(true);   // the microphone was released
  expect(upload).not.toHaveBeenCalled();             // nothing was uploaded
  expect(onText).not.toHaveBeenCalled();             // no text reached a draft
});

test('switching conversation throws the recording away: nothing uploaded, no text', async () => {
  const { tracks } = stubBrowser();
  const upload = vi.fn().mockResolvedValue({ text: 'spoken words', seconds: 3 });
  const onText = vi.fn();
  const r = render(<MicButton sessionId="a" suspended={false} disabled={false} onText={onText} upload={upload} />);
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(r.getByLabelText('Stop recording (0:00 of 1:00)')).toBeTruthy());
  r.rerender(<MicButton sessionId="b" suspended={false} disabled={false} onText={onText} upload={upload} />);
  await act(async () => { await Promise.resolve(); });
  expect(tracks.every(t => t.stopped)).toBe(true);
  expect(upload).not.toHaveBeenCalled();
  expect(onText).not.toHaveBeenCalled();
});

test('leaving the page throws the recording away: nothing uploaded, no text', async () => {
  const { tracks } = stubBrowser();
  const upload = vi.fn().mockResolvedValue({ text: 'spoken words', seconds: 3 });
  const onText = vi.fn();
  const r = render(<MicButton sessionId="a" suspended={false} disabled={false} onText={onText} upload={upload} />);
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(r.getByLabelText('Stop recording (0:00 of 1:00)')).toBeTruthy());
  await act(async () => { window.dispatchEvent(new Event('pagehide')); });
  await act(async () => { await Promise.resolve(); });
  expect(tracks.every(t => t.stopped)).toBe(true);
  expect(upload).not.toHaveBeenCalled();
  expect(onText).not.toHaveBeenCalled();
});

test('leaving the page resets the button to idle, not a dead Stop', async () => {
  // Finding L: pagehide cancelled the recording but left the button showing Stop, so a page
  // restored from the back-forward cache offered a dead Stop.
  const { tracks } = stubBrowser();
  const r = render(<MicButton sessionId="a" suspended={false} disabled={false} onText={() => {}} upload={vi.fn()} />);
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(r.getByLabelText('Stop recording (0:00 of 1:00)')).toBeTruthy());
  await act(async () => { window.dispatchEvent(new Event('pagehide')); await Promise.resolve(); });
  expect(r.getByLabelText('Record a voice message')).toBeTruthy();
  expect(tracks.every(t => t.stopped)).toBe(true);
});

// Rule 11: no recording without a visible Stop. If the person throws the attempt away while the
// microphone prompt is still open, the recording must be cancelled the moment it starts, not run
// unseen on the idle button and upload at the limit.
test('Escape while the microphone prompt is open: the recording is cancelled when it starts', async () => {
  vi.useFakeTimers();
  const { seam, release, tracks, made } = pendingSeam();
  const upload = vi.fn().mockResolvedValue({ text: 'spoken words', seconds: 60 });
  const onText = vi.fn();
  const r = render(<MicButton sessionId="a" suspended={false} disabled={false} onText={onText} seam={seam} upload={upload} />);
  fireEvent.click(r.getByLabelText('Record a voice message'));
  expect(seam.calls).toBe(1);
  await act(async () => { await vi.advanceTimersByTimeAsync(0); });
  // Escape arrives while start() is still pending; the button goes back to idle.
  await act(async () => {
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  });
  expect(r.getByLabelText('Record a voice message')).toBeTruthy();
  // The microphone prompt is answered now: the recording must be cancelled at once.
  await act(async () => { release(); await Promise.resolve(); });
  expect(tracks.every(t => t.stopped)).toBe(true);
  expect(made()?.cancels).toBe(1);
  expect(made()?.stops).toBe(0);
  // No timer runs, and no upload ever happens, even past the limit.
  await act(async () => { await vi.advanceTimersByTimeAsync(61_000); });
  expect(upload).not.toHaveBeenCalled();
  expect(onText).not.toHaveBeenCalled();
  expect(r.getByLabelText('Record a voice message')).toBeTruthy();
});

test('a tap on Stop while the microphone prompt is open cancels the pending attempt', async () => {
  // Finding B: the clock used to start before the microphone was granted, so a tap on Stop during
  // the prompt was lost. The waiting state has its own Stop that cancels the pending request.
  vi.useFakeTimers();
  const { seam, release, tracks, made } = pendingSeam();
  const upload = vi.fn();
  const { r } = renderButton({ seam, upload });
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await act(async () => { await vi.advanceTimersByTimeAsync(0); });
  const cancel = r.getByLabelText('Waiting for the microphone…');
  await act(async () => { fireEvent.click(cancel); });
  expect(r.getByLabelText('Record a voice message')).toBeTruthy();  // back to idle at once
  await act(async () => { release(); await Promise.resolve(); });
  expect(tracks.every(t => t.stopped)).toBe(true);
  expect(made()?.cancels).toBe(1);
  expect(made()?.stops).toBe(0);
  await act(async () => { await vi.advanceTimersByTimeAsync(61_000); });
  expect(upload).not.toHaveBeenCalled();
  expect(r.getByLabelText('Record a voice message')).toBeTruthy();
});

test('time spent waiting for the microphone does not count toward the limit', async () => {
  // Finding B: prompt time used to eat the 60 s. The clock starts only when the microphone is granted.
  vi.useFakeTimers();
  const { seam, release, made } = pendingSeam();
  const upload = vi.fn().mockResolvedValue({ text: 'words', seconds: 1 });
  const { r } = renderButton({ seam, upload });
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
  expect(r.getByLabelText('Waiting for the microphone…')).toBeTruthy();  // still waiting
  await act(async () => { release(); await Promise.resolve(); });
  expect(r.container.textContent).toContain('0:00 of 1:00');             // clock starts at the grant
  await act(async () => { await vi.advanceTimersByTimeAsync(59_000); });
  expect(made()?.stopped).toBe(false);                                   // prompt time didn't count
  await act(async () => { await vi.advanceTimersByTimeAsync(1_500); });
  expect(made()?.stopped).toBe(true);                                    // the full limit from the grant
});

test('switching conversation while the microphone prompt is open cancels when it starts', async () => {
  vi.useFakeTimers();
  const { seam, release, tracks, made } = pendingSeam();
  const upload = vi.fn().mockResolvedValue({ text: 'spoken words', seconds: 60 });
  const onText = vi.fn();
  const r = render(<MicButton sessionId="a" suspended={false} disabled={false} onText={onText} seam={seam} upload={upload} />);
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await act(async () => { await vi.advanceTimersByTimeAsync(0); });
  r.rerender(<MicButton sessionId="b" suspended={false} disabled={false} onText={onText} seam={seam} upload={upload} />);
  await act(async () => { release(); await Promise.resolve(); });
  expect(tracks.every(t => t.stopped)).toBe(true);
  expect(made()?.cancels).toBe(1);
  await act(async () => { await vi.advanceTimersByTimeAsync(61_000); });
  expect(upload).not.toHaveBeenCalled();
  expect(onText).not.toHaveBeenCalled();
});

test('unmounting while the microphone prompt is open cancels when it starts', async () => {
  vi.useFakeTimers();
  const { seam, release, tracks, made } = pendingSeam();
  const upload = vi.fn();
  const r = render(<MicButton sessionId="a" suspended={false} disabled={false} onText={() => {}} seam={seam} upload={upload} />);
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await act(async () => { await vi.advanceTimersByTimeAsync(0); });
  await act(async () => { r.unmount(); });
  await act(async () => { release(); await Promise.resolve(); });
  expect(tracks.every(t => t.stopped)).toBe(true);
  expect(made()?.cancels).toBe(1);
  await act(async () => { await vi.advanceTimersByTimeAsync(61_000); });
  expect(upload).not.toHaveBeenCalled();
});

test('an abandoned attempt’s error cannot cancel a newer recording', async () => {
  // Finding C: attempt A is pending, Escape abandons it, then B is recording. When A's microphone
  // request fails late, its error must not touch B or show itself.
  vi.useFakeTimers();
  const pending: { callbacks: RecorderCallbacks; resolve: (r: Recording) => void; state: { stopped: boolean } }[] = [];
  const seam = {
    calls: 0,
    pickType: () => 'audio/webm;codecs=opus',
    start(_type: string, callbacks: RecorderCallbacks) {
      seam.calls += 1;
      let resolve!: (r: Recording) => void;
      const promise = new Promise<Recording>(r => { resolve = r; });
      pending.push({ callbacks, resolve, state: { stopped: false } });
      return promise;
    }
  };
  const answer = (index: number) => {
    const held = pending[index];
    held.resolve({
      get stopped() { return held.state.stopped; },
      stop() {
        held.state.stopped = true;
        held.callbacks.onDone(new Blob(['x'], { type: 'audio/webm' }), 1);
      },
      cancel() { held.state.stopped = true; }
    });
  };
  const upload = vi.fn();
  const onText = vi.fn();
  const r = render(<MicButton sessionId="a" suspended={false} disabled={false} onText={onText} seam={seam} upload={upload} />);
  fireEvent.click(r.getByLabelText('Record a voice message'));   // A: microphone request pending
  await act(async () => { await vi.advanceTimersByTimeAsync(0); });
  await act(async () => {
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  });
  fireEvent.click(r.getByLabelText('Record a voice message'));    // B: a fresh attempt
  await act(async () => { await vi.advanceTimersByTimeAsync(0); });
  await act(async () => { answer(1); await Promise.resolve(); });  // B is recording
  expect(r.getByLabelText('Stop recording (0:00 of 1:00)')).toBeTruthy();
  // A's microphone request fails only now.
  await act(async () => { pending[0].callbacks.onError('the old attempt failed'); await Promise.resolve(); });
  // B is untouched, and no old error is shown.
  expect(r.getByLabelText('Stop recording (0:00 of 1:00)')).toBeTruthy();
  expect(r.queryByRole('alert')).toBeNull();
  expect(r.container.textContent).not.toContain('the old attempt failed');
});

test('a second tap while the first microphone request is open starts no second recording', async () => {
  const { seam, release, tracks } = pendingSeam();
  const upload = vi.fn().mockResolvedValue({ text: 'spoken words', seconds: 3 });
  const onText = vi.fn();
  const r = render(<MicButton sessionId="a" suspended={false} disabled={false} onText={onText} seam={seam} upload={upload} />);
  // Two taps before the button has re-rendered: both reach begin() with the state still idle.
  const button = r.getByLabelText('Record a voice message');
  await act(async () => {
    button.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    button.dispatchEvent(new MouseEvent('click', { bubbles: true }));
  });
  expect(seam.calls).toBe(1);              // one microphone request, not two
  await act(async () => { release(); await Promise.resolve(); });
  expect(tracks).toHaveLength(1);          // one recording, not two
  expect(r.getByLabelText('Stop recording (0:00 of 1:00)')).toBeTruthy();
});

// Rule 9/11: leaving the page during a transcription is not a reason to reset the button. The
// upload is still in flight. If pagehide reset the button to idle a new recording could start, and
// when the old upload settled it would deliver to that new conversation, hide the new recording's
// Stop while its microphone ran, or cancel it. These are the three interleavings.

test('leaving the page during a transcription keeps the text for the conversation it started in', async () => {
  // Interleaving 1: a new recording starts after pagehide (so a new conversation becomes the
  // origin), then the old upload settles. Its text must reach the conversation the old recording
  // started in, never the new one.
  const s = seam();
  let finish!: (value: { text: string; seconds: number }) => void;
  const upload = vi.fn().mockImplementation(() => new Promise(resolve => { finish = resolve; }));
  const onText = vi.fn();
  const r = render(<MicButton sessionId="a" suspended={false} disabled={false} onText={onText} seam={s} upload={upload} />);
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(s.calls).toHaveLength(1));
  await act(async () => { s.heldList[0].onDone(blob(), 3); });
  await waitFor(() => expect(upload).toHaveBeenCalled());
  // Leave the page mid-transcription, then switch conversation and tap to record again. On the
  // old code that tap starts a new recording whose conversation becomes the origin.
  await act(async () => { window.dispatchEvent(new Event('pagehide')); });
  r.rerender(<MicButton sessionId="b" suspended={false} disabled={false} onText={onText} seam={s} upload={upload} />);
  await act(async () => { fireEvent.click(r.getByRole('button')); await Promise.resolve(); });
  await act(async () => { finish({ text: 'spoken words', seconds: 3 }); });
  expect(onText).toHaveBeenCalledTimes(1);
  expect(onText).toHaveBeenCalledWith('a', 'spoken words');
});

test('leaving the page during a transcription does not reset the button to idle', async () => {
  // Interleaving 2: pagehide must not reset a transcription in flight to idle. Reset to idle and a
  // tap starts a new recording, whose Stop the settling upload would then hide.
  const s = seam();
  let finish!: (value: { text: string; seconds: number }) => void;
  const upload = vi.fn().mockImplementation(() => new Promise(resolve => { finish = resolve; }));
  const onText = vi.fn();
  const r = render(<MicButton sessionId="a" suspended={false} disabled={false} onText={onText} seam={s} upload={upload} />);
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(s.calls).toHaveLength(1));
  await act(async () => { s.heldList[0].onDone(blob(), 3); });
  await waitFor(() => expect(upload).toHaveBeenCalled());
  await act(async () => { window.dispatchEvent(new Event('pagehide')); });
  await act(async () => { fireEvent.click(r.getByRole('button')); await Promise.resolve(); });
  // Still transcribing: no microphone was asked for a second time, and no Stop is offered.
  expect(s.calls).toHaveLength(1);
  expect(r.queryByLabelText('Record a voice message')).toBeNull();
  expect(r.container.textContent).toContain('Transcribing');
  await act(async () => { finish({ text: 'spoken words', seconds: 3 }); });
  // Once the upload has settled the button is idle again for a fresh recording.
  expect(r.getByLabelText('Record a voice message')).toBeTruthy();
  expect(onText).toHaveBeenCalledWith('a', 'spoken words');
});

test('a failed transcription after the page is left cannot cancel a later recording', async () => {
  // Interleaving 3: the old upload fails after pagehide. On the old code pagehide first reset the
  // button to idle, a new recording started, and this failure tore it down. It must not: no second
  // microphone is ever asked for, and no track is left running.
  const s = seam();
  let reject!: (error: Error) => void;
  const upload = vi.fn().mockImplementation(() => new Promise((_resolve, fail) => { reject = fail; }));
  const onText = vi.fn();
  const r = render(<MicButton sessionId="a" suspended={false} disabled={false} onText={onText} seam={s} upload={upload} />);
  fireEvent.click(r.getByLabelText('Record a voice message'));
  await waitFor(() => expect(s.calls).toHaveLength(1));
  await act(async () => { s.heldList[0].onDone(blob(), 3); });
  await waitFor(() => expect(upload).toHaveBeenCalled());
  await act(async () => { window.dispatchEvent(new Event('pagehide')); });
  r.rerender(<MicButton sessionId="b" suspended={false} disabled={false} onText={onText} seam={s} upload={upload} />);
  await act(async () => { fireEvent.click(r.getByRole('button')); await Promise.resolve(); });
  await act(async () => { reject(new Error('boom')); });
  expect(s.calls).toHaveLength(1);            // no second recording started, so none was cancelled
  expect(s.allStopped()).toBe(true);          // and no microphone was left running
  expect(r.getByRole('alert').textContent).toBe('boom');   // this attempt's own sentence
});

test('while voice is switched off, a tap explains why and never opens the microphone or uploads', async () => {
  const s = seam();
  const upload = vi.fn();
  const { r } = renderButton({ seam: s, upload, available: false });
  const button = r.getByLabelText('Voice messages are switched off');
  fireEvent.click(button);
  const note = await waitFor(() => r.getByRole('alert'));
  expect(note.textContent).toBe(MESSAGES.off);
  expect(s.calls).toHaveLength(0);
  expect(upload).not.toHaveBeenCalled();
});
