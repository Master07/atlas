// The recorder seam: choosing a type the browser supports, and releasing every track however a
// recording ends (rule 11). A stub MediaRecorder and getUserMedia, so no test opens a microphone.
import { afterEach, expect, test, vi } from 'vitest';
import { mediaSeam, refusalMessage, MESSAGES, TYPES } from './recorder';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

type Event = { data?: Blob };

function stubBrowser(options: { types?: string[]; getUserMedia?: (c: unknown) => Promise<unknown>;
  startThrows?: boolean } = {}) {
  const supported = options.types ?? TYPES;
  const recorders: { state: string; onstop: (() => void) | null; ondataavailable: ((e: Event) => void) | null;
    onerror: (() => void) | null; stop: () => void }[] = [];
  class MediaRecorder {
    static isTypeSupported(type: string) {
      return supported.includes(type);
    }
    state = 'recording';
    onstop: (() => void) | null = null;
    ondataavailable: ((e: Event) => void) | null = null;
    onerror: (() => void) | null = null;
    constructor(_stream: unknown, cfg: { mimeType: string }) {
      this.type = cfg.mimeType;
      recorders.push(this);
    }
    type = '';
    start() {
      if (options.startThrows) throw new Error('start failed');
    }
    stop() {
      this.state = 'inactive';
      this.ondataavailable?.({ data: new Blob(['audio'], { type: 'audio/webm' }) });
      this.onstop?.();
    }
  }
  const tracks: { stopped: boolean; stop(): void }[] = [];
  const getUserMedia = options.getUserMedia ?? (async () => {
    const track = { stopped: false, stop() { this.stopped = true; } };
    tracks.push(track);
    return { getTracks: () => [track] };
  });
  vi.stubGlobal('MediaRecorder', MediaRecorder);
  vi.stubGlobal('navigator', { mediaDevices: { getUserMedia } });
  return { recorders, tracks };
}

test('the type chosen is one the browser supports, from the three', () => {
  stubBrowser({ types: ['audio/mp4'] });
  expect(mediaSeam.pickType()).toBe('audio/mp4');
  stubBrowser({ types: ['audio/ogg;codecs=opus'] });
  expect(mediaSeam.pickType()).toBe('audio/ogg;codecs=opus');
  stubBrowser({ types: [] });
  expect(mediaSeam.pickType()).toBeNull();
});

test('a browser without getUserMedia or MediaRecorder cannot record', () => {
  vi.stubGlobal('navigator', {});
  expect(mediaSeam.pickType()).toBeNull();
  vi.stubGlobal('navigator', undefined);
  expect(mediaSeam.pickType()).toBeNull();
});

test('every track is stopped when the person taps Stop', async () => {
  const { tracks } = stubBrowser();
  const onDone = vi.fn();
  const recording = await mediaSeam.start('audio/webm', { onDone, onError: vi.fn() });
  expect(tracks).toHaveLength(1);
  recording.stop();
  expect(tracks[0].stopped).toBe(true);
  expect(recording.stopped).toBe(true);
  expect(onDone).toHaveBeenCalledTimes(1);
  expect(onDone.mock.calls[0][0].type).toBe('audio/webm');
});

test('stopping twice only stops the tracks once and settles once', async () => {
  const { tracks } = stubBrowser();
  const onDone = vi.fn();
  const recording = await mediaSeam.start('audio/webm', { onDone, onError: vi.fn() });
  recording.stop();
  recording.stop();
  expect(tracks.filter(t => t.stopped).length).toBe(1);
  expect(onDone).toHaveBeenCalledTimes(1);
});

test('a recorder that fails to start frees every track and reports one error', async () => {
  const { tracks } = stubBrowser({ startThrows: true });
  const onError = vi.fn();
  const onDone = vi.fn();
  const recording = await mediaSeam.start('audio/webm', { onDone, onError });
  expect(tracks.every(track => track.stopped)).toBe(true);  // the microphone is released
  expect(onError).toHaveBeenCalledWith(MESSAGES.unsupported);
  expect(onDone).not.toHaveBeenCalled();
  expect(recording.stopped).toBe(true);
});

test('a recorder error frees the microphone and settles once, without also delivering audio', async () => {
  const { tracks, recorders } = stubBrowser();
  const onError = vi.fn();
  const onDone = vi.fn();
  const recording = await mediaSeam.start('audio/webm', { onDone, onError });
  recorders[0].onerror?.();
  expect(onError).toHaveBeenCalledTimes(1);
  expect(onDone).not.toHaveBeenCalled();   // exactly one of onDone/onError fires
  expect(tracks.every(track => track.stopped)).toBe(true);
  expect(recording.stopped).toBe(true);
});

test('an error from a cancelled recorder is ignored', async () => {
  // Finding C: a recorder that was cancelled must never report afterwards; its error belongs to a
  // recording nobody wants and must not reach the button.
  const { tracks, recorders } = stubBrowser();
  const onError = vi.fn();
  const onDone = vi.fn();
  const recording = await mediaSeam.start('audio/webm', { onDone, onError });
  // A real browser can report an error without firing onstop first; that is the seam this guards.
  recorders[0].onstop = null;
  recording.cancel();
  expect(onError).not.toHaveBeenCalled();
  recorders[0].onerror?.();
  expect(onError).not.toHaveBeenCalled();
  expect(onDone).not.toHaveBeenCalled();
  expect(tracks.every(track => track.stopped)).toBe(true);
});

test('a refused microphone gives the fixed sentence and asks for no recording', async () => {
  stubBrowser({ getUserMedia: async () => { throw Object.assign(new Error('x'), { name: 'NotAllowedError' }); } });
  const onError = vi.fn();
  const recording = await mediaSeam.start('audio/webm', { onDone: vi.fn(), onError });
  expect(recording.stopped).toBe(true);
  expect(onError).toHaveBeenCalledWith(MESSAGES.refused);
});

test('the refusal sentences match the microphone errors', () => {
  expect(refusalMessage({ name: 'NotAllowedError' })).toBe(MESSAGES.refused);
  expect(refusalMessage({ name: 'NotFoundError' })).toBe(MESSAGES.missing);
  expect(refusalMessage({ name: 'NotSupportedError' })).toBe(MESSAGES.unsupported);
  expect(refusalMessage(null)).toBe(MESSAGES.refused);
});
