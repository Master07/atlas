// The recorder seam: choosing a type the browser supports, and releasing every track however a
// recording ends (rule 11). A stub MediaRecorder and getUserMedia, so no test opens a microphone.
import { afterEach, expect, test, vi } from 'vitest';
import { mediaSeam, refusalMessage, MESSAGES, TYPES } from './recorder';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

type Event = { data?: Blob };

function stubBrowser(options: { types?: string[]; getUserMedia?: (c: unknown) => Promise<unknown> } = {}) {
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
      // recording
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
