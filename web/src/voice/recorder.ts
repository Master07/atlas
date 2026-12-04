// The microphone, behind one injectable seam (rule 11). The cockpit never calls getUserMedia
// until the microphone button is tapped, stops every track however a recording ends, and gives
// up by itself at the hard limit. Tests pass a stub so no test opens a real microphone.
//
// A recorder sends the whole recording to `onDone` when it ends. There are two ways recording
// can end: kept (the person tapped Stop, or the limit timer stopped it) and thrown away (Escape,
// switching conversation, leaving the page, unmounting, or a newer attempt). A thrown-away
// recording frees the microphone but must never reach `onDone`, so it is never uploaded.
// Either way the tracks are stopped exactly once and at most one of `onDone`/`onError` fires.

export const LIMIT_SECONDS = 60;
export const MAX_BYTES = 2 * 1024 * 1024;

// The three media types a browser's MediaRecorder makes, in the order Atlas prefers them. The
// route refuses anything else; a parameter such as `codecs=opus` is ignored there.
export const TYPES = ['audio/webm;codecs=opus', 'audio/ogg;codecs=opus', 'audio/mp4'];

export type RecorderCallbacks = {
  onDone: (blob: Blob, seconds: number) => void;
  onError: (message: string) => void;
};

export interface Recording {
  // Keep the recording: stop the recorder and the tracks, then deliver it to `onDone`.
  stop(): void;
  // Throw the recording away: stop the recorder and the tracks, and never deliver it.
  cancel(): void;
  readonly stopped: boolean;
}

export interface Seam {
  // One call = one microphone request. Called only by the button's tap.
  start(type: string, callbacks: RecorderCallbacks): Promise<Recording>;
  // The type this browser can record, or null when it can't record at all.
  pickType(): string | null;
}

// The plain sentences the cockpit shows (rule 10). The browser's own message never reaches them.
export const MESSAGES = {
  refused: "Atlas can't use the microphone. Allow it for this page in your browser's settings.",
  missing: 'This computer has no microphone Atlas can use. Plug one in, then try again.',
  unsupported: "This browser can't record. Try a current Chrome, Edge, Firefox or Safari.",
  tooBig: 'That recording is too big. Record a shorter one, then try again.',
  unknown: "Atlas couldn't use the microphone. Try again.",
  // Matches the computer's own refusal (web_voice.OFF).
  off: "Voice messages are switched off for now, because speech recognition isn't accurate enough yet. " +
    'The voice guide explains how to switch them on.'
};

function supported(mime: string): boolean {
  const api = (globalThis as { MediaRecorder?: { isTypeSupported?: (t: string) => boolean } }).MediaRecorder;
  return Boolean(api?.isTypeSupported?.(mime));
}

// The sentence for a getUserMedia refusal, from the error's name.
export function refusalMessage(error: unknown): string {
  const name = (error as { name?: string } | null)?.name;
  if (name === 'NotFoundError' || name === 'OverconstrainedError') {
    return MESSAGES.missing;
  }
  if (name === 'NotSupportedError') {
    return MESSAGES.unsupported;
  }
  return MESSAGES.refused;
}

// The real seam, over the browser's own getUserMedia and MediaRecorder.
export const mediaSeam: Seam = {
  pickType() {
    if (typeof navigator === 'undefined' || !navigator.mediaDevices?.getUserMedia) {
      return null;
    }
    if (typeof globalThis.MediaRecorder === 'undefined') {
      return null;
    }
    return TYPES.find(supported) ?? null;
  },
  async start(type: string, callbacks: RecorderCallbacks) {
    let media: MediaStream;
    try {
      media = await navigator.mediaDevices.getUserMedia({ audio: true });
    } catch (error) {
      callbacks.onError(refusalMessage(error));
      return finished();
    }
    const tracks = media.getTracks();
    let stopped = false;
    let settled = false;
    // Set when the recording is thrown away: the tracks stop, but onDone never fires.
    let discarded = false;
    let recorder: MediaRecorder | null = null;
    const startedAt = Date.now();
    const chunks: Blob[] = [];

    const finish = () => {
      if (settled) {
        return;
      }
      settled = true;
      if (discarded) {
        return;
      }
      callbacks.onDone(new Blob(chunks, { type }), (Date.now() - startedAt) / 1000);
    };

    const stopRecording = () => {
      if (stopped) {
        return;
      }
      stopped = true;
      try {
        if (recorder && recorder.state !== 'inactive') {
          recorder.stop();
        }
      } catch {
        finish();
      }
      // Every track is stopped, so the microphone is released at once and the browser's icon goes away.
      for (const track of tracks) {
        try {
          track.stop();
        } catch {
          // a track that has already ended needs no stopping
        }
      }
    };

    const cancelRecording = () => {
      discarded = true;
      stopRecording();
    };

    try {
      recorder = new MediaRecorder(media, { mimeType: type });
    } catch {
      stopRecording();
      callbacks.onError(MESSAGES.unsupported);
      return { stop: stopRecording, cancel: cancelRecording, get stopped() { return stopped; } };
    }
    recorder.ondataavailable = event => {
      if (event.data && event.data.size > 0) {
        chunks.push(event.data);
      }
    };
    recorder.onstop = finish;
    recorder.onerror = () => {
      // The browser may also fire onstop after an error; settle first so exactly one of
      // onDone/onError reaches the button, and a broken recording is never uploaded. A cancelled
      // recording never reports: its error belongs to an attempt nobody wants any more.
      if (settled || discarded) {
        return;
      }
      settled = true;
      stopRecording();
      callbacks.onError(MESSAGES.unknown);
    };
    try {
      recorder.start();
    } catch {
      // Starting can fail (an unsupported type in an unusual browser). Release the microphone
      // and report it; never leave tracks running on a failed start.
      settled = true;
      stopRecording();
      callbacks.onError(MESSAGES.unsupported);
    }
    return { stop: stopRecording, cancel: cancelRecording, get stopped() { return stopped; } };
  }
};

function finished(): Recording {
  return {
    stopped: true,
    stop() {
      // already finished
    },
    cancel() {
      // already finished
    }
  };
}

export function formatTime(seconds: number): string {
  const whole = Math.max(0, Math.floor(seconds));
  return `${Math.floor(whole / 60)}:${String(whole % 60).padStart(2, '0')}`;
}
