// The microphone button beside the message box (rules 9, 11). Tapping it records; tapping
// Stop ends the recording; the computer turns it into text and the text is added to the
// *starting* conversation's draft, unsent, with the box focused. Nothing is sent.
import { useEffect, useRef, useState } from 'preact/hooks';
import { Icon } from '../Icons';
import { api } from '../api';
import {
  LIMIT_SECONDS, MAX_BYTES, MESSAGES, mediaSeam, type Recording, type Seam, formatTime
} from './recorder';

// The states the button (and its one line of help) can be in.
type State = 'idle' | 'recording' | 'transcribing' | 'error';

export interface MicButtonProps {
  // The conversation the recording started in; the text lands in that draft even if the person
  // has switched since.
  sessionId: string;
  suspended: boolean;
  disabled: boolean;
  // Add `text` to that conversation's draft (old text + a space + the new text), and focus the box.
  onText: (sessionId: string, text: string) => void;
  // For tests: the microphone seam and the upload, so neither is real.
  seam?: Seam;
  upload?: (recording: Blob) => Promise<{ text: string; seconds: number }>;
}

// Tests that render the whole App set this once, so no test in the app opens a real microphone.
export const activeSeam: { current: Seam | null } = { current: null };

export function MicButton(props: MicButtonProps) {
  const seam = props.seam ?? activeSeam.current ?? mediaSeam;
  const upload = props.upload ?? api.transcribe;
  const [state, setState] = useState<State>('idle');
  const [seconds, setSeconds] = useState(0);
  const [message, setMessage] = useState('');
  const recording = useRef<Recording | null>(null);
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);
  const startedAt = useRef(0);
  // The session the recording started in, held so switching conversation doesn't lose it.
  const origin = useRef(props.sessionId);
  // A component that unmounts mid-transcription must not add its text to a gone screen.
  const gone = useRef(false);

  const clearTimer = () => {
    if (timer.current !== null) {
      clearInterval(timer.current);
      timer.current = null;
    }
  };

  // Throw a recording away (Escape, switching conversation, leaving the page, unmounting, or a
  // failure): free the microphone without ever uploading it or adding its text to a draft.
  const discard = () => {
    const active = recording.current;
    recording.current = null;
    active?.cancel();
  };

  const fail = (text: string) => {
    clearTimer();
    discard();
    setMessage(text);
    setState('error');
  };

  // The recording ended and is kept (Stop, or the limit): turn it into text.
  const ended = async (blob: Blob) => {
    clearTimer();
    const active = recording.current;
    recording.current = null;
    active?.stop();
    if (blob.size > MAX_BYTES) {
      fail(MESSAGES.tooBig);
      return;
    }
    setMessage('');
    setState('transcribing');
    try {
      const answer = await upload(blob);
      if (gone.current) {
        return;
      }
      if (!answer.text) {
        fail('');
        setMessage(MESSAGES.unknown);
        return;
      }
      props.onText(origin.current, answer.text);
      setState('idle');
    } catch (error) {
      if (gone.current) return;
      fail(error instanceof Error && error.message ? error.message : MESSAGES.unknown);
    }
  };

  const begin = async () => {
    if (state === 'recording' || state === 'transcribing') {
      return;
    }
    if (props.suspended) {
      setMessage('Atlas is suspended. Resume it, then try again.');
      setState('error');
      return;
    }
    const type = seam.pickType();
    if (type === null) {
      fail(MESSAGES.unsupported);
      return;
    }
    origin.current = props.sessionId;
    setMessage('');
    setSeconds(0);
    startedAt.current = Date.now();
    setState('recording');
    const held = await seam.start(type, {
      onDone: blob => void ended(blob),
      onError: text => fail(text)
    });
    recording.current = held;
    // If the seam failed at once (refused/no microphone), it already showed its sentence.
    if (held.stopped) {
      return;
    }
    // Unmounted while the seam was starting: release the microphone, and never record on a gone screen.
    if (gone.current) {
      discard();
      return;
    }
    timer.current = setInterval(() => {
      const elapsed = (Date.now() - startedAt.current) / 1000;
      setSeconds(elapsed);
      if (elapsed >= LIMIT_SECONDS) {
        // rule 11: the limit stops it by itself.
        recording.current?.stop();
      }
    }, 250);
  };

  const stop = () => {
    // The seam's onDone (or the limit) turns the recording into text; stopping the tracks here
    // frees the microphone at once.
    recording.current?.stop();
  };

  useEffect(() => {
    gone.current = false;
    return () => {
      gone.current = true;
      clearTimer();
      discard();
    };
  }, []);

  // Escape throws the recording away and frees the microphone; nothing is uploaded.
  useEffect(() => {
    if (state !== 'recording') return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        discard();
        clearTimer();
        setState('idle');
        setSeconds(0);
        setMessage('');
      }
    };
    document.addEventListener('keydown', onKey, true);
    return () => document.removeEventListener('keydown', onKey, true);
  }, [state]);

  // Switching conversation during a recording throws it away; during a transcription it still
  // lands in the starting conversation's draft.
  useEffect(() => {
    if (state === 'recording' && origin.current !== props.sessionId) {
      discard();
      clearTimer();
      setState('idle');
      setSeconds(0);
      setMessage('');
    }
  }, [props.sessionId, state]);

  // Leaving the page throws the recording away and frees the microphone.
  useEffect(() => {
    const leave = () => {
      discard();
      clearTimer();
    };
    window.addEventListener('pagehide', leave);
    window.addEventListener('beforeunload', leave);
    return () => {
      window.removeEventListener('pagehide', leave);
      window.removeEventListener('beforeunload', leave);
    };
  }, []);

  const label =
    state === 'recording'
      ? `Stop recording (${formatTime(seconds)} of ${formatTime(LIMIT_SECONDS)})`
      : state === 'transcribing'
        ? 'Transcribing…'
        : 'Record a voice message';

  if (state === 'recording') {
    return (
      <span class="voice">
        <button type="button" class="btn danger" aria-label={label} title={label} onClick={stop}>
          <Icon name="stop" />
          {`${formatTime(seconds)} of ${formatTime(LIMIT_SECONDS)}`}
        </button>
        {message && <span class="voice-note" role="status">{message}</span>}
      </span>
    );
  }
  return (
    <span class="voice">
      <button
        type="button"
        class="btn icon"
        disabled={props.disabled || state === 'transcribing'}
        aria-label={label}
        title={label}
        onClick={() => void begin()}
      >
        <Icon name="mic" />
      </button>
      {state === 'transcribing' && <span class="voice-note" role="status">Transcribing…</span>}
      {state === 'error' && message && <span class="voice-note" role="alert">{message}</span>}
    </span>
  );
}
