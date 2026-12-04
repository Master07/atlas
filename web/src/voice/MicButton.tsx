// The microphone button beside the message box (rules 9, 11). Tapping it records; tapping
// Stop ends the recording; the computer turns it into text and the text is added to the
// *starting* conversation's draft, unsent, with the box focused. Nothing is sent.
import { useEffect, useRef, useState } from 'preact/hooks';
import { Icon } from '../Icons';
import { api } from '../api';
import {
  LIMIT_SECONDS, MAX_BYTES, MESSAGES, mediaSeam, type Recording, type Seam, formatTime
} from './recorder';

// The states the button (and its one line of help) can be in. 'waiting' is the microphone request
// still open: it has its own label and can be cancelled, and the clock has not started yet.
type State = 'idle' | 'waiting' | 'recording' | 'transcribing' | 'error';

export interface MicButtonProps {
  // The conversation the recording started in; the text lands in that draft even if the person
  // has switched since.
  sessionId: string;
  suspended: boolean;
  disabled: boolean;
  // Whether voice in the cockpit is switched on (the computer's setting). While off, a tap only
  // explains why; the microphone is never opened. Left out (tests), it counts as on.
  available?: boolean;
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
  // Each attempt to record gets a number. Throwing one away bumps the number, so a microphone
  // request still being answered can tell that it is no longer wanted.
  const attempt = useRef(0);
  // The attempt whose microphone request is still pending, if any: only one at a time.
  const pending = useRef<number | null>(null);
  // The state as the leave handler sees it: pagehide/beforeunload reset only a recording or a
  // waiting request, never a transcription still in flight.
  const stateRef = useRef<State>(state);
  stateRef.current = state;

  const clearTimer = () => {
    if (timer.current !== null) {
      clearInterval(timer.current);
      timer.current = null;
    }
  };

  // Throw a recording away (Escape, switching conversation, leaving the page, unmounting):
  // free the microphone without ever uploading it or adding its text to a draft.
  const discard = () => {
    attempt.current += 1;
    pending.current = null;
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
    // Capture the conversation and the attempt *before* awaiting the upload. The upload can take a
    // while; meanwhile the person may leave the page (pagehide/beforeunload resets a recording or
    // waiting state), switch conversation, or start a new recording. The text still belongs to the
    // conversation the recording started in, and the button's state is touched only while this
    // attempt is still the current one (so a newer recording's Stop is never hidden or cancelled).
    const target = origin.current;
    const mine = attempt.current;
    setMessage('');
    setState('transcribing');
    try {
      const answer = await upload(blob);
      const current = !gone.current && attempt.current === mine;
      if (!answer.text) {
        if (current) {
          fail('');
          setMessage(MESSAGES.unknown);
        }
        return;
      }
      // Deliver to the starting conversation's draft even if the button has unmounted (the person
      // left the chat view); only this component's own state is left alone when it is gone or a
      // newer attempt has taken over.
      props.onText(target, answer.text);
      if (current) {
        setState('idle');
      }
    } catch (error) {
      if (gone.current || attempt.current !== mine) return;
      fail(error instanceof Error && error.message ? error.message : MESSAGES.unknown);
    }
  };

  // Cancel a microphone request that is still open; when it is answered the attempt number no
  // longer matches, so the recording is thrown away at once and nothing is uploaded.
  const cancelPending = () => {
    pending.current = null;
    attempt.current += 1;
    setState('idle');
    setSeconds(0);
    setMessage('');
  };

  const begin = async () => {
    if (state === 'waiting' || state === 'recording' || state === 'transcribing') {
      return;
    }
    // A second tap while the first microphone request is still open must not start a second
    // recording: the seam asks once per tap, and these two taps are one attempt.
    if (pending.current !== null) {
      return;
    }
    if (props.available === false) {
      setMessage(MESSAGES.off);
      setState('error');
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
    attempt.current += 1;
    const mine = attempt.current;
    pending.current = mine;
    origin.current = props.sessionId;
    setMessage('');
    setSeconds(0);
    // The microphone is not ours yet: show the waiting state, with no clock and no limit timer.
    setState('waiting');
    const held = await seam.start(type, {
      onDone: blob => {
        if (gone.current || attempt.current !== mine) return;
        void ended(blob);
      },
      onError: text => {
        if (gone.current || attempt.current !== mine) return;
        fail(text);
      }
    });
    if (pending.current === mine) {
      pending.current = null;
    }
    // If the seam failed at once (refused/no microphone), it already showed its sentence.
    if (held.stopped) {
      return;
    }
    // The microphone was asked for and answered, but nobody wants it any more: Escape, a switch,
    // unmounting, a tap on Stop or a newer attempt threw this one away while it was pending. Stop
    // it at once; no recording on an idle screen past the limit, and nothing is uploaded.
    if (gone.current || attempt.current !== mine) {
      held.cancel();
      return;
    }
    recording.current = held;
    // The clock and the limit timer start only now, when the microphone was actually granted: time
    // spent at the browser's prompt must not count toward the 60 s limit.
    startedAt.current = Date.now();
    setSeconds(0);
    setState('recording');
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
    if (state !== 'recording' && state !== 'waiting') return;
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
    if ((state === 'recording' || state === 'waiting') && origin.current !== props.sessionId) {
      discard();
      clearTimer();
      setState('idle');
      setSeconds(0);
      setMessage('');
    }
  }, [props.sessionId, state]);

  // Leaving the page throws a recording (or an open microphone request) away and frees the
  // microphone. A transcription already in flight is left alone: its text still lands in the
  // starting conversation's draft, and resetting here would return the button to idle and let a
  // new recording start while the upload runs.
  useEffect(() => {
    const leave = () => {
      if (stateRef.current !== 'recording' && stateRef.current !== 'waiting') {
        return;
      }
      discard();
      clearTimer();
      // Back to idle at once: a page restored from the back-forward cache must not show a dead Stop.
      setState('idle');
      setSeconds(0);
      setMessage('');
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
        : props.available === false
          ? 'Voice messages are switched off'
          : 'Record a voice message';

  if (state === 'waiting') {
    const waiting = 'Waiting for the microphone…';
    return (
      <>
        <span class="voice">
          <button
            type="button"
            class="btn danger"
            aria-label={waiting}
            title="Cancel the microphone request"
            onClick={cancelPending}
          >
            <Icon name="stop" />
            {waiting}
          </button>
        </span>
        {message && <span class="voice-note" role="status">{message}</span>}
      </>
    );
  }
  if (state === 'recording') {
    return (
      <>
        <span class="voice">
          <button type="button" class="btn danger" aria-label={label} title={label} onClick={stop}>
            <Icon name="stop" />
            {`${formatTime(seconds)} of ${formatTime(LIMIT_SECONDS)}`}
          </button>
        </span>
        {message && <span class="voice-note" role="status">{message}</span>}
      </>
    );
  }
  // The note is a sibling of the button, not a child, so on a phone it can take its own
  // full-width line below the composer row instead of widening the voice control and squeezing
  // the message box (rule 9/10 phone layout).
  return (
    <>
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
      </span>
      {state === 'transcribing' && <span class="voice-note" role="status">Transcribing…</span>}
      {state === 'error' && message && <span class="voice-note" role="alert">{message}</span>}
    </>
  );
}
