// Suspend (lifecycle L1): the banner while Atlas is suspended, Resume with a reason, Suspend in the sidebar, and
// the monthly budget warning.
import { useEffect, useRef, useState } from 'preact/hooks';
import { Icon } from './Icons';
import { api } from './api';
import type { LifecycleState } from './types';

const TRIGGERS: Record<string, string> = {
  budget: 'the monthly budget',
  blocked: 'repeated blocked actions',
  'damaged-record': 'a damaged suspension record'
};

function who(s: LifecycleState) {
  if (s.by === 'trigger') return 'automatically, because of ' + (TRIGGERS[s.trigger] || 'a safety trigger');
  const place: Record<string, string> = {
    cockpit: 'from the cockpit',
    terminal: 'from a terminal',
    telegram: 'from Telegram'
  };
  return place[s.by] || '';
}

function when(ts: number | null) {
  return ts ? new Date(ts * 1000).toLocaleString() : '';
}

function failure(e: unknown) {
  return e instanceof Error ? e.message : 'That didn’t work. Try again.';
}

type Props = { state: LifecycleState | null; onChange: (s: LifecycleState) => void };

export function SuspendBanner({ state, onChange }: Props) {
  const [reason, setReason] = useState('');
  const [error, setError] = useState('');
  if (!state) return null;
  if (state.offboarding?.active) {
    const heading = state.offboarding.complete
      ? 'Offboarding is complete.'
      : 'Offboarding is in progress.';
    return <div class="banner bad suspend-banner offboarding-banner" role="alert">
      <Icon name="power" />
      <div class="grow">
        <p>
          <strong>{heading}</strong>{' '}
          <span class="plain-text">{state.offboarding.reason}</span>
        </p>
        <p class="hint">
          Offboarding is controlled from your terminal only; Atlas cannot be resumed here.
        </p>
      </div>
    </div>;
  }
  if (state.suspended) {
    return <div class="banner bad suspend-banner" role="alert">
      <Icon name="power" />
      <div class="grow">
        <p>
          <strong>Atlas is suspended.</strong> Since {when(state.since)}, {who(state)}:{' '}
          <span class="plain-text">{state.reason}</span>. Nothing runs until you resume it. Conversations, tasks and
          logs are kept.
        </p>
        <p class="hint">Background tasks it stopped stay stopped; resume each one on Background tasks.</p>
        {error && <p class="banner-error">{error}</p>}
      </div>
      <form
        noValidate
        onSubmit={e => {
          e.preventDefault();
          void api.resumeAtlas(reason)
            .then(s => { setReason(''); setError(''); onChange(s); })
            .catch(err => setError(failure(err)));
        }}
      >
        <label class="sr" for="resume-reason">Why is it safe to carry on?</label>
        <input
          id="resume-reason"
          placeholder="Why you're resuming (kept in the log)"
          value={reason}
          onInput={e => setReason((e.target as HTMLInputElement).value)}
        />
        <button class="btn small" type="submit">Resume Atlas</button>
      </form>
    </div>;
  }
  const b = state.budget;
  if (b && b.warn && b.budget_usd > 0) {
    return <div class="banner warn budget-banner" role="status">
      <Icon name="wallet" />
      <div class="grow">
        <p>
          <strong>
            This month Atlas has spent about ${Number(b.spend_usd).toFixed(2)} of its ${b.budget_usd} budget
          </strong>
          {!b.complete && ' (some models have no price, so this is an estimate)'}. At the budget, it suspends itself.
        </p>
      </div>
      <a class="btn small" href="#audit">See spending</a>
    </div>;
  }
  return null;
}

type ControlProps = Props & {
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
};

export function SuspendControl({ state, onChange, open: controlledOpen, onOpenChange }: ControlProps) {
  const [internalOpen, setInternalOpen] = useState(false);
  const [reason, setReason] = useState('');
  const [error, setError] = useState('');
  const inputRef = useRef<HTMLInputElement>(null);
  const open = controlledOpen ?? internalOpen;
  const setOpen = (next: boolean) => {
    if (onOpenChange) onOpenChange(next);
    else setInternalOpen(next);
  };
  useEffect(() => {
    if (open) {
      inputRef.current?.focus();
    }
  }, [open]);
  useEffect(() => {
    if (state?.suspended && open) {
      setOpen(false);
    }
  }, [state?.suspended]);
  if (!state || state.suspended) return null;
  if (!open) {
    return <button type="button" class="btn small danger wide suspend" onClick={() => setOpen(true)}>
      <Icon name="power" />Suspend Atlas
    </button>;
  }
  return <form
    class="suspend-form"
    noValidate
    onSubmit={e => {
      e.preventDefault();
      void api.suspendAtlas(reason)
        .then(s => { setOpen(false); setReason(''); setError(''); onChange(s); })
        .catch(err => setError(failure(err)));
    }}
  >
    <label for="suspend-reason">Why? (everything Atlas is doing stops)
      <input
        ref={inputRef}
        id="suspend-reason"
        placeholder="Why (kept in the log)"
        value={reason}
        onInput={e => setReason((e.target as HTMLInputElement).value)}
      />
    </label>
    {error && <p class="error" role="alert">{error}</p>}
    <div class="row end">
      <button type="button" class="btn small" onClick={() => { setOpen(false); setError(''); }}>Cancel</button>
      <button type="submit" class="btn small danger">Suspend now</button>
    </div>
  </form>;
}
