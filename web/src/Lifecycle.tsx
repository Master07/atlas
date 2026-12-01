// Suspend (lifecycle L1): the banner while Atlas is suspended, Resume with a reason, Suspend in the sidebar, and
// the monthly budget warning.
import { useState } from 'preact/hooks';
import { api } from './api';
import type { LifecycleState } from './types';

const TRIGGERS: Record<string, string> = {
  budget: 'the monthly budget',
  blocked: 'repeated blocked actions',
  'damaged-record': 'a damaged suspension record'
};

function who(s: LifecycleState) {
  if (s.by === 'trigger') return 'automatically, because of ' + (TRIGGERS[s.trigger] || 'a safety trigger');
  const place: Record<string, string> = { cockpit: 'from the cockpit', terminal: 'from a terminal',
    telegram: 'from Telegram' };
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
  if (state.suspended) {
    return <div class="suspend-banner" role="alert">
      <p><strong>Atlas is suspended.</strong> Since {when(state.since)}, {who(state)}: <span class="plain-text">
        {state.reason}</span>. Nothing runs until you resume it. Conversations, tasks and logs are kept.</p>
      <label for="resume-reason">Why is it safe to carry on?
        <input id="resume-reason" value={reason} onInput={e => setReason((e.target as HTMLInputElement).value)} />
      </label>
      {error && <p class="error">{error}</p>}
      <button class="primary" onClick={() => api.resumeAtlas(reason)
        .then(s => { setReason(''); setError(''); onChange(s); }).catch(e => setError(failure(e)))}>
        Resume Atlas</button>
      <p class="muted">Background tasks it stopped stay stopped; resume each one on Background tasks.</p>
    </div>;
  }
  const b = state.budget;
  if (b && b.warn && b.budget_usd > 0) {
    return <div class="budget-banner" role="status">
      This month Atlas has spent about ${Number(b.spend_usd).toFixed(2)} of its ${b.budget_usd} budget
      {!b.complete && ' (some models have no price, so this is an estimate)'}. At the budget, it suspends itself.
    </div>;
  }
  return null;
}

export function SuspendControl({ state, onChange }: Props) {
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState('');
  const [error, setError] = useState('');
  if (!state || state.suspended) return null;
  if (!open) return <button class="suspend" onClick={() => setOpen(true)}>Suspend Atlas</button>;
  return <div class="suspend-form">
    <label for="suspend-reason">Why? (everything Atlas is doing stops)
      <input id="suspend-reason" value={reason} onInput={e => setReason((e.target as HTMLInputElement).value)} />
    </label>
    {error && <p class="error">{error}</p>}
    <button class="danger" onClick={() => api.suspendAtlas(reason)
      .then(s => { setOpen(false); setReason(''); setError(''); onChange(s); }).catch(e => setError(failure(e)))}>
      Suspend now</button>
    <button onClick={() => { setOpen(false); setError(''); }}>Cancel</button>
  </div>;
}
