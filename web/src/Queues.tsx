import { useState } from 'preact/hooks';
import type { Approval, Queues, Session } from './types';
import { ApprovalCard } from './Chat';
export function Approvals({
  queues,
  decide
}: {
  queues: Queues;
  decide: (id: string, d: string) => Promise<unknown>;
}) {
  const [settled, setSettled] = useState<Record<string, Approval[]>>({});
  const [tab, setTab] = useState<keyof Queues>(location.hash.endsWith('/memory') ? 'memory' : 'live');
  const cards = [...queues[tab], ...(settled[tab] || []).filter(a => !queues[tab].some(q => q.id === a.id))];
  const empty = queues[tab].length === 0 && !settled[tab]?.length;
  return <>
    <div
      role="tablist"
      aria-label="Approval queues"
      class="tabs"
    >
      {(['live', 'jobs', 'memory'] as const).map(t => <button
        role="tab"
        aria-selected={tab === t}
        onClick={() => {
          setTab(t);
          history.replaceState(null, '', '#approvals/' + t);
        }}
      >
        {t[0].toUpperCase() + t.slice(1)} <span class="badge">
          {queues[t].length}
        </span>
      </button>)}
    </div>
    <div
      role="tabpanel"
      aria-live="polite"
    >
      {empty ? <p class="empty">No pending {tab} approvals.</p> : cards.map(a => <ApprovalCard
        key={a.id}
        approval={a}
        decision={a.decision as string | undefined}
        queue={tab !== 'live'}
        decide={async (id, d) => {
          await decide(id, d);
          setSettled(old => ({
            ...old,
            [tab]: [...(old[tab] || []), {
              ...a,
              decision: d
            }]
          }));
        }}
      />)}
    </div>
  </>;
}
export function History({
  sessions,
  remove
}: {
  sessions: Session[];
  remove: (id: string) => Promise<unknown>;
}) {
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState('');
  return <>
    <p class="muted">Previous conversations</p>
    {error && <p
      role="alert"
      class="error"
    >
      {error}
    </p>}
    {sessions.length === 0 && <p>No conversations yet.</p>}
    {sessions.map(s => <article class="card">
      <div class="row">
        <a href={'#chat/' + s.id}>
          {s.title || 'New conversation'}
        </a>
        <span>
          {s.message_count} messages</span>
        <time>
          {new Date(s.updated * 1000).toLocaleString()}
        </time>
        <button
          class="danger"
          onClick={() => setConfirm(s.id)}
        >Delete</button>
      </div>
      {confirm === s.id && <div
        role="group"
        aria-label="Confirm deletion"
      >
        <p>Delete this conversation?</p>
        <button
          class="danger"
          onClick={async () => {
            try {
              await remove(s.id);
              setConfirm('');
              setError('');
            } catch (e) {
              setError(deleteError(e));
            }
          }}
        >Confirm delete</button>
        <button onClick={() => setConfirm('')}>Cancel</button>
      </div>}
    </article>)}
  </>;
}
function deleteError(error: unknown) {
  if (error instanceof Error && 'status' in error && error.status === 409) {
    return 'This session is busy. Try again when it finishes.';
  }
  return error instanceof Error ? error.message : 'Could not delete session.';
}
