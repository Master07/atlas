import { useEffect, useRef, useState } from 'preact/hooks';
import { Icon } from './Icons';
import type { Approval, Queues, Session } from './types';
import { ApprovalCard } from './Chat';

export type ApprovalTab = 'conv' | 'task' | 'jobs' | 'memory';

const TABS: { id: ApprovalTab; label: string }[] = [
  { id: 'conv', label: 'Conversations' },
  { id: 'task', label: 'Background tasks' },
  { id: 'jobs', label: 'Scheduled jobs' },
  { id: 'memory', label: 'Memory' }
];

function parseTab(raw?: string): ApprovalTab | null {
  if (!raw) return null;
  if (raw === 'conv' || raw === 'live') return 'conv';
  if (raw === 'task') return 'task';
  if (raw === 'jobs') return 'jobs';
  if (raw === 'memory' || raw === 'mem') return 'memory';
  return null;
}

function hashSubTab(): string {
  const clean = location.hash.replace(/^#/, '');
  const [head, sub = ''] = clean.split('/');
  return head === 'approvals' ? sub : '';
}

function hasTask(a: Approval): boolean {
  return Boolean(a.task_id || a.task_title);
}

export function Approvals({
  queues,
  decide,
  subTab,
  sessions = []
}: {
  queues: Queues;
  decide: (id: string, d: string, lines?: string[], digest?: string) => Promise<unknown>;
  subTab?: string;
  sessions?: Session[];
}) {
  const [settled, setSettled] = useState<Record<string, Approval[]>>({});
  const [tab, setTab] = useState<ApprovalTab>(() => parseTab(subTab || hashSubTab()) || 'conv');
  const tabRefs = useRef<Record<string, HTMLButtonElement | null>>({});

  useEffect(() => {
    const parsed = parseTab(subTab);
    if (parsed) setTab(parsed);
  }, [subTab]);

  const liveQueue = Array.isArray(queues?.live) ? queues.live : [];
  const jobQueue = Array.isArray(queues?.jobs) ? queues.jobs : [];
  const memoryQueue = Array.isArray(queues?.memory) ? queues.memory : [];
  const safeSessions = Array.isArray(sessions) ? sessions : [];

  const byTab: Record<ApprovalTab, Approval[]> = {
    conv: liveQueue.filter(a => !hasTask(a)),
    task: liveQueue.filter(hasTask),
    jobs: jobQueue,
    memory: memoryQueue
  };

  const selectTab = (next: ApprovalTab, focus: boolean) => {
    setTab(next);
    history.replaceState(null, '', '#approvals/' + next);
    if (focus) {
      tabRefs.current[next]?.focus();
    }
  };

  const activeItems = byTab[tab] ?? [];
  const settledItems = settled[tab] ?? [];
  const cards = [
    ...activeItems,
    ...settledItems.filter(a => !activeItems.some(q => q.id === a.id))
  ];
  const totalPending = byTab.conv.length + byTab.task.length + byTab.jobs.length + byTab.memory.length;
  const activeMeta = TABS.find(t => t.id === tab) || TABS[0];
  const note = typeof queues?.note === 'string' ? queues.note : '';

  return <div class="stack">
    {note && <p class="banner warn" role="status">{note}</p>}
    <div
      role="tablist"
      aria-label="Where the requests come from"
      class="tabs"
    >
      {TABS.map((t, idx) => {
        const count = byTab[t.id].length;
        const selected = tab === t.id;
        return <button
          key={t.id}
          ref={el => { tabRefs.current[t.id] = el; }}
          id={`t-${t.id}`}
          type="button"
          role="tab"
          aria-selected={selected}
          aria-controls={`p-${t.id}`}
          tabIndex={selected ? 0 : -1}
          onClick={() => selectTab(t.id, true)}
          onKeyDown={e => {
            if (e.key === 'ArrowRight') {
              e.preventDefault();
              selectTab(TABS[(idx + 1) % TABS.length].id, true);
            } else if (e.key === 'ArrowLeft') {
              e.preventDefault();
              selectTab(TABS[(idx + TABS.length - 1) % TABS.length].id, true);
            } else if (e.key === 'Home') {
              e.preventDefault();
              selectTab(TABS[0].id, true);
            } else if (e.key === 'End') {
              e.preventDefault();
              selectTab(TABS[TABS.length - 1].id, true);
            }
          }}
        >
          {t.label}{' '}
          <span class={`pill${count > 0 ? ' warn' : ''}`}>
            {count}
          </span>
        </button>;
      })}
    </div>

    <p class="hint approvals-hint">
      Keyboard: with a card selected, <span class="kbd">⌘/Ctrl</span> + <span class="kbd">Enter</span>{' '}
      allows once, <span class="kbd">Esc</span> doesn't allow.
    </p>

    <div
      id={`p-${tab}`}
      role="tabpanel"
      aria-labelledby={`t-${tab}`}
      aria-live="polite"
      class="approvals"
    >
      {cards.length === 0 ? <div class="empty card">
        <span class="tile ok"><Icon name="check" /></span>
        {totalPending === 0 ? <>
          <strong>Nothing is waiting for you.</strong>
          <span>When Atlas needs your OK, it shows up here and in the conversation.</span>
        </> : <>
          <strong>Nothing waiting under {activeMeta.label}.</strong>
          <span>
            {totalPending} {totalPending === 1 ? 'request is' : 'requests are'} waiting in the other tabs.
          </span>
        </>}
      </div> : cards.map(a => {
        const sessionTitle = tab === 'conv' && a.session_id
          ? safeSessions.find(s => s.id === a.session_id)?.title
          : undefined;
        return <ApprovalCard
          key={a.id}
          approval={a}
          decision={a.decision as string | undefined}
          queue={tab === 'jobs' || tab === 'memory'}
          queueKind={tab}
          sessionTitle={sessionTitle}
          autoFocus={false}
          decide={async (id, d, lines, digest) => {
            await decide(id, d, lines, digest);
            setSettled(old => ({
              ...old,
              [tab]: [...(old[tab] || []), {
                ...a,
                decision: d
              }]
            }));
          }}
        />;
      })}
    </div>
  </div>;
}

function formatSessionTime(updated?: number): string {
  if (typeof updated !== 'number' || !Number.isFinite(updated) || updated <= 0) {
    return 'Unknown time';
  }
  const date = new Date(updated * 1000);
  if (Number.isNaN(date.getTime())) return 'Unknown time';
  const now = new Date();
  const sameDay = date.getFullYear() === now.getFullYear()
    && date.getMonth() === now.getMonth()
    && date.getDate() === now.getDate();
  const hhmm = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
  if (sameDay) return `Today ${hhmm}`;
  return `${date.toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' })} · ${hhmm}`;
}

export function History({
  sessions,
  remove,
  runningSessions,
  loading = false
}: {
  sessions: Session[];
  remove: (id: string) => Promise<unknown>;
  runningSessions?: Record<string, boolean>;
  loading?: boolean;
}) {
  const [confirm, setConfirm] = useState('');
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState('');
  const [errorId, setErrorId] = useState('');
  const safeSessions = Array.isArray(sessions) ? sessions : [];

  if (loading) return <p class="muted">Loading conversations…</p>;

  if (safeSessions.length === 0) {
    return <div class="empty card">
      <span class="tile"><Icon name="history" /></span>
      <strong>No conversations yet.</strong>
      <span>Start one and it will be listed here.</span>
    </div>;
  }

  return <div class="list">
    {safeSessions.map(s => {
      const isConfirming = confirm === s.id;
      const count = typeof s.message_count === 'number' ? s.message_count : 0;
      return <article key={s.id} class="item">
        <div class="item-head">
          <span class="tile"><Icon name="chat" /></span>
          <div>
            <strong>{s.title || 'New conversation'}</strong>
            <span class="muted">
              <time title={new Date((s.updated || 0) * 1000).toLocaleString()}>
                {formatSessionTime(s.updated)}
              </time>
              {' · '}
              {count} {count === 1 ? 'message' : 'messages'}
              {runningSessions?.[s.id] ? ' · working now' : ''}
            </span>
          </div>
          <div class="row">
            <a class="btn small" href={'#chat/' + s.id}>Open</a>
            {!isConfirming && <button
              type="button"
              class="btn small"
              onClick={() => {
                setConfirm(s.id);
                setError('');
                setErrorId('');
              }}
            >
              <Icon name="trash" />Delete
            </button>}
          </div>
        </div>

        {isConfirming && <div class="row end" role="group" aria-label="Confirm deletion">
          <span class="muted">Delete this conversation and its messages? This can't be undone.</span>
          <button
            type="button"
            class="btn small"
            disabled={deleting}
            onClick={() => {
              setConfirm('');
              setError('');
              setErrorId('');
            }}
          >
            Cancel
          </button>
          <button
            type="button"
            class="btn small danger"
            disabled={deleting}
            onClick={async () => {
              setDeleting(true);
              setError('');
              setErrorId('');
              try {
                await remove(s.id);
                setConfirm('');
              } catch (e) {
                setError(deleteError(e));
                setErrorId(s.id);
              } finally {
                setDeleting(false);
              }
            }}
          >
            {deleting ? 'Deleting…' : 'Delete'}
          </button>
        </div>}

        {error && errorId === s.id && <div role="alert" class="errorline">
          <Icon name="alert" />
          <span>{error}</span>
        </div>}
      </article>;
    })}
  </div>;
}

function deleteError(error: unknown) {
  if (error instanceof Error && 'status' in error && error.status === 409) {
    const msg = error.message.trim();
    if (msg && msg.toLowerCase() !== 'session busy') {
      return msg;
    }
    return "Can't delete it while Atlas is working in it. Stop it first, then delete.";
  }
  return error instanceof Error ? error.message : 'Could not delete conversation.';
}
