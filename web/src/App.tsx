import './styles.css';
import { useEffect, useReducer, useState } from 'preact/hooks';
import { Memory, Schedules, Audit, Settings } from './ReadScreens';
import { Skills } from './Skills';
import { Approvals, History } from './Queues';
import { MessageView, ToolChip, ApprovalCard } from './Chat';
import { api, ApiError, consumeFragment } from './api';
import { connect, initial, reduce } from './store';
import type { Approval, Data, Session, Queues, Message } from './types';
export const text = (v: unknown): string => typeof v === 'string' ? v : JSON.stringify(v, null, 2) ?? '—';
export const views = ['chat', 'approvals', 'history', 'skills', 'schedules', 'memory', 'audit', 'settings'];
export function App() {
  const [auth, setAuth] = useState(true);
  useEffect(() => {
    const unauthorized = () => setAuth(false);
    const credential = () => {
      if (!new URLSearchParams(location.hash.slice(1)).has('token')) {
        return;
      }
      const login = consumeFragment();
      setAuth(false);
      void login.then(() => setAuth(true)).catch(() => setAuth(false));
    };
    window.addEventListener('atlas:unauthorized', unauthorized);
    window.addEventListener('hashchange', credential);
    window.addEventListener('popstate', credential);
    return () => {
      window.removeEventListener('atlas:unauthorized', unauthorized);
      window.removeEventListener('hashchange', credential);
      window.removeEventListener('popstate', credential);
    };
  }, []);
  return auth ? <Cockpit onUnauthorized={() => setAuth(false)} /> : <Login onLogin={() => setAuth(true)} />;
}
function Cockpit({
  onUnauthorized
}: {
  onUnauthorized: () => void;
}) {
  const [error, setError] = useState('');
  const [route, setRoute] = useState(location.hash.includes('token=') ? 'chat' : location.hash.slice(1) || 'chat');
  const [sessions, setSessions] = useState<Session[]>([]);
  const [queues, setQueues] = useState<Queues>({
    live: [],
    jobs: [],
    memory: []
  });
  const [health, setHealth] = useState<Data>({});
  const [policy, setPolicy] = useState<Data>({});
  const [live, dispatch] = useReducer(reduce, initial);
  const [epoch, setEpoch] = useState(0);
  const [settled, setSettled] = useState<Approval[]>([]);
  const [snapshot, setSnapshot] = useState<{
    sid: string;
    messages: Message[];
  }>({
    sid: '',
    messages: []
  });
  const [sending, setSending] = useState(false);
  const [draft, setDraft] = useState('');
  const [unavailable, setUnavailable] = useState(false);
  const [menu, setMenu] = useState(false);
  const [panel, setPanel] = useState(false);
  const reload = () => setEpoch(n => n + 1);
  const [view, part = ''] = route.split('/');
  const sid = view === 'chat' ? part : '';
  const fail = (e: unknown) => {
    if (e instanceof ApiError && e.status === 401) {
      onUnauthorized();
    } else {
      setError(e instanceof Error ? e.message : String(e));
    }
  };
  const navigate = (r: string) => {
    location.hash = r;
    setMenu(false);
    setError('');
  };
  useEffect(() => {
    const route = () => {
      if (new URLSearchParams(location.hash.slice(1)).has('token')) {
        setRoute('chat');
        setError('');
        return;
      }
      setRoute(location.hash.slice(1) || 'chat');
      setError('');
    };
    window.addEventListener('popstate', route);
    window.addEventListener('hashchange', route);
    return () => {
      window.removeEventListener('popstate', route);
      window.removeEventListener('hashchange', route);
    };
  }, []);
  useEffect(() => {
    let active = true;
    const read = <T,>(promise: Promise<T>, save: (value: T) => void) => {
      void promise.then(value => {
        if (active) {
          save(value);
        }
      }).catch(e => {
        if (active) {
          fail(e);
        }
      });
    };
    read(api.sessions(), s => setSessions(s.sessions));
    read(api.approvals(), setQueues);
    read(api.health(), setHealth);
    read(api.policy(), setPolicy);
    return () => {
      active = false;
    };
  }, [epoch, live.reload]);
  useEffect(() => {
    if (!sid) {
      return;
    }
    let active = true;
    api.session(sid).then(s => {
      if (active) {
        setSnapshot({
          sid,
          messages: s.messages
        });
      }
    }).catch(fail);
    return () => {
      active = false;
    };
  }, [sid, epoch, live.reload]);
  useEffect(() => {
    return connect(dispatch, () => {
      dispatch({
        id: 0,
        kind: 'reconnected',
        session_id: null,
        data: {}
      });
    }, onUnauthorized, setUnavailable);
  }, []);
  async function newSession(teach = false) {
    try {
      const s = await api.create();
      setDraft(teach ? 'Teach me a skill: ' : '');
      navigate('chat/' + s.id);
      reload();
    } catch (e) {
      fail(e);
    }
  }
  async function decide(id: string, decision: string) {
    await api.decide(id, decision);
    const a = queues.live.find(a => a.id === id) || live.approvals.find(a => a.id === id);
    if (a) {
      setSettled(old => [...old.filter(x => x.id !== id), {
        ...a,
        decision
      }]);
    }
    reload();
  }
  const pending = [
    ...queues.live,
    ...live.approvals.filter(a => !queues.live.some(q => q.id === a.id))
  ].filter(a => !live.decisions[a.id]);
  const chatApprovals = [
    ...pending,
    ...settled.filter(a => !pending.some(p => p.id === a.id)),
    ...live.completed.filter(a => !pending.some(p => p.id === a.id) && !settled.some(p => p.id === a.id))
  ];
  const messages = snapshot.sid === sid ? snapshot.messages : [];
  // Saved history overlaps the live timeline after a read. Render that suffix once,
  // using the timeline so tool chips and skill markers keep their original positions.
  const events = live.timeline[sid] || [];
  const eventIndexes = new Set(events.filter(e => e.kind === 'message').map(e => e.data.message_index));
  const firstLive = messages.findIndex(m => m.message_index !== undefined && eventIndexes.has(m.message_index));
  const history = firstLive < 0 ? messages : messages.slice(0, firstLive);
  return <div class="shell">
    <aside class={`sidebar ${menu ? 'open' : ''}`}>
      <div class="brand">◉ Atlas <small>COCKPIT</small>
      </div>
      <p class="muted">
        {text(health.provider)} · {text(health.model)}
      </p>
      <button
        class="primary"
        onClick={() => newSession()}
      >+ New session</button>
      <nav aria-label="Main">
        {views.map(v => <a
          aria-current={view === v ? 'page' : undefined}
          href={'#' + v}
          onClick={() => setMenu(false)}
        >
          {v === 'audit' ? 'Audit log' : v[0].toUpperCase() + v.slice(1)}
          {v === 'approvals' && <span class="badge">
            {queues.live.length + queues.jobs.length + queues.memory.length}
          </span>}
        </a>)}
      </nav>
      <h3>Recent sessions</h3>
      {sessions.slice(0, 8).map(s => <a
        class="recent"
        href={'#chat/' + s.id}
      >
        {s.title || 'New session'}
      </a>)}
      <footer>
        <button onClick={() => api.logout().then(onUnauthorized).catch(fail)}>Log out</button>
      </footer>
    </aside>
    <main>
      <header>
        <button
          class="menu-toggle"
          onClick={() => setMenu(!menu)}
          aria-expanded={menu}
        >Menu</button>
        <h1>
          {screenTitle(view)}
        </h1>
        <button
          class="panel-toggle"
          onClick={() => setPanel(!panel)}
          aria-expanded={panel}
        >Inspector</button>
      </header>
      {error && <p
        role="alert"
        class="error"
      >
        {error} <button onClick={() => setError('')}>Dismiss</button>
      </p>}
      {unavailable && <p
        role="status"
        class="warning"
        title="Live updates unavailable"
      >Reconnecting…</p>}
      <section class="content">
        {view === 'chat' ? <div aria-live="polite">
          {!sid && <div class="empty">
            <h2>What shall we work on?</h2>
            <p>Start a session to talk with Atlas.</p>
            <button onClick={() => newSession()}>Start a conversation</button>
          </div>}
          {history.filter(m => !m.call_id || !history.some(p => p.tool_calls?.some(t => t.id === m.call_id)))
            .map(m => <MessageView
            message={m}
            results={history}
          />)}
          {events.map(e => {
            if (e.kind === 'message') {
              return <MessageView
                key={e.id}
                message={e.data as unknown as Message}
              />;
            }
            if (e.kind === 'tool_start') {
              const t = live.tools[sid]?.find(t => t.call_id === e.data.call_id);
              return t && <ToolChip
                key={e.id}
                tool={t}
              />;
            }
            if (e.kind === 'skill_start' || e.kind === 'skill_end') {
              return <p
                class="skill-marker"
                key={e.id}
              >
                {e.kind === 'skill_start' ? 'Started' : 'Finished'} skill · {text(e.data.name)}
              </p>;
            }
            return null;
          })}
          {chatApprovals.filter(a => a.session_id === sid).map(a => <ApprovalCard
            key={a.id}
            approval={a}
            decision={live.decisions[a.id] || a.decision as string | undefined}
            decide={decide}
          />)}
          {live.errors[sid] && <p
            role="alert"
            class="error"
          >Run failed: {live.errors[sid]}. Try again.</p>}
        </div> : <SecondaryScreen
          view={view}
          queues={queues}
          sessions={sessions}
          policy={policy}
          refreshKey={epoch + live.reload}
          decide={decide}
          teach={() => newSession(true)}
          remove={async id => {
            await api.delete(id);
            reload();
          }}
        />}
      </section>
      {view === 'chat' && sid && <form
        class="composer"
        onSubmit={async e => {
          e.preventDefault();
          if (sending || live.running[sid] || !draft.trim()) {
            return;
          }
          setSending(true);
          try {
            await api.run(sid, draft);
            setDraft('');
          } catch (e) {
            if (e instanceof ApiError && e.status === 409) {
              setError('This session is busy');
            } else {
              fail(e);
            }
          } finally {
            setSending(false);
          }
        }}
      >
        <label for="message">Ask Atlas</label>
        <textarea
          id="message"
          value={draft}
          disabled={sending || live.running[sid]}
          onInput={e => setDraft(e.currentTarget.value)}
          onKeyDown={e => {
            if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
              e.preventDefault();
              e.currentTarget.form?.requestSubmit();
            }
          }}
        />
        <button
          type="button"
          disabled
          title="Voice comes later"
          aria-label="Voice comes later"
        >🎙</button>
        <button
          class="primary"
          disabled={!draft.trim() || sending || live.running[sid]}
        >Send</button>
      </form>}
    </main>
    <aside class={`inspector ${panel ? 'open' : ''}`}>
      <h3>Pending approvals</h3>
      <p>
        {pending.filter(a => a.session_id === sid).length} waiting</p>
      {pending.filter(a => a.session_id === sid).map(a => <a href={'#chat/' + sid}>
        {a.tool} · Confirm</a>)}
      <h3>Live activity</h3>
      {live.tools[sid]?.slice(-5).map(t => <p>
        {t.tool} · {t.ok === undefined ? 'running' : t.ok ? 'complete' : 'error'}
      </p>)}
      <h3>Session info</h3>
      <p>Policy: {text(policy.mode)}
      </p>
      <p>Model: {text(health.model)}
      </p>
      <p>Platform: {text(policy.platform)}
      </p>
      <button onClick={() => newSession(true)}>Teach a skill</button>
    </aside>
  </div>;
}
export function Login({
  onLogin
}: {
  onLogin: () => void;
}) {
  const [token, setToken] = useState('');
  const [error, setError] = useState('');
  return <main class="login">
    <h1>Atlas</h1>
    <p>Paste the token from your Atlas login URL.</p>
    <form onSubmit={async e => {
      e.preventDefault();
      const value = token;
      setToken('');
      try {
        await api.login(value);
        onLogin();
      } catch (e) {
        setError(e instanceof Error ? e.message : 'Login failed');
      }
    }}>
      <label for="token">Login token</label>
      <input
        id="token"
        type="password"
        autoComplete="off"
        value={token}
        onInput={e => setToken(e.currentTarget.value)}
      />
      <button class="primary">Log in</button>
    </form>
    {error && <p role="alert">
      {error}
    </p>}
  </main>;
}
function SecondaryScreen({
  view,
  queues,
  sessions,
  policy,
  refreshKey,
  decide,
  teach,
  remove
}: {
  view: string;
  queues: Queues;
  sessions: Session[];
  policy: Data;
  refreshKey: number;
  decide: (id: string, decision: string) => Promise<unknown>;
  teach: () => void;
  remove: (id: string) => Promise<unknown>;
}) {
  switch (view) {
    case 'approvals':
      return <Approvals
        queues={queues}
        decide={decide}
      />;
    case 'history':
      return <History
        sessions={sessions}
        remove={remove}
      />;
    case 'skills':
      return <Skills
        key={refreshKey}
        teach={teach}
      />;
    case 'memory':
      return <Memory key={refreshKey} />;
    case 'schedules':
      return <Schedules key={refreshKey} />;
    case 'audit':
      return <Audit />;
    case 'settings':
      return <Settings policy={policy} />;
    default:
      return <p>Screen not found. Choose a screen in the menu.</p>;
  }
}
function screenTitle(view: string) {
  if (view === 'audit') {
    return 'Audit log';
  }
  return views.includes(view) ? view[0].toUpperCase() + view.slice(1) : 'Screen not found';
}
