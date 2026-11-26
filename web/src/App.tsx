import './styles.css';
import { useEffect, useReducer, useRef, useState } from 'preact/hooks';
import { Memory, Schedules, Audit, Settings } from './ReadScreens';
import { Skills } from './Skills';
import { Approvals, History } from './Queues';
import { MessageView, ToolChip, ApprovalCard } from './Chat';
import { api, ApiError, consumeFragment } from './api';
import { connect, initial, reduce } from './store';
import { timeline } from './timeline';
import type { Approval, Data, Session, Queues, Message } from './types';
export const text = (v: unknown): string => typeof v === 'string' ? v : JSON.stringify(v, null, 2) ?? '—';
export const views = ['chat', 'approvals', 'history', 'skills', 'schedules', 'memory', 'audit', 'settings'];
export const loginFailure = "That login link didn't work. Paste the token from your latest login URL.";
export function App({ loginError = false }: { loginError?: boolean }) {
  const [auth, setAuth] = useState(!loginError);
  const [fragmentError, setFragmentError] = useState(loginError);
  const credentialVersion = useRef(0);
  useEffect(() => {
    const unauthorized = (event: Event) => {
      if ((event as CustomEvent).detail?.path !== 'login') credentialVersion.current++;
      setAuth(false);
    };
    const credential = () => {
      if (!new URLSearchParams(location.hash.slice(1)).has('token')) {
        return;
      }
      const login = consumeFragment();
      const version = ++credentialVersion.current;
      setAuth(false);
      setFragmentError(false);
      void login.then(() => {
        if (version === credentialVersion.current) setAuth(true);
      }).catch(() => {
        if (version === credentialVersion.current) {
          setFragmentError(true);
          setAuth(false);
        }
      });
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
  return auth ? <Cockpit onUnauthorized={() => setAuth(false)} /> : <Login
    initialError={fragmentError ? loginFailure : ''}
    onLogin={() => setAuth(true)}
  />;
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
    running?: boolean;
  }>({
    sid: '',
    messages: []
  });
  const [sending, setSending] = useState<Record<string, boolean>>({});
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [unavailable, setUnavailable] = useState(false);
  const [menu, setMenu] = useState(false);
  const [panel, setPanel] = useState(false);
  const reload = () => setEpoch(n => n + 1);
  const [view, part = ''] = route.split('/');
  const sid = view === 'chat' ? part : '';
  const currentSession = useRef(sid);
  currentSession.current = sid;
  const draft = drafts[sid] || '';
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
          messages: s.messages,
          running: s.running
        });
      }
    }).catch(e => { if (active) fail(e); });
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
      setDrafts(old => ({...old, [s.id]: teach ? 'Teach me a skill: ' : ''}));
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
  ].filter(a => !live.decisions[a.id] && !settled.some(s => s.id === a.id));
  const chatApprovals = [
    ...pending,
    ...settled.filter(a => !pending.some(p => p.id === a.id)),
    ...live.completed.filter(a => !pending.some(p => p.id === a.id) && !settled.some(p => p.id === a.id))
  ];
  const approvalCard = (a: Approval) => <ApprovalCard
    key={a.id}
    approval={a}
    decision={live.decisions[a.id] || a.decision as string | undefined}
    decide={decide}
  />;
  const callApprovals = (callId: string) => chatApprovals
    .filter(a => a.session_id === sid && a.call_id === callId).map(approvalCard);
  const running = live.running[sid] ?? (snapshot.sid === sid && snapshot.running);
  const messages = snapshot.sid === sid ? snapshot.messages : [];
  const events = timeline(messages, live.timeline[sid] || []);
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
      <div class="recent-list" aria-label="Recent sessions">
      {sessions.map(s => <a
        class="recent"
        href={'#chat/' + s.id}
      >
        {s.title || 'New session'}
      </a>)}
      </div>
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
          {events.map(e => {
            if (e.kind === 'saved' || e.kind === 'message') {
              return <MessageView
                key={e.id}
                message={e.data as unknown as Message}
                results={messages}
                afterTool={callApprovals}
              />;
            }
            if (e.kind === 'tool_start') {
              const t = live.tools[sid]?.find(t => t.call_id === e.data.call_id);
              return <div key={e.id} class="tool-call">
                {t && <ToolChip tool={t} />}
                {callApprovals(String(e.data.call_id))}
              </div>;
            }
            if (e.kind === 'skill_start' || e.kind === 'skill_end') {
              return <p
                class="skill-marker"
                key={e.id}
              >
                {e.kind === 'skill_start' ? 'Started' : 'Finished'} skill · {text(e.data.name)}
              </p>;
            }
            if (e.kind === 'error') {
              return <div
                key={e.id}
                role="alert"
                class="message error"
              >
                <b>Atlas</b>
                <p>
                  {text(e.data.error)}
                </p>
              </div>;
            }
            return null;
          })}
          {chatApprovals.filter(a => a.session_id === sid && !events.some(e =>
            e.kind === 'tool_start' ? e.data.call_id === a.call_id :
              (e.data as unknown as Message).tool_calls?.some(t => t.id === a.call_id)
          )).map(approvalCard)}
        </div> : <SecondaryScreen
          view={view}
          queues={{...queues, live: pending}}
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
          if (sending[sid] || running || !draft.trim()) {
            return;
          }
          setSending(old => ({...old, [sid]: true}));
          try {
            await api.run(sid, draft);
            setDrafts(old => ({...old, [sid]: ''}));
          } catch (e) {
            if (currentSession.current !== sid) return;
            if (e instanceof ApiError && e.status === 409) {
              setError('This session is busy');
            } else {
              fail(e);
            }
          } finally {
            setSending(old => ({...old, [sid]: false}));
          }
        }}
      >
        <label for="message">Ask Atlas</label>
        <textarea
          id="message"
          value={draft}
          disabled={sending[sid] || running}
          onInput={e => {
            const value = e.currentTarget.value;
            setDrafts(old => ({...old, [sid]: value}));
          }}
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
          disabled={!draft.trim() || sending[sid] || running}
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
  onLogin, initialError = ''
}: {
  initialError?: string;
  onLogin: () => void;
}) {
  const [token, setToken] = useState('');
  const [error, setError] = useState(initialError);
  useEffect(() => setError(initialError), [initialError]);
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
        setError(loginFailure);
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
