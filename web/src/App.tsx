import { ActivityLine, toolError } from './ToolLanguage';
import './styles.css';
import { useEffect, useReducer, useRef, useState } from 'preact/hooks';
import { Memory, Schedules, Audit, Settings } from './ReadScreens';
import { Tasks } from './Tasks';
import { SuspendBanner, SuspendControl } from './Lifecycle';
import { Skills } from './Skills';
import { Approvals, History } from './Queues';
import { MessageView, ToolChip, ApprovalCard } from './Chat';
import { LivePane } from './LiveOutput';
import { api, ApiError, consumeFragment } from './api';
import { connect, initial, reduce } from './store';
import { timeline } from './timeline';
import type { Approval, BrowserState, Data, Session, Queues, Message, LifecycleState } from './types';
export const text = (v: unknown): string => typeof v === 'string' ? v : JSON.stringify(v, null, 2) ?? '—';
export const views = ['chat', 'tasks', 'approvals', 'history', 'skills', 'schedules', 'memory', 'audit', 'settings'];
const navigation: Record<string, { icon: string; label: string }> = {
  chat: { icon: '✦', label: 'Ask Atlas' },
  tasks: { icon: '☰', label: 'Background tasks' },
  approvals: { icon: '◷', label: 'Waiting for you' },
  history: { icon: '◴', label: 'Past conversations' },
  skills: { icon: '↻', label: 'Routines' },
  schedules: { icon: '▣', label: 'Scheduled tasks' },
  memory: { icon: '◇', label: 'What Atlas remembers' },
  audit: { icon: '≡', label: 'Activity' },
  settings: { icon: '⚙', label: 'Settings' }
};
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
  const [dismissedTask, setDismissedTask] = useState<Record<string, boolean>>({});
  const [lifecycleAtLoad, setLifecycleAtLoad] = useState<LifecycleState | null>(null);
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
  const [stopping, setStopping] = useState<Record<string, boolean>>({});
  const [browserAtLoad, setBrowserAtLoad] = useState<BrowserState | null>(null);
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
    // The banner is extra: if the browser's state can't be read, there's simply no banner.
    void api.browserState().then(state => { if (active) setBrowserAtLoad(state); }).catch(() => {});
    // Suspend (L1): a trigger, a terminal or Telegram can change it from elsewhere, so check every few seconds.
    const readLifecycle = () => api.lifecycle().then(state => { if (active) setLifecycleAtLoad(state); })
      .catch(() => {});
    void readLifecycle();
    const lifecycleTimer = setInterval(readLifecycle, 5000);
    return () => {
      active = false;
      clearInterval(lifecycleTimer);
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
  async function stop(target: string) {
    if (stopping[target]) {
      return;
    }
    setStopping(old => ({...old, [target]: true}));
    try {
      const result = await api.stop(target);
      if (!result.stopped) {
        setStopping(old => ({...old, [target]: false}));
      }
    } catch (e) {
      setStopping(old => ({...old, [target]: false}));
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
    .filter(a => a.session_id === sid && a.call_id === callId)
    .sort((a, b) => Number(a.kind === 'tool_operation') - Number(b.kind === 'tool_operation')
      || (a.created_at || 0) - (b.created_at || 0)).map(approvalCard);
  const running = live.running[sid] ?? (snapshot.sid === sid && snapshot.running);
  const browser = live.browser ?? browserAtLoad;
  useEffect(() => { if (live.lifecycle) setLifecycleAtLoad(live.lifecycle); }, [live.lifecycle]);
  const lifecycle = lifecycleAtLoad;
  const lifecycleChanged = (s: LifecycleState) => setLifecycleAtLoad(s);
  const browserCall = (call: () => Promise<BrowserState>) => {
    void call().then(setBrowserAtLoad).catch(fail);
  };
  useEffect(() => {
    if (!running && stopping[sid]) {
      setStopping(old => ({...old, [sid]: false}));
    }
  }, [running, sid]);
  const stopButton = Boolean(stopping[sid]);
  const liveOutput = live.output[sid] || {};
  // Output for a call this page has no card for: it started before a reload.
  const unseenOutput = running
    ? Object.entries(liveOutput).filter(([call]) => !live.tools[sid]?.some(t => t.call_id === call))
    : [];
  const messages = snapshot.sid === sid ? snapshot.messages : [];
  const events = timeline(messages, live.timeline[sid] || []);
  const current = sessions.find(s => s.id === sid);
  const sessionPending = pending.filter(a => a.session_id === sid).length;
  return <div class="shell">
    <aside class={`sidebar ${menu ? 'open' : ''}`}>
      <div class="brand"><span class="brand-mark" aria-hidden="true">A</span><span>Atlas</span>
      </div>
      <p class="companion-status">
        <span class="status-dot" aria-hidden="true" /> Local companion
      </p>
      <button
        class="primary new-conversation"
        onClick={() => newSession()}
      >＋ New conversation</button>
      <nav aria-label="Main">
        {views.map(v => <a
          aria-current={view === v ? 'page' : undefined}
          href={'#' + v}
          onClick={() => setMenu(false)}
        >
          <span><span class="nav-icon" aria-hidden="true">{navigation[v].icon}</span>{navigation[v].label}</span>
          {v === 'approvals' && <span class="badge">
            {queues.live.length + queues.jobs.length + queues.memory.length}
          </span>}
        </a>)}
      </nav>
      <h3>Recent conversations</h3>
      <div class="recent-list" aria-label="Recent sessions">
      {sessions.map(s => <a
        class="recent"
        href={'#chat/' + s.id}
      >
        {s.title || 'New conversation'}
      </a>)}
      </div>
      <footer>
        <SuspendControl state={lifecycle} onChange={lifecycleChanged} />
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
        <div class="screen-heading">
          <h1>{view === 'chat' && current ? current.title || 'New conversation' : screenTitle(view)}</h1>
          <p>{screenSubtitle(view, Boolean(sid), Boolean(running), sessionPending)}</p>
        </div>
        <button
          class="panel-toggle"
          onClick={() => setPanel(!panel)}
          aria-expanded={panel}
        >Details</button>
      </header>
      {error && <p
        role="alert"
        class="error"
      >
        {toolError(error)} <button onClick={() => setError('')}>Dismiss</button>
      </p>}
      {unavailable && <p
        role="status"
        class="warning"
        title="Live updates unavailable"
      >Reconnecting…</p>}
      <SuspendBanner state={lifecycle} onChange={lifecycleChanged} />
      {live.taskFinished && !dismissedTask[live.taskFinished.id] && <div class="task-banner" role="status">
        <span>
          Task {live.taskFinished.state === 'done' ? 'finished' : live.taskFinished.state}: {live.taskFinished.title}
          {live.taskFinished.reason && <> · {live.taskFinished.reason}</>}</span>
        <a href="#tasks">See the report</a>
        <button onClick={() => setDismissedTask(d => ({ ...d, [live.taskFinished!.id]: true }))}>Dismiss</button>
      </div>}
      {browser?.open && <div class="browser-banner" role="status">
        {browser.waiting_for_you ? <>
          <span><strong>Your turn:</strong> complete the check in Atlas's window. Atlas carries on by itself.</span>
        </> : browser.taken_over ? <>
          <span>You're using Atlas's browser. Atlas waits until you hand it back.</span>
          <button onClick={() => browserCall(api.handBack)}>Hand back</button>
        </> : <>
          <span>Atlas's browser is open{browser.url && <> · <span class="plain-text">{browser.url}</span></>}</span>
          <button onClick={() => browserCall(api.takeOver)}>Take over</button>
          <button class="danger" onClick={() => browserCall(api.closeBrowser)}>Close</button>
        </>}
      </div>}
      <section class="content">
        {view === 'chat' ? <div aria-live="polite">
          {!sid && <div class="empty">
            <div class="empty-mark" aria-hidden="true">A</div>
            <p class="eyebrow">YOUR LOCAL COMPANION</p>
            <h2>What would you like help with?</h2>
            <p>
              Ask Atlas to work with your files, organise a task, or teach it a routine.
              Atlas explains its actions and asks whenever your approval is required.
            </p>
            <div class="empty-actions">
              <button class="primary" onClick={() => newSession()}>Start a conversation</button>
              <button onClick={() => newSession(true)}>Teach Atlas a routine</button>
            </div>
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
              const out = liveOutput[String(e.data.call_id)];
              const shell = t?.tool === 'shell_run';
              return <div key={e.id} class="tool-call">
                {t && <ToolChip tool={t} />}
                {callApprovals(String(e.data.call_id))}
                {/* After its approval, in the order things happened, so it stays near the bottom. */}
                {t && running && t.ok === undefined && (shell || out) && <LivePane
                  command={shell ? String(t.args.command ?? '') : undefined}
                  output={out}
                  startedAt={t.seen_at}
                  stopping={stopButton}
                  onStop={() => stop(sid)}
                />}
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
                  {toolError(text(e.data.error))}
                </p>
              </div>;
            }
            return null;
          })}
          {unseenOutput.map(([call, out]) => <LivePane
            key={call}
            output={out}
            afterReload
            stopping={stopButton}
            onStop={() => stop(sid)}
          />)}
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
          taskTick={live.taskTick + epoch}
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
        {running && <button
          type="button"
          class="danger"
          aria-label="Stop this run"
          disabled={stopButton}
          onClick={() => stop(sid)}
        >{stopButton ? 'Stopping…' : 'Stop'}</button>}
        <button
          class="primary"
          disabled={!draft.trim() || sending[sid] || running}
        >Send</button>
      </form>}
    </main>
    <aside class={`inspector ${panel ? 'open' : ''}`}>
      <h3>Pending approvals</h3>
      <p>{sessionPending
        ? `${sessionPending} ${sessionPending === 1 ? 'request needs' : 'requests need'} your decision.`
        : pending.length
          ? <a href="#approvals">{pending.length} {pending.length === 1 ? 'request is' : 'requests are'} waiting
            for you</a>
          : 'Nothing needs your attention.'}</p>
      {pending.filter(a => a.session_id === sid).map(a => <a href={'#chat/' + sid}>
        <ActivityLine tool={a.tool} pending /></a>)}
      <h3>Live activity</h3>
      {live.tools[sid]?.slice(-5).map(t => <p>
        <ActivityLine tool={t.tool} ok={t.ok} />
      </p>)}
      <h3>Session info</h3>
      <p>Policy: {text(policy.mode)}
      </p>
      <p>Model: {text(health.model)}
      </p>
      <p>Platform: {text(policy.platform)}
      </p>
      <button onClick={() => newSession(true)}>Teach Atlas a routine</button>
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
  taskTick,
  decide,
  teach,
  remove
}: {
  view: string;
  queues: Queues;
  sessions: Session[];
  policy: Data;
  refreshKey: number;
  taskTick: number;
  decide: (id: string, decision: string) => Promise<unknown>;
  teach: () => void;
  remove: (id: string) => Promise<unknown>;
}) {
  switch (view) {
    case 'tasks':
      return <Tasks tick={taskTick} />;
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
  return navigation[view]?.label || 'Screen not found';
}
function screenSubtitle(view: string, hasSession: boolean, running: boolean, pending: number) {
  if (view === 'chat') {
    if (!hasSession) return 'Local workspace. Clear about every action.';
    if (pending) return 'Atlas is waiting for your decision';
    if (running) return 'Atlas is working on it…';
    return 'Ready when you are';
  }
  const subtitles: Record<string, string> = {
    tasks: 'Work Atlas does in the background, within the limits you set',
    approvals: 'Review requests before Atlas continues',
    history: 'Return to an earlier conversation',
    skills: 'Reusable things Atlas has learned from you',
    schedules: 'Tasks Atlas can run at the right time',
    memory: 'Review the information Atlas keeps for later',
    audit: 'A clear record of what Atlas did',
    settings: 'Control how Atlas works on this computer'
  };
  return subtitles[view] || '';
}
