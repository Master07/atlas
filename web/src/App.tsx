import { Fragment } from 'preact';
import { toolError } from './ToolLanguage';
import './styles.css';
import { useEffect, useReducer, useRef, useState } from 'preact/hooks';
import { Icon, type IconName } from './Icons';
import { Memory, Schedules, Audit, Settings } from './ReadScreens';
import { Tasks } from './Tasks';
import { SuspendBanner, SuspendControl } from './Lifecycle';
import { Skills } from './Skills';
import { Approvals, History } from './Queues';
import { MessageView, ToolChip, ApprovalCard } from './Chat';
import { Home } from './Home';
import { PairPage, atPhoneDoor } from './Phone';
import { LivePane } from './LiveOutput';
import { MicButton } from './voice/MicButton';
import { api, ApiError, consumeFragment } from './api';
import { connect, initial, reduce } from './store';
import { timeline } from './timeline';
import type { Approval, BrowserState, Data, Session, Queues, Message, LifecycleState, Task } from './types';
import { fillClass } from './Meter';

export const text = (v: unknown): string => typeof v === 'string' ? v : JSON.stringify(v, null, 2) ?? '—';
export const views = ['chat', 'tasks', 'approvals', 'history', 'skills', 'schedules', 'memory', 'audit', 'settings'];

type NavItem = { id: string; href: string; icon: IconName; label: string };
const navGroups: { label: string; items: NavItem[] }[] = [
  {
    label: 'Talk',
    items: [
      { id: 'chat', href: '#chat', icon: 'chat', label: 'Conversation' },
      { id: 'history', href: '#history', icon: 'history', label: 'Past conversations' }
    ]
  },
  {
    label: 'Work',
    items: [
      { id: 'approvals', href: '#approvals', icon: 'shield', label: 'Waiting for you' },
      { id: 'tasks', href: '#tasks', icon: 'tasks', label: 'Background tasks' },
      { id: 'schedules', href: '#schedules', icon: 'clock', label: 'Scheduled jobs' }
    ]
  },
  {
    label: 'What Atlas knows',
    items: [
      { id: 'skills', href: '#skills', icon: 'skill', label: 'Skills and tools' },
      { id: 'memory', href: '#memory', icon: 'book', label: 'Memory' }
    ]
  },
  {
    label: 'Control',
    items: [
      { id: 'audit', href: '#audit', icon: 'pulse', label: 'Activity and spending' },
      { id: 'settings', href: '#settings', icon: 'sliders', label: 'Settings' }
    ]
  }
];

const routeAliases: Record<string, string> = {
  schedule: 'schedules',
  activity: 'audit'
};

const screenTitles: Record<string, string> = {
  chat: 'Conversation',
  history: 'Past conversations',
  approvals: 'Waiting for you',
  tasks: 'Background tasks',
  schedules: 'Scheduled jobs',
  skills: 'Skills and tools',
  memory: 'Memory',
  audit: 'Activity and spending',
  settings: 'Settings'
};

function policySubtitle(mode: unknown): string {
  if (mode === 'readonly') return 'Read-only: looks only, changes nothing.';
  if (mode === 'full-auto') return 'Runs most actions on its own.';
  return 'Asks before it changes anything.';
}

function policyRuleLine(mode: unknown): { label: string; tone: 'ok' | 'on' } {
  if (mode === 'readonly') return { label: 'Read-only: never changes files or settings', tone: 'ok' };
  if (mode === 'full-auto') return { label: 'Runs most actions without asking', tone: 'on' };
  return { label: 'Asks before changes', tone: 'ok' };
}

function browserHost(url: string | null): string {
  if (!url) return '';
  try {
    return new URL(url).host || url;
  } catch {
    return url;
  }
}

function healthBadgeState(
  lifecycle: LifecycleState | null,
  unavailable: boolean
): { tone: '' | 'bad' | 'info' | 'warn'; label: string; icon: IconName } {
  if (lifecycle?.suspended) return { tone: 'bad', label: 'suspended', icon: 'power' };
  if (unavailable) return { tone: 'info', label: 'reconnecting', icon: 'refresh' };
  if (lifecycle?.budget?.warn && lifecycle.budget.budget_usd > 0) {
    return { tone: 'warn', label: 'near budget', icon: 'wallet' };
  }
  return { tone: '', label: 'healthy', icon: 'check' };
}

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
  if (location.hash.startsWith('#pair')) return <PairPage />;
  // At the private name there is no token login (the private door
  // refuses it), so a phone whose session has ended gets the pairing
  // page again, never the computer's token box.
  if (!auth && atPhoneDoor()) return <PairPage signedOut />;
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
  const [sessionsLoading, setSessionsLoading] = useState(true);
  const [tasks, setTasks] = useState<Task[]>([]);
  const [queues, setQueues] = useState<Queues>({
    live: [],
    jobs: [],
    memory: []
  });
  const [health, setHealth] = useState<Data>({});
  const [policy, setPolicy] = useState<Data>({});
  const [policyLoading, setPolicyLoading] = useState(true);
  const [live, dispatch] = useReducer(reduce, initial);
  const [dismissedTask, setDismissedTask] = useState<Record<string, boolean>>({});
  const [lifecycleAtLoad, setLifecycleAtLoad] = useState<LifecycleState | null>(null);
  // Voice in the cockpit ships switched off; the computer's setting decides. Off until it answers.
  const [voiceOn, setVoiceOn] = useState(false);
  const [suspendOpen, setSuspendOpen] = useState(false);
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
  const [drawer, setDrawer] = useState<'rail' | 'inspector' | null>(null);

  const drawerRef = useRef<'rail' | 'inspector' | null>(null);
  drawerRef.current = drawer;
  const openerRef = useRef<HTMLElement | null>(null);
  const railRef = useRef<HTMLElement>(null);
  const inspectorRef = useRef<HTMLElement>(null);
  const mainRef = useRef<HTMLElement>(null);
  const menuBtnRef = useRef<HTMLButtonElement>(null);
  const topSuspendBtnRef = useRef<HTMLButtonElement>(null);
  const detailsBtnRef = useRef<HTMLButtonElement>(null);
  const composerRef = useRef<HTMLTextAreaElement>(null);

  const setMainInert = (inert: boolean) => {
    const el = mainRef.current;
    if (!el) return;
    if (inert) {
      el.setAttribute('inert', '');
      (el as HTMLElement & { inert: boolean }).inert = true;
    } else {
      el.removeAttribute('inert');
      (el as HTMLElement & { inert: boolean }).inert = false;
    }
  };

  const closeDrawers = (restoreFocus = true) => {
    const wasOpen = drawerRef.current !== null;
    const wasRail = drawerRef.current === 'rail';
    const opener = openerRef.current;
    openerRef.current = null;
    drawerRef.current = null;
    setMainInert(false);
    setDrawer(null);
    if (wasRail) setSuspendOpen(false);
    if (wasOpen && restoreFocus && opener && document.contains(opener)) {
      opener.focus();
    }
  };

  const openDrawer = (which: 'rail' | 'inspector', opener: HTMLElement | null) => {
    openerRef.current = opener ?? (document.activeElement instanceof HTMLElement ? document.activeElement : null);
    drawerRef.current = which;
    setMainInert(true);
    setDrawer(which);
  };

  const toggleDrawer = (which: 'rail' | 'inspector', opener: HTMLElement | null) => {
    if (drawerRef.current === which) {
      closeDrawers(true);
    } else {
      openDrawer(which, opener);
    }
  };

  useEffect(() => {
    setMainInert(drawer !== null);
    if (!drawer) return;
    const target = drawer === 'rail' ? railRef.current : inspectorRef.current;
    const focusTimer = setTimeout(() => {
      if (target && !target.contains(document.activeElement)) {
        const first = target.querySelector<HTMLElement>('a, button, input');
        first?.focus();
      }
    }, 60);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        closeDrawers(true);
      }
    };
    const onResize = () => {
      if (window.innerWidth > 1100 || (drawerRef.current === 'rail' && window.innerWidth > 760)) {
        closeDrawers(false);
      }
    };
    document.addEventListener('keydown', onKey, true);
    window.addEventListener('resize', onResize);
    return () => {
      clearTimeout(focusTimer);
      document.removeEventListener('keydown', onKey, true);
      window.removeEventListener('resize', onResize);
    };
  }, [drawer]);

  useEffect(() => () => setMainInert(false), []);

  const reload = () => setEpoch(n => n + 1);
  const [rawView, part = ''] = route.split('/');
  const view = routeAliases[rawView] || rawView;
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
    closeDrawers(false);
    setError('');
  };
  useEffect(() => {
    const onRoute = () => {
      if (new URLSearchParams(location.hash.slice(1)).has('token')) {
        setRoute('chat');
        setError('');
        return;
      }
      setRoute(location.hash.slice(1) || 'chat');
      setError('');
      closeDrawers(true);
      if (mainRef.current) mainRef.current.scrollTop = 0;
    };
    window.addEventListener('popstate', onRoute);
    window.addEventListener('hashchange', onRoute);
    return () => {
      window.removeEventListener('popstate', onRoute);
      window.removeEventListener('hashchange', onRoute);
    };
  }, []);
  useEffect(() => {
    let active = true;
    const read = <T,>(promise: Promise<T>, save: (value: T) => void, finished?: () => void) => {
      void promise.then(value => {
        if (active) {
          save(value);
        }
      }).catch(e => {
        if (active) {
          fail(e);
        }
      }).finally(() => { if (active) finished?.(); });
    };
    read(api.sessions(), s => setSessions(Array.isArray(s?.sessions) ? s.sessions : []),
      () => setSessionsLoading(false));
    read(api.approvals(), q => setQueues({
      live: Array.isArray(q?.live) ? q.live : [],
      jobs: Array.isArray(q?.jobs) ? q.jobs : [],
      memory: Array.isArray(q?.memory) ? q.memory : [],
      note: typeof q?.note === 'string' ? q.note : ''
    }));
    read(api.health(), h => setHealth(h ?? {}));
    read(api.policy(), p => setPolicy(p ?? {}), () => setPolicyLoading(false));
    // The banner is extra: if the browser's state can't be read, there's simply no banner.
    void api.browserState().then(state => { if (active) setBrowserAtLoad(state); }).catch(() => {});
    void api.voice().then(state => { if (active) setVoiceOn(Boolean(state?.on)); }).catch(() => {});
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
    let active = true;
    // Background task count for the Current state panel; optional so a failure never blocks the cockpit.
    void api.tasks().then(r => { if (active) setTasks(Array.isArray(r?.tasks) ? r.tasks : []); }).catch(() => {});
    return () => {
      active = false;
    };
  }, [epoch, live.reload, live.taskTick]);
  useEffect(() => {
    if (!sid) {
      return;
    }
    let active = true;
    api.session(sid).then(s => {
      if (active) {
        setSnapshot({
          sid,
          messages: Array.isArray(s?.messages) ? s.messages : [],
          running: s?.running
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
      if (teach) {
        setTimeout(() => composerRef.current?.focus(), 0);
      }
    } catch (e) {
      fail(e);
    }
  }
  async function submitMessage(e: Event) {
    e.preventDefault();
    const targetSid = sid;
    const textToSend = draft;
    if (sending[targetSid] || running || suspended || !textToSend.trim()) {
      return;
    }
    setSending(old => ({...old, [targetSid]: true}));
    try {
      if (!targetSid) {
        const s = await api.create();
        await api.run(s.id, textToSend);
        setDrafts(old => ({...old, '': ''}));
        navigate('chat/' + s.id);
        reload();
      } else {
        await api.run(targetSid, textToSend);
        setDrafts(old => ({...old, [targetSid]: ''}));
      }
    } catch (err) {
      if (currentSession.current !== targetSid) return;
      if (err instanceof ApiError && err.status === 409) {
        setError('This session is busy');
      } else {
        fail(err);
      }
    } finally {
      setSending(old => ({...old, [targetSid]: false}));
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
  async function decide(id: string, decision: string, lines?: string[], digest?: string) {
    await api.decide(id, decision, lines, digest);
    const liveList = queues.live ?? [];
    const a = liveList.find(item => item.id === id) || (live.approvals ?? []).find(item => item.id === id);
    if (a) {
      setSettled(old => [...old.filter(x => x.id !== id), {
        ...a,
        decision
      }]);
    }
    reload();
  }
  const safeSessions = Array.isArray(sessions) ? sessions : [];
  const safeTasks = Array.isArray(tasks) ? tasks : [];
  const liveQueue = queues.live ?? [];
  const jobQueue = queues.jobs ?? [];
  const memoryQueue = queues.memory ?? [];
  const liveApprovals = live.approvals ?? [];
  const liveCompleted = live.completed ?? [];
  const pending = [
    ...liveQueue,
    ...liveApprovals.filter(a => !liveQueue.some(q => q.id === a.id))
  ].filter(a => !live.decisions[a.id] && !settled.some(s => s.id === a.id));
  const waitingCount = pending.length + jobQueue.length + memoryQueue.length;
  const activeTasks = safeTasks.filter(t => ['queued', 'running', 'waiting'].includes(t.state)).length;
  const chatApprovals = [
    ...pending,
    ...settled.filter(a => !pending.some(p => p.id === a.id)),
    ...liveCompleted.filter(a => !pending.some(p => p.id === a.id) && !settled.some(s => s.id === a.id))
  ];
  const current = safeSessions.find(s => s.id === sid);
  const approvalCard = (a: Approval) => <ApprovalCard
    key={a.id}
    approval={a}
    decision={live.decisions[a.id] || a.decision as string | undefined}
    sessionTitle={current?.title}
    decide={decide}
  />;
  const callApprovals = (callId: string) => chatApprovals
    .filter(a => a.session_id === sid && a.call_id === callId)
    .sort((a, b) => Number(a.kind === 'tool_operation') - Number(b.kind === 'tool_operation')
      || (a.created_at || 0) - (b.created_at || 0)).map(approvalCard);
  const running = live.running[sid] ?? (snapshot.sid === sid && snapshot.running);
  const anyRunning = Boolean(running) || Object.values(live.running).some(Boolean);
  const browser = live.browser ?? browserAtLoad;
  useEffect(() => { if (live.lifecycle) setLifecycleAtLoad(live.lifecycle); }, [live.lifecycle]);
  const lifecycle = lifecycleAtLoad;
  const suspended = Boolean(lifecycle?.suspended);
  const lifecycleChanged = (s: LifecycleState) => {
    setLifecycleAtLoad(s);
    if (s.suspended && drawerRef.current === 'rail') {
      closeDrawers(false);
    }
  };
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
  const messages = snapshot.sid === sid ? (snapshot.messages ?? []) : [];
  const events = timeline(messages, live.timeline[sid] || []);
  const sessionPending = pending.filter(a => a.session_id === sid).length;
  const healthBadge = healthBadgeState(lifecycle, unavailable);
  const ruleLine = policyRuleLine(policy.mode);
  const budget = lifecycle?.budget;
  const spendPct = budget && budget.budget_usd > 0
    ? Math.max(0, Math.min(100, Math.round((Number(budget.spend_usd || 0) / budget.budget_usd) * 100)))
    : 0;
  const openBrowserHost = browser?.open ? browserHost(browser.url) : '';

  return <div class="app">
    <div class="stars" aria-hidden="true" />
    <aside ref={railRef} id="rail" class={`rail${drawer === 'rail' ? ' open' : ''}`} aria-label="Atlas">
      <div class="brand">
        <span class="logo" role="img" aria-label="Atlas"><i /><b /></span>
        <span class="brand-copy">
          <strong>Atlas</strong>
          <small>by Corbet AI</small>
        </span>
      </div>

      <div class={`status${suspended ? ' suspended' : ''}`}>
        <div class="status-row">
          <span class="lamp" aria-hidden="true" />
          <span>{suspended ? 'Atlas is suspended' : 'Atlas is on'}</span>
        </div>
        <small>{suspended ? 'Nothing runs until you resume it.' : policySubtitle(policy.mode)}</small>
        <SuspendControl
          state={lifecycle}
          onChange={lifecycleChanged}
          open={suspendOpen}
          onOpenChange={setSuspendOpen}
        />
      </div>

      <button
        type="button"
        class="btn primary wide"
        onClick={() => {
          closeDrawers(false);
          void newSession();
        }}
      >
        <Icon name="plus" />New conversation
      </button>

      <nav aria-label="Main">
        {navGroups.map(group => <Fragment key={group.label}>
          <span class="nav-label">{group.label}</span>
          {group.items.map(item => <a
            key={item.id}
            aria-current={view === item.id ? 'page' : undefined}
            href={item.href}
            onClick={() => closeDrawers(true)}
          >
            <Icon name={item.icon} />
            <span>{item.label}</span>
            {item.id === 'approvals' && waitingCount > 0 && <span class="count">{waitingCount}</span>}
          </a>)}
        </Fragment>)}
      </nav>

      <div class="rail-foot">
        <button
          type="button"
          class="linkish"
          onClick={() => api.logout().then(onUnauthorized).catch(fail)}
        >
          Sign out of this browser
        </button>
      </div>
    </aside>

    <main ref={mainRef} class="main" id="main">
      <header class="topbar">
        <button
          ref={menuBtnRef}
          class="btn icon menu-btn"
          type="button"
          aria-label="Open the menu"
          aria-controls="rail"
          aria-expanded={drawer === 'rail'}
          onClick={() => toggleDrawer('rail', menuBtnRef.current)}
        >
          <Icon name="menu" />
        </button>
        <div class="screen-heading">
          <h1 id="title">{view === 'chat' && current ? current.title || 'New conversation' : screenTitle(view)}</h1>
          <div class="sub" id="subtitle">{screenSubtitle(view, Boolean(sid), Boolean(running), sessionPending)}</div>
        </div>
        <div class="actions">
          {lifecycle && !lifecycle.suspended && <button
            ref={topSuspendBtnRef}
            class="btn small danger top-suspend"
            type="button"
            aria-label="Suspend Atlas"
            onClick={() => {
              setSuspendOpen(true);
              openDrawer('rail', topSuspendBtnRef.current);
            }}
          >
            <Icon name="power" />
          </button>}
          <button
            ref={detailsBtnRef}
            class="btn small details-btn"
            type="button"
            aria-controls="inspector"
            aria-expanded={drawer === 'inspector'}
            onClick={() => toggleDrawer('inspector', detailsBtnRef.current)}
          >
            <Icon name="panel" />Details
          </button>
        </div>
      </header>

      <div class="banners">
        {error && <div role="alert" class="banner bad error">
          <Icon name="alert" />
          <div class="grow"><p>{toolError(error)}</p></div>
          <button type="button" class="btn small" onClick={() => setError('')}>Dismiss</button>
        </div>}
        <SuspendBanner state={lifecycle} onChange={lifecycleChanged} />
        {unavailable && <div class="banner info" role="status" title="Live updates unavailable">
          <Icon name="refresh" />
          <div class="grow">
            <p>
              <strong>Lost touch with Atlas. Reconnecting…</strong> Anything Atlas is doing carries on; this page will
              catch up.
            </p>
          </div>
        </div>}
        {live.taskFinished && !dismissedTask[live.taskFinished.id] && <div class="banner ok task-banner" role="status">
          <Icon name="bell" />
          <div class="grow">
            <p>
              <strong>
                Task {live.taskFinished.state === 'done' ? 'finished' : live.taskFinished.state}:{' '}
                {live.taskFinished.title}
              </strong>
              {live.taskFinished.reason && <> · {live.taskFinished.reason}</>}
            </p>
          </div>
          <a class="btn small" href="#tasks">See the report</a>
          <button
            type="button"
            class="btn small"
            onClick={() => setDismissedTask(d => ({ ...d, [live.taskFinished!.id]: true }))}
          >
            Dismiss
          </button>
        </div>}
        {browser?.open && <div class="banner info browser-banner" role="status">
          <Icon name="globe" />
          {browser.waiting_for_you ? <div class="grow">
            <p><strong>Your turn:</strong> complete the check in Atlas's window. Atlas carries on by itself.</p>
          </div> : browser.taken_over ? <>
            <div class="grow">
              <p><strong>You're using Atlas's browser.</strong> Atlas waits until you hand it back.</p>
            </div>
            <div class="row">
              <button type="button" class="btn small primary" onClick={() => browserCall(api.handBack)}>
                Hand back
              </button>
            </div>
          </> : <>
            <div class="grow">
              <p>
                <strong>Atlas's browser is open</strong>
                {browser.url && <> · <span class="plain-text">{browser.url}</span></>}
              </p>
            </div>
            <div class="row">
              <button type="button" class="btn small" onClick={() => browserCall(api.takeOver)}>Take over</button>
              <button type="button" class="btn small danger" onClick={() => browserCall(api.closeBrowser)}>
                Close
              </button>
            </div>
          </>}
        </div>}
      </div>

      <section class="content">
        {view === 'chat' ? <div class="chat">
          {!sid ? <Home
            policy={policy}
            sessions={safeSessions}
            runningSessions={live.running}
            suspended={suspended}
            onFill={value => {
              setDrafts(old => ({ ...old, '': value }));
              composerRef.current?.focus();
            }}
            onTeach={() => void newSession(true)}
          /> : <div class="thread" aria-live="polite">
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
                const t = (live.tools[sid] ?? []).find(item => item.call_id === e.data.call_id);
                const out = liveOutput[String(e.data.call_id)];
                const shell = t?.tool === 'shell_run';
                return <div key={e.id} class="tool-call">
                  {t && <ToolChip tool={t} />}
                  {callApprovals(String(e.data.call_id))}
                  {/* After its approval, in the order things happened, so it stays near the bottom. */}
                  {t && running && t.ok === undefined && (shell || out) && <LivePane
                    command={shell ? String(t.args?.command ?? '') : undefined}
                    output={out}
                    startedAt={t.seen_at}
                    stopping={stopButton}
                    onStop={() => stop(sid)}
                  />}
                </div>;
              }
              if (e.kind === 'skill_start' || e.kind === 'skill_end') {
                return <div class="marker skill-marker" key={e.id}>
                  <Icon name={e.kind === 'skill_start' ? 'skill' : 'check'} />
                  <span>
                    {e.kind === 'skill_start' ? 'Using the skill' : 'Finished the skill'} “{text(e.data.name)}”
                  </span>
                </div>;
              }
              if (e.kind === 'error') {
                return <div key={e.id} role="alert" class="errorline message error">
                  <Icon name="alert" />
                  <span>
                    <strong>Something went wrong:</strong> {toolError(text(e.data.error))}
                  </span>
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
                ((e.data as unknown as Message).tool_calls ?? []).some(t => t.id === a.call_id)
            )).map(approvalCard)}
          </div>}
          <div class="composer">
            <form onSubmit={submitMessage}>
              <label class="sr" for="message">Message Atlas</label>
              <textarea
                ref={composerRef}
                id="message"
                rows={1}
                placeholder="Message Atlas… (Enter sends)"
                value={draft}
                disabled={Boolean(sending[sid] || running)}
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
              <MicButton
                sessionId={sid}
                suspended={suspended}
                available={voiceOn}
                disabled={Boolean(sending[sid] || running)}
                onText={(target, value) => {
                  setDrafts(old => ({ ...old, [target]: (old[target] || '') + (old[target] ? ' ' : '') + value }));
                  // Focus only the conversation on screen now, not the one from the render that
                  // started the recording.
                  if (currentSession.current === target) composerRef.current?.focus();
                }}
              />
              {sid && running && <button
                type="button"
                class="btn danger"
                aria-label="Stop this run"
                disabled={stopButton}
                onClick={() => stop(sid)}
              >
                <Icon name="stop" />{stopButton ? 'Stopping…' : 'Stop'}
              </button>}
              <button
                type="submit"
                class="btn primary icon"
                aria-label="Send"
                title="Send"
                disabled={!draft.trim() || Boolean(sending[sid]) || Boolean(running) || suspended}
              >
                <Icon name="up" />
              </button>
            </form>
            <div class="note">
              {suspended
                ? 'Atlas is suspended. Resume it to send messages.'
                : running
                  ? 'Atlas is working on this conversation. You can send once it finishes or you stop it.'
                  : policySubtitle(policy.mode)}
            </div>
          </div>
        </div> : <SecondaryScreen
          view={view}
          subTab={part}
          queues={{live: pending, jobs: jobQueue, memory: memoryQueue, note: queues.note}}
          sessions={safeSessions}
          runningSessions={live.running}
          sessionsLoading={sessionsLoading}
          policyLoading={policyLoading}
          policy={policy}
          budget={budget}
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
    </main>

    <aside
      ref={inspectorRef}
      id="inspector"
      class={`inspector${drawer === 'inspector' ? ' open' : ''}`}
      aria-label="Details"
    >
      <div class="row between">
        <span class="eyebrow">Current state</span>
        <span class="row">
          <span class={`health${healthBadge.tone ? ' ' + healthBadge.tone : ''}`} role="status">
            <span class="ring"><Icon name={healthBadge.icon} /></span>
            <span>{healthBadge.label}</span>
          </span>
          <button
            class="btn small icon details-btn"
            type="button"
            aria-label="Close details"
            aria-controls="inspector"
            aria-expanded={drawer === 'inspector'}
            onClick={() => closeDrawers(true)}
          >
            <Icon name="x" />
          </button>
        </span>
      </div>

      <div class="inspector-hero">
        <div class={`being happy${suspended ? ' sleep' : ''}`} aria-hidden="true">
          <span /><span />
        </div>
        <strong>{suspended ? 'Atlas is suspended' : anyRunning ? 'Atlas is working' : 'Atlas is ready'}</strong>
        <small class="muted">
          {suspended
            ? 'Nothing runs until you resume it'
            : unavailable
              ? 'Connection lost · reconnecting'
              : health.ok || health.model
                ? 'Local workspace · model connected'
                : 'Local workspace'}
        </small>
      </div>

      <div class="ipanel">
        <h3>Needs you</h3>
        <div class="irow">
          <span class={`lamp${waitingCount > 0 ? ' on' : ''}`} aria-hidden="true" />
          <a href="#approvals" onClick={() => closeDrawers(true)}>
            {waitingCount === 0
              ? 'Nothing waiting'
              : `${waitingCount} ${waitingCount === 1 ? 'request waiting' : 'requests waiting'}`}
          </a>
        </div>
        <div class="irow">
          <span class={`lamp${activeTasks > 0 ? ' on' : ''}`} aria-hidden="true" />
          {activeTasks > 0 ? (
            <a href="#tasks" onClick={() => closeDrawers(true)}>
              {activeTasks} {activeTasks === 1 ? 'background task at work' : 'background tasks at work'}
            </a>
          ) : (
            <span>No background tasks at work</span>
          )}
        </div>
      </div>

      <div class="ipanel">
        <h3>Rules right now</h3>
        <div class="irow">
          <span class={`lamp ${ruleLine.tone}`} aria-hidden="true" />
          <span>{ruleLine.label}</span>
        </div>
        {browser?.open && <div class="irow">
          <span class="lamp ok" aria-hidden="true" />
          <span>Browser open{openBrowserHost ? `: ${openBrowserHost}` : ''}</span>
        </div>}
        {policy.allow_browser === false && <div class="irow">
          <span class="lamp" aria-hidden="true" />
          <span>Web and browser tools off</span>
        </div>}
        {policy.security_enabled === true && <div class="irow">
          <span class="lamp on" aria-hidden="true" />
          <span>Security scanning tools on</span>
        </div>}
      </div>

      <div class="ipanel">
        <h3>This month</h3>
        {budget && budget.budget_usd > 0 ? <>
          <div
            class={`meter${budget.warn || budget.reached ? ' warn' : ''}`}
            role="img"
            aria-label={`$${Number(budget.spend_usd || 0).toFixed(2)} of `
              + `$${Number(budget.budget_usd).toFixed(2)} budget used`}
          >
            <span class={fillClass(spendPct)} />
          </div>
          <div class="irow">
            <span>
              {!budget.complete && 'About '}${Number(budget.spend_usd || 0).toFixed(2)} of $
              {Number(budget.budget_usd).toFixed(2)} budget
            </span>
          </div>
        </> : budget ? <div class="irow">
          <span>
            {!budget.complete && 'About '}${Number(budget.spend_usd || 0).toFixed(2)} spent · no monthly cap set
          </span>
        </div> : <div class="irow">
          <span>Spending unavailable</span>
        </div>}
      </div>
    </aside>

    <div class="scrim" hidden={!drawer} onClick={() => closeDrawers(true)} />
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
  return <div class="signin">
    <div class="stars" aria-hidden="true" />
    <main class="card login">
      <span class="logo" role="img" aria-label="Atlas"><i /><b /></span>
      <h1>Atlas</h1>
      <p class="muted">Paste the token from your Atlas login URL.</p>
      <form onSubmit={async e => {
        e.preventDefault();
        const value = token;
        setToken('');
        try {
          await api.login(value);
          onLogin();
        } catch {
          setError(loginFailure);
        }
      }}>
        <div class="field">
          <label for="token">Login token</label>
          <input
            id="token"
            type="password"
            autoComplete="off"
            value={token}
            onInput={e => setToken(e.currentTarget.value)}
          />
        </div>
        <button class="btn primary wide">Log in</button>
      </form>
      {error && <p role="alert">{error}</p>}
    </main>
  </div>;
}

function SecondaryScreen({
  view,
  subTab,
  queues,
  sessions,
  runningSessions,
  sessionsLoading,
  policyLoading,
  policy,
  budget,
  refreshKey,
  taskTick,
  decide,
  teach,
  remove
}: {
  view: string;
  subTab: string;
  queues: Queues;
  sessions: Session[];
  runningSessions: Record<string, boolean>;
  sessionsLoading: boolean;
  policyLoading: boolean;
  policy: Data;
  budget?: LifecycleState['budget'];
  refreshKey: number;
  taskTick: number;
  decide: (id: string, decision: string) => Promise<unknown>;
  teach: () => void;
  remove: (id: string) => Promise<unknown>;
}) {
  const workspace = typeof policy?.workspace === 'string' && policy.workspace.trim()
    ? policy.workspace.trim()
    : undefined;
  const configFile = typeof policy?.config_file === 'string' && policy.config_file.trim()
    ? policy.config_file.trim()
    : undefined;
  switch (view) {
    case 'tasks':
      return <Tasks tick={taskTick} />;
    case 'approvals':
      return <Approvals
        subTab={subTab}
        queues={queues}
        sessions={sessions}
        decide={decide}
      />;
    case 'history':
      return <History
        sessions={sessions}
        runningSessions={runningSessions}
        loading={sessionsLoading}
        remove={remove}
      />;
    case 'skills':
      return <Skills
        key={refreshKey}
        teach={teach}
      />;
    case 'memory':
      return <Memory
        key={refreshKey}
        pending={queues.memory}
        decide={decide}
        workspace={workspace}
      />;
    case 'schedules':
      return <Schedules key={refreshKey} configFile={configFile} />;
    case 'audit':
      return <Audit budget={budget} />;
    case 'settings':
      return <Settings policy={policy} budget={budget} loading={policyLoading} />;
    default:
      return <div class="empty card">
        <strong>Screen not found.</strong>{' '}
        <span>Choose a screen in the menu.</span>
      </div>;
  }
}

function screenTitle(view: string) {
  return screenTitles[view] || 'Screen not found';
}

function screenSubtitle(view: string, hasSession: boolean, running: boolean, pending: number) {
  if (view === 'chat') {
    if (!hasSession) return 'Local workspace. Clear about every action.';
    if (pending) return 'Atlas is waiting for your decision';
    if (running) return 'Atlas is working on it…';
    return 'Ready when you are';
  }
  const subtitles: Record<string, string> = {
    tasks: 'Work Atlas does on its own, within limits you set',
    approvals: 'Everything Atlas is waiting on you for',
    history: 'Open or delete earlier conversations',
    skills: 'What Atlas has learned to do',
    schedules: 'Jobs that run on a timetable',
    memory: 'What Atlas reads before every conversation',
    audit: 'A record of what Atlas did, and what it cost',
    settings: 'The rules Atlas works by'
  };
  return subtitles[view] || '';
}
