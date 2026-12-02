import { Fragment, type ComponentChildren } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import { Icon } from './Icons';
import { ApprovalCard } from './Chat';
import { api } from './api';
import { capital, englishValue, toolName, words } from './ToolLanguage';
import type { Approval, BrowserSite, Data, LifecycleState, UsageSummary } from './types';

const text = (v: unknown): string => typeof v === 'string' ? v : JSON.stringify(v, null, 2) ?? '—';
const fail = (set: (s: string) => void) => (e: unknown) => set(e instanceof Error ? e.message : String(e));

/* ============================================================================
   Memory
   ============================================================================ */

export function MemoryBody({
  memory: m,
  pending = [],
  decide,
  workspace
}: {
  memory: {
    text: string;
    size: number;
    proposal_pending: boolean;
  };
  pending?: Approval[];
  decide?: (id: string, d: string) => Promise<unknown>;
  workspace?: string;
}) {
  const safePending = Array.isArray(pending) ? pending : [];
  const showSide = safePending.length > 0 || Boolean(m.proposal_pending);
  const fileLabel = workspace ? `${workspace}/MEMORY.md` : 'MEMORY.md';

  return <div class={showSide ? 'split' : 'stack'}>
    <article class="card pad stack">
      <div class="row between">
        <div>
          <span class="eyebrow">What Atlas reads at the start of every conversation</span>
          <h3>Memory file · {m.size} bytes</h3>
        </div>
        <span class="pill">{fileLabel}</span>
      </div>
      {m.text
        ? <pre class="code memory-file">{m.text}</pre>
        : <div class="empty">
          <span class="tile"><Icon name="book" /></span>
          <strong>No memory yet.</strong>
          <span>Atlas suggests additions; you decide what's kept.</span>
        </div>}
      <p class="hint">
        Atlas follows this every time, so read it now and then. If something here looks wrong or you didn't
        write it, remove it.
      </p>
    </article>

    {showSide && <div class="stack self-start">
      {safePending.length > 0 && decide ? safePending.map(a => <ApprovalCard
        key={a.id}
        approval={a}
        queue
        queueKind="memory"
        autoFocus={false}
        decide={decide}
      />) : <article class="card pad stack">
        <div class="row">
          <span class="tile warn"><Icon name="book" /></span>
          <div>
            <span class="eyebrow">Pending change</span>
            <h3>A memory update needs your OK</h3>
          </div>
        </div>
        <p class="muted">Review the exact change before Atlas saves it to memory.</p>
        <div class="row end">
          <a class="btn small primary" href="#approvals/memory">Review in Waiting for you</a>
        </div>
      </article>}
    </div>}
  </div>;
}

export function Memory({
  pending = [],
  decide,
  workspace
}: {
  pending?: Approval[];
  decide?: (id: string, d: string) => Promise<unknown>;
  workspace?: string;
}) {
  const [data, setData] = useState<{
    text: string;
    size: number;
    proposal_pending: boolean;
  }>();
  const [error, setError] = useState('');
  useEffect(() => {
    api.memory().then(setData).catch(fail(setError));
  }, []);
  if (error) {
    return <div role="alert" class="errorline">
      <Icon name="alert" />
      <span>{error}</span>
    </div>;
  }
  return data
    ? <MemoryBody memory={data} pending={pending} decide={decide} workspace={workspace} />
    : <p class="muted">Loading memory…</p>;
}

/* ============================================================================
   Scheduled jobs
   ============================================================================ */

const DAY_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const FULL_DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const DOW_MAP: Record<string, number> = {
  sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6
};

function parseCronField(expr: string, min: number, max: number, isDow = false): Set<number> | null {
  const out = new Set<number>();
  const norm = (token: string): number | null => {
    const low = token.toLowerCase();
    if (isDow && low in DOW_MAP) return DOW_MAP[low];
    if (!/^\d+$/.test(low)) return null;
    const n = Number(low);
    if (isDow && n === 7) return 0;
    return n >= min && n <= max ? n : null;
  };
  for (const part of expr.split(',')) {
    const [rangePart, stepPart] = part.split('/');
    const step = stepPart === undefined ? 1 : Number(stepPart);
    if (!Number.isInteger(step) || step <= 0) return null;
    if (rangePart === '*') {
      for (let v = min; v <= max; v += step) out.add(isDow && v === 7 ? 0 : v);
      continue;
    }
    if (rangePart.includes('-')) {
      const [aRaw, bRaw] = rangePart.split('-');
      const a = norm(aRaw);
      const b = norm(bRaw);
      if (a === null || b === null) return null;
      const end = b < a && isDow ? b + 7 : b;
      for (let v = a; v <= end; v += step) out.add(isDow ? v % 7 : v);
      continue;
    }
    const single = norm(rangePart);
    if (single === null) return null;
    out.add(single);
  }
  return out.size ? out : null;
}

function cronTimeOnDay(cron: unknown, date: Date, nextFire?: unknown): string | null {
  if (typeof cron === 'string') {
    const parts = cron.trim().split(/\s+/);
    if (parts.length === 5) {
      const [minF, hourF, domF, monthF, dowF] = parts;
      const mins = parseCronField(minF, 0, 59);
      const hours = parseCronField(hourF, 0, 23);
      const doms = parseCronField(domF, 1, 31);
      const months = parseCronField(monthF, 1, 12);
      const dows = parseCronField(dowF, 0, 7, true);
      if (mins && hours && doms && months && dows) {
        const mOk = months.has(date.getMonth() + 1);
        const domWild = domF === '*';
        const dowWild = dowF === '*';
        const domOk = doms.has(date.getDate());
        const dowOk = dows.has(date.getDay());
        const dayOk = domWild && dowWild ? true
          : domWild ? dowOk
          : dowWild ? domOk
          : (domOk || dowOk);
        if (mOk && dayOk) {
          if (hours.size === 1 && mins.size === 1) {
            const h = String([...hours][0]).padStart(2, '0');
            const m = String([...mins][0]).padStart(2, '0');
            return `${h}:${m}`;
          }
          const firstH = String(Math.min(...hours)).padStart(2, '0');
          const firstM = String(Math.min(...mins)).padStart(2, '0');
          return `${firstH}:${firstM}`;
        }
        return null;
      }
    }
  }
  if (typeof nextFire === 'string') {
    const ms = Date.parse(nextFire);
    if (!Number.isNaN(ms)) {
      const d = new Date(ms);
      if (d.getFullYear() === date.getFullYear()
        && d.getMonth() === date.getMonth()
        && d.getDate() === date.getDate()) {
        return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
      }
    }
  }
  return null;
}

function ordinal(n: number): string {
  const mod100 = n % 100;
  if (mod100 >= 11 && mod100 <= 13) return `${n}th`;
  const mod10 = n % 10;
  if (mod10 === 1) return `${n}st`;
  if (mod10 === 2) return `${n}nd`;
  if (mod10 === 3) return `${n}rd`;
  return `${n}th`;
}

function describeCron(cron: unknown): string {
  if (typeof cron !== 'string' || !cron.trim()) return 'Schedule not set';
  const parts = cron.trim().split(/\s+/);
  if (parts.length !== 5) return cron;
  const [minF, hourF, domF, monthF, dowF] = parts;
  if (/^\*\/(\d+)$/.test(minF) && hourF === '*' && domF === '*' && monthF === '*' && dowF === '*') {
    return `Every ${minF.slice(2)} minutes`;
  }
  if (minF === '0' && /^\*\/(\d+)$/.test(hourF) && domF === '*' && monthF === '*' && dowF === '*') {
    return `Every ${hourF.slice(2)} hours`;
  }
  if (/^\d+$/.test(minF) && /^\d+$/.test(hourF) && monthF === '*') {
    const hhmm = `${hourF.padStart(2, '0')}:${minF.padStart(2, '0')}`;
    if (domF === '*' && dowF === '*') return `Every day at ${hhmm}`;
    if (domF === '*' && (dowF === '1-5' || dowF.toLowerCase() === 'mon-fri')) return `Weekdays at ${hhmm}`;
    if (domF === '*' && ['0,6', '6,0', 'sat,sun', 'sun,sat'].includes(dowF.toLowerCase())) {
      return `Weekends at ${hhmm}`;
    }
    if (domF === '*') {
      const dows = parseCronField(dowF, 0, 7, true);
      if (dows && dows.size === 1) {
        return `${FULL_DAYS[[...dows][0]]}s at ${hhmm}`;
      }
    }
    if (dowF === '*' && /^\d+$/.test(domF)) {
      return `${ordinal(Number(domF))} of the month at ${hhmm}`;
    }
  }
  return cron;
}

function formatDateTime(value: unknown): string {
  if (typeof value !== 'string' || !value) return 'Not scheduled';
  const ms = Date.parse(value);
  if (Number.isNaN(ms)) return value;
  const d = new Date(ms);
  const datePart = d.toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' });
  const timePart = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
  return `${datePart}, ${timePart}`;
}

function currentWeekDays(): { date: Date; label: string; dayNum: number; isToday: boolean }[] {
  const now = new Date();
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  const offsetFromMon = (today.getDay() + 6) % 7;
  const monday = new Date(today);
  monday.setDate(today.getDate() - offsetFromMon);
  return Array.from({ length: 7 }, (_, i) => {
    const d = new Date(monday);
    d.setDate(monday.getDate() + i);
    const isToday = d.getTime() === today.getTime();
    return {
      date: d,
      label: DAY_NAMES[d.getDay()],
      dayNum: d.getDate(),
      isToday
    };
  });
}

function formatJobInputs(inputs: unknown): string {
  if (!inputs || typeof inputs !== 'object' || Array.isArray(inputs)) return '';
  const entries = Object.entries(inputs as Data);
  if (!entries.length) return '';
  return entries.map(([k, v]) => `${k} = ${typeof v === 'string' ? `“${v}”` : englishValue(v)}`).join(' · ');
}

export function Schedules({ configFile }: { configFile?: string }) {
  const [jobs, setJobs] = useState<Data[] | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    api.jobs()
      .then(r => setJobs(Array.isArray(r?.jobs) ? r.jobs : []))
      .catch(fail(setError));
  }, []);

  const safeJobs = Array.isArray(jobs) ? jobs : [];
  const days = currentWeekDays();

  return <div class="stack">
    <p class="muted">
      Jobs Atlas runs on a timetable. They're set in Atlas's settings file (
      <code>{configFile || '~/.config/atlas/config.toml'}</code>); editing them here comes later.
    </p>

    {error && <div role="alert" class="errorline">
      <Icon name="alert" />
      <span>{error}</span>
    </div>}

    {jobs === null && !error ? <p class="muted">Loading scheduled jobs…</p>
      : jobs !== null && safeJobs.length === 0 ? <div class="empty card">
        <span class="tile"><Icon name="clock" /></span>
        <strong>No scheduled jobs.</strong>
        <span>Add one under <code>[[jobs]]</code> in Atlas's settings file and it shows up here.</span>
      </div>
      : safeJobs.length > 0 && <>
        <div class="week" aria-label="This week">
          {days.map(day => {
            const events = safeJobs
              .filter(j => Boolean(j.enabled))
              .map(j => ({
                name: text(j.name),
                time: cronTimeOnDay(j.cron, day.date, j.next_fire_time)
              }))
              .filter((ev): ev is { name: string; time: string } => ev.time !== null);
            return <div key={day.date.toISOString()} class={day.isToday ? 'day today' : 'day'}>
              <header>
                <span>{day.isToday ? `${day.label} · today` : day.label}</span>
                <b>{day.dayNum}</b>
              </header>
              {events.map((ev, idx) => <div key={idx} class="event">
                {ev.time} {ev.name}
              </div>)}
            </div>;
          })}
        </div>

        <div class="list">
          {safeJobs.map((j, idx) => {
            const enabled = Boolean(j.enabled);
            const scheduleText = describeCron(j.cron);
            const inputText = formatJobInputs(j.inputs);
            return <article key={String(j.name || idx)} class="item">
              <div class="item-head">
                <span class={enabled ? 'tile ok' : 'tile'}>
                  <Icon name="clock" />
                </span>
                <div>
                  <strong>{text(j.name)}</strong>
                  <span class="muted">
                    {scheduleText}
                    {j.skill ? ` · runs the skill “${text(j.skill)}”` : ''}
                  </span>
                </div>
                <span class={enabled ? 'pill ok' : 'pill'}>{enabled ? 'on' : 'off'}</span>
              </div>

              <dl class="kv">
                {j.skill && <>
                  <dt>Runs skill</dt>
                  <dd class="plain-text">{text(j.skill)}</dd>
                </>}
                {j.instruction && <>
                  <dt>Instruction</dt>
                  <dd class="plain-text">{text(j.instruction)}</dd>
                </>}
                {inputText && <>
                  <dt>Inputs</dt>
                  <dd class="plain-text">{inputText}</dd>
                </>}
                <dt>Next run</dt>
                <dd>{enabled ? formatDateTime(j.next_fire_time) : "Won't run while it's off"}</dd>
                <dt>Last run</dt>
                <dd class="plain-text">{j.last_result ? text(j.last_result) : 'Never'}</dd>
              </dl>

              {typeof j.cron === 'string' && scheduleText !== j.cron && <details>
                <summary>Technical details</summary>
                <code>{j.cron}</code>
              </details>}
            </article>;
          })}
        </div>
      </>}
  </div>;
}

/* ============================================================================
   Activity and spending
   ============================================================================ */

const AUDIT_ACTIONS: [string, string][] = [
  ['fs_read', 'Read a file'],
  ['fs_write', 'Saved a file'],
  ['fs_list', 'Listed a folder'],
  ['fs_search', 'Searched for files'],
  ['fs_mkdir', 'Made a folder'],
  ['fs_move', 'Moved a file'],
  ['fs_delete', 'Moved a file to Trash'],
  ['shell_run', 'Ran a program'],
  ['web_search', 'Searched the web'],
  ['web_fetch', 'Fetched a page'],
  ['browser_open', 'Opened a website'],
  ['browser_read', 'Read a website'],
  ['browser_click', 'Clicked on a website'],
  ['browser_type', 'Typed on a website'],
  ['browser_select', 'Chose on a website'],
  ['browser_allow_site', 'Asked to use a website'],
  ['skill_propose', 'Saved a skill'],
  ['task_propose', 'Suggested a background task']
];

function describeShape(v: unknown): string {
  if (typeof v !== 'string') return englishValue(v);
  const match = /^<([a-zA-Z_]+):(\d+)>$/.exec(v);
  if (!match) return v;
  const [, kind, len] = match;
  const plain = kind === 'str' ? 'text'
    : kind === 'int' || kind === 'float' ? 'number'
    : kind === 'bool' ? 'yes/no'
    : kind === 'list' ? 'list'
    : kind;
  return `${plain} (${len} chars)`;
}

function formatArgShapes(args: unknown): string {
  if (!args || typeof args !== 'object') return args === undefined || args === null ? '—' : text(args);
  if (Array.isArray(args)) return args.length ? args.map(describeShape).join(', ') : '—';
  const entries = Object.entries(args as Data);
  if (!entries.length) return '—';
  return entries.map(([k, v]) => `${words(k)}: ${describeShape(v)}`).join(', ');
}

function decisionBadge(verdict: unknown, approval: unknown): { cls: string; label: string } {
  const v = String(verdict ?? '');
  const a = typeof approval === 'string' ? approval : '';
  if (v === 'allow') return { cls: 'pill ok', label: 'your rules allow it' };
  if (v === 'deny') return { cls: 'pill bad', label: 'blocked' };
  if (v === 'ask') {
    if (a === 'allow') return { cls: 'pill violet', label: 'you allowed once' };
    if (a === 'session') return { cls: 'pill violet', label: 'you allowed for this conversation' };
    if (a === 'deny') return { cls: 'pill bad', label: 'you said no' };
    return { cls: 'pill warn', label: a ? `asked you (${a})` : 'asked you' };
  }
  const extra = a ? ` · ${a}` : '';
  return { cls: 'pill', label: (v || '—') + extra };
}

function formatSurface(surface: unknown): string {
  const s = String(surface ?? '');
  if (!s) return '—';
  if (s === 'web') return 'cockpit';
  if (s === 'cli') return 'terminal';
  if (s === 'telegram') return 'Telegram';
  if (s === 'job' || s === 'schedule') return 'scheduled job';
  return s;
}

function formatDuration(ms: unknown): string {
  if (typeof ms !== 'number' || !Number.isFinite(ms)) return '—';
  if (ms >= 1000) return `${(ms / 1000).toFixed(1)} s`;
  return `${Math.round(ms)} ms`;
}

export function AuditTable({
  records
}: {
  records: Data[];
}) {
  const safeRecords = Array.isArray(records) ? records : [];
  return <div class="table-wrap">
    <table class="audit-table">
      <thead>
        <tr>
          {['Time', 'What', 'Details kept', 'Decision', 'Result', 'Took', 'Where'].map(c => <th key={c}>
            {c}
          </th>)}
        </tr>
      </thead>
      <tbody>
        {safeRecords.map((r, i) => {
          const dec = decisionBadge(r.verdict, r.approval);
          const blocked = r.verdict === 'deny' || r.approval === 'deny';
          const resultText = r.ok === true ? 'done'
            : r.ok === false ? (blocked ? "didn't run" : 'error')
            : '—';
          const place = formatSurface(r.surface);
          const sessionText = typeof r.session_id === 'string' && r.session_id ? r.session_id : '';
          return <tr key={i}>
            <td>
              {typeof r.ts === 'number' ? <time title={new Date(r.ts * 1000).toLocaleString()}>
                {new Date(r.ts * 1000).toLocaleTimeString('en-GB', { hour12: false })}
              </time> : text(r.ts)}
            </td>
            <td class="plain-text">{r.tool ? toolName(String(r.tool)) : '—'}</td>
            <td class="plain-text">{formatArgShapes(r.args)}</td>
            <td><span class={dec.cls}>{dec.label}</span></td>
            <td class="plain-text">
              {resultText}
              {r.error ? <span class="muted"> · {text(r.error)}</span> : null}
            </td>
            <td>{formatDuration(r.duration_ms)}</td>
            <td class="plain-text">
              {place}
              {sessionText && <> · <span class="muted">{sessionText}</span></>}
            </td>
          </tr>;
        })}
      </tbody>
    </table>
  </div>;
}

const count = (n: number) => (Number.isFinite(n) ? n : 0).toLocaleString('en-US');
export const money = (v: number | null) => v === null ? 'unknown' : '$' + (v < 1 ? v.toFixed(4) : v.toFixed(2));

export function UsagePanel({
  budget
}: {
  budget?: LifecycleState['budget'];
}) {
  const [data, setData] = useState<UsageSummary | null>(null);
  const [days, setDays] = useState(30);
  const [error, setError] = useState('');
  useEffect(() => {
    let active = true;
    setError('');
    api.usage(days).then(r => {
      if (active) setData(r);
    }).catch(fail(e => active && setError(e)));
    return () => { active = false; };
  }, [days]);

  const safeModels = Array.isArray(data?.models) ? data.models : [];
  const budgetPct = budget && budget.budget_usd > 0
    ? Math.max(0, Math.min(100, Math.round((Number(budget.spend_usd || 0) / budget.budget_usd) * 100)))
    : 0;

  return <article class="card pad stack self-start usage" aria-label="Model usage">
    <div class="row between">
      <h3>Spending</h3>
      <div class="row">
        <label class="sr" for="usage-period">Period</label>
        <select
          id="usage-period"
          class="compact-select"
          value={String(days)}
          onChange={e => setDays(Number(e.currentTarget.value))}
        >
          {[1, 7, 30, 90].map(d => <option key={d} value={String(d)}>
            {d === 1 ? 'Today' : `Last ${d} days`}
          </option>)}
        </select>
      </div>
    </div>

    {budget && (budget.budget_usd > 0 ? <div class="stack">
      <span class="faint">This month, against the budget</span>
      <div class="row">
        <strong>
          {!budget.complete && 'About '}${Number(budget.spend_usd || 0).toFixed(2)} of $
          {Number(budget.budget_usd).toFixed(2)}
        </strong>
      </div>
      <div
        class={budget.warn || budget.reached ? 'meter warn' : 'meter'}
        role="img"
        aria-label={`$${Number(budget.spend_usd || 0).toFixed(2)} of $${Number(budget.budget_usd).toFixed(2)} budget`}
      >
        <span style={{ width: `${budgetPct}%` }} />
      </div>
    </div> : <div>
      <span class="faint">This month</span>
      <div>
        <strong>
          {!budget.complete && 'About '}${Number(budget.spend_usd || 0).toFixed(2)} spent · no monthly cap set
        </strong>
      </div>
    </div>)}

    {error && <div role="alert" class="errorline">
      <Icon name="alert" />
      <span>{error}</span>
    </div>}

    {!data && !error && <p class="muted">Loading spending…</p>}
    {data && !data.total?.calls && <div class="empty">
      <strong>No model calls recorded in this period.</strong>
    </div>}

    {data && data.total?.calls > 0 && <>
      <p class="muted">
        <strong>{money(data.total.cost_usd)}</strong> estimated · {count(data.total.calls)} calls ·{' '}
        {count(data.total.input + data.total.cached)} tokens in ({count(data.total.cached)} cached) ·{' '}
        {count(data.total.output)} out
        {data.total.reasoning ? ` (${count(data.total.reasoning)} of it hidden reasoning)` : ''}
      </p>
      {!data.total.cost_complete && <p class="hint">
        Some models have no price set, so this total is incomplete; set prices in Atlas's settings file.
      </p>}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              {['Model', 'Calls', 'Sent', 'Reused', 'Back', 'Thinking', 'Cost'].map(c => <th key={c}>
                {c}
              </th>)}
            </tr>
          </thead>
          <tbody>
            {safeModels.map((m, idx) => <tr key={idx}>
              <td>
                {m.model}
                {m.local && <> <span class="pill">(local)</span></>}
              </td>
              <td>{count(m.calls)}</td>
              <td>{count(m.input)}</td>
              <td>{count(m.cached)}</td>
              <td>{count(m.output)}</td>
              <td>{m.reasoning ? count(m.reasoning) : '—'}</td>
              <td>{m.priced ? money(m.cost_usd) : <span class="pill warn">no price set</span>}</td>
            </tr>)}
          </tbody>
        </table>
      </div>
    </>}

    <p class="hint">
      Counted in tokens (about ¾ of a word each). “Reused” is text the model provider kept from earlier;
      “Thinking” is the model's hidden working. Token counts only. Atlas never records what was said.
    </p>
  </article>;
}

export function Audit({
  budget
}: {
  budget?: LifecycleState['budget'];
}) {
  const [records, setRecords] = useState<Data[]>([]);
  const [tool, setTool] = useState('');
  const [verdict, setVerdict] = useState('');
  const [filters, setFilters] = useState<Record<string, string>>({});
  const [before, setBefore] = useState('');
  const [error, setError] = useState('');
  const [pending, setPending] = useState(false);
  const [more, setMore] = useState(false);

  useEffect(() => {
    let active = true;
    setPending(true);
    api.audit({
      ...filters,
      limit: '50',
      ...(before ? { before } : {})
    }).then(r => {
      if (active) {
        const next = Array.isArray(r?.records) ? r.records : [];
        setRecords(old => before ? [...old, ...next] : next);
        setMore(next.length === 50);
      }
    }).catch(fail(setError)).finally(() => {
      if (active) setPending(false);
    });
    return () => { active = false; };
  }, [filters, before]);

  const safeRecords = Array.isArray(records) ? records : [];
  const knownActionSet = new Set(AUDIT_ACTIONS.map(([k]) => k));
  const extraActions = Array.from(new Set(
    safeRecords.map(r => (typeof r.tool === 'string' ? r.tool : '')).filter(t => t && !knownActionSet.has(t))
  ));

  const applyFilter = (nextTool: string, nextVerdict: string) => {
    setTool(nextTool);
    setVerdict(nextVerdict);
    setRecords([]);
    setBefore('');
    setError('');
    setFilters({
      ...(nextTool ? { tool: nextTool } : {}),
      ...(nextVerdict ? { verdict: nextVerdict } : {})
    });
  };

  return <div class="split">
    <article class="card pad stack">
      <div class="row between">
        <h3>What Atlas did</h3>
        <div class="row">
          <label class="sr" for="f-action">Action</label>
          <select
            id="f-action"
            class="compact-select"
            value={tool}
            onChange={e => applyFilter(e.currentTarget.value, verdict)}
          >
            <option value="">Every action</option>
            {AUDIT_ACTIONS.map(([key, label]) => <option key={key} value={key}>{label}</option>)}
            {extraActions.map(key => <option key={key} value={key}>{toolName(key)}</option>)}
          </select>
          <label class="sr" for="f-result">How it was decided</label>
          <select
            id="f-result"
            class="compact-select"
            value={verdict}
            onChange={e => applyFilter(tool, e.currentTarget.value)}
          >
            <option value="">Any decision</option>
            <option value="allow">Ran without asking</option>
            <option value="ask">Asked you</option>
            <option value="deny">Blocked</option>
          </select>
        </div>
      </div>

      <p class="hint">
        <Icon name="lock" class="inline-ic" /> The log keeps the kind of each detail (for example “a file path”),
        never the details themselves or what came back. Raw arguments and tool output are excluded. Atlas never
        records what was said.
      </p>

      {error && <div role="alert" class="errorline">
        <Icon name="alert" />
        <span>{error}</span>
      </div>}

      {safeRecords.length > 0 && <AuditTable records={safeRecords} />}
      {!safeRecords.length && !pending && <div class="empty">
        <span class="tile"><Icon name="pulse" /></span>
        <strong>Nothing yet.</strong>
        <span>Everything Atlas does will be listed here.</span>
      </div>}

      <div class="row end">
        <button
          type="button"
          class="btn small"
          disabled={pending || !more}
          onClick={() => setBefore(String(safeRecords.at(-1)?.ts || ''))}
        >
          {pending ? 'Loading…' : 'Older'}
        </button>
      </div>
    </article>

    <UsagePanel budget={budget} />
  </div>;
}

/* ============================================================================
   Settings and browser sites
   ============================================================================ */

function RuleList({ items }: { items: unknown }) {
  const list = Array.isArray(items) ? items : [];
  if (!list.length) return <span>None</span>;
  return <ul class="rule-list">
    {list.map((item, i) => <li key={i}><code>{text(item)}</code></li>)}
  </ul>;
}

function describeMode(mode: unknown): string {
  if (mode === 'readonly') return 'Read-only: looks only, changes nothing';
  if (mode === 'full-auto') return 'Runs most actions without asking';
  if (mode === 'normal') return 'Normal: asks before it changes files, runs programs or acts on websites';
  if (typeof mode === 'string' && mode) return mode;
  return 'Normal: asks before it changes files, runs programs or acts on websites';
}

function describeSecretSource(source: unknown): string {
  if (source === 'keychain') return "from your Mac's keychain (the key itself is never shown)";
  if (source === 'env') return 'from an environment setting';
  if (source === 'unset') return 'not set';
  return text(source);
}

function secretLabel(name: string): string {
  const labels: Record<string, string> = {
    web_token: 'Cockpit sign-in code',
    telegram_bot_token: 'Telegram bot key',
    openai_api_key: 'OpenAI key',
    anthropic_api_key: 'Anthropic key',
    gemini_api_key: 'Gemini key'
  };
  return labels[name] || capital(words(name));
}

function surfaceLabel(name: string): string {
  if (name === 'web') return 'This cockpit';
  if (name === 'cli') return 'Terminal';
  if (name === 'telegram') return 'Telegram';
  return capital(words(name));
}

type FieldTestRow = {
  total: number;
  pass: number;
  fail: number;
  skip: number;
  error?: number;
  pass_rate?: number;
  p50_ms?: number;
  p95_ms?: number;
};

function isFieldTestRow(v: unknown): v is FieldTestRow {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
  const r = v as Record<string, unknown>;
  return typeof r.total === 'number' && typeof r.pass === 'number'
    && typeof r.fail === 'number' && typeof r.skip === 'number';
}

function FieldTestResults({
  summary
}: {
  summary: { summary: Data; no_results: boolean } | undefined;
}) {
  if (!summary) return <p class="muted">Loading field-test results…</p>;
  if (summary.no_results) {
    return <div class="empty">
      <span class="tile"><Icon name="pulse" /></span>
      <strong>No field-test results yet</strong>
    </div>;
  }
  const entries = summary.summary && typeof summary.summary === 'object'
    ? Object.entries(summary.summary)
    : [];
  const structured = entries.length > 0 && entries.every(([, v]) => isFieldTestRow(v));
  if (!structured) {
    return <pre class="code">{text(summary.summary)}</pre>;
  }
  return <div class="table-wrap">
    <table>
      <thead>
        <tr>
          {['Machine · test pack', 'Passed', 'Failed', 'Skipped', 'Typical', 'Slowest'].map(c => <th key={c}>
            {c}
          </th>)}
        </tr>
      </thead>
      <tbody>
        {entries.map(([key, raw]) => {
          const row = raw as FieldTestRow;
          const pct = typeof row.pass_rate === 'number'
            ? Math.round(row.pass_rate * 100)
            : row.total > 0 ? Math.round((row.pass / row.total) * 100) : 0;
          const failed = row.fail + (typeof row.error === 'number' ? row.error : 0);
          return <tr key={key}>
            <td>{key.replace('/', ' · ')}</td>
            <td>{row.pass} ({pct}%)</td>
            <td>{failed}</td>
            <td>{row.skip}</td>
            <td>{formatDuration(row.p50_ms)}</td>
            <td>{formatDuration(row.p95_ms)}</td>
          </tr>;
        })}
      </tbody>
    </table>
  </div>;
}

export function SettingsBody({
  policy,
  summary,
  budget,
  browserCard
}: {
  policy: Data;
  summary: {
    summary: Data;
    no_results: boolean;
  } | undefined;
  budget?: LifecycleState['budget'];
  browserCard?: ComponentChildren;
}) {
  const safePolicy = policy && typeof policy === 'object' ? policy : {};
  const configFile = typeof safePolicy.config_file === 'string' && safePolicy.config_file
    ? safePolicy.config_file
    : '~/.config/atlas/config.toml';
  const secrets = safePolicy.secrets && typeof safePolicy.secrets === 'object'
    ? Object.entries(safePolicy.secrets as Data)
    : [];
  const surfacesObj = safePolicy.surfaces && typeof safePolicy.surfaces === 'object'
    ? (safePolicy.surfaces as Data)
    : null;
  const allowMutations = Array.isArray(surfacesObj?.allow_mutations) ? surfacesObj.allow_mutations.map(String) : [];
  const allowSecurity = Array.isArray(surfacesObj?.allow_security) ? surfacesObj.allow_security.map(String) : [];
  const surfaceNames = surfacesObj
    ? Array.from(new Set(['web', 'cli', 'telegram', ...allowMutations, ...allowSecurity]))
    : [];
  const hasBrowserPolicy = 'allow_browser' in safePolicy || 'browser_allowlist' in safePolicy;

  return <div class="stack">
    <p class="muted">
      These are the rules Atlas enforces, read from <code>{configFile}</code>. Change them there; only
      browser sites can be removed here.
    </p>

    <div class="grid2">
      <article class="card pad stack">
        <h3>Safety</h3>
        <dl class="kv">
          <dt>How Atlas asks</dt>
          <dd class="plain-text">{describeMode(safePolicy.mode)}</dd>

          <dt>Folders it may work in</dt>
          <dd><RuleList items={safePolicy.allowed_roots} /></dd>

          <dt>Never touches</dt>
          <dd><RuleList items={safePolicy.deny_paths} /></dd>

          <dt>Atlas's protected files</dt>
          <dd>
            <RuleList items={safePolicy.protected_paths} />
            {Array.isArray(safePolicy.protected_paths) && safePolicy.protected_paths.length > 0 && (
              <span class="hint"> Tools can read them but never change them.</span>
            )}
          </dd>

          <dt>Programs it may run</dt>
          <dd><RuleList items={safePolicy.shell_allowlist} /></dd>

          <dt>Mac apps and tools it may use</dt>
          <dd><RuleList items={safePolicy.app_allowlist} /></dd>

          <dt>Security scanning tools</dt>
          <dd>{safePolicy.security_enabled === true ? 'On' : 'Off'}</dd>
        </dl>
      </article>

      <article class="card pad stack">
        <h3>Where Atlas can be reached</h3>
        {surfaceNames.length > 0 ? <dl class="kv">
          {surfaceNames.map(s => {
            const canMutate = allowMutations.includes(s);
            const canSec = allowSecurity.includes(s);
            return <Fragment key={s}>
              <dt>{surfaceLabel(s)}</dt>
              <dd>
                {canMutate ? 'Can approve changes' : 'Read-only approvals'} ·{' '}
                {canSec ? "can run security tools when they're on" : "can't run security tools"}
              </dd>
            </Fragment>;
          })}
        </dl> : <p class="hint">Surface permissions are read from your settings file.</p>}
      </article>

      {browserCard ?? (hasBrowserPolicy && <article class="card pad stack">
        <h3>Browser</h3>
        <dl class="kv">
          <dt>Web and browser tools</dt>
          <dd>{safePolicy.allow_browser === false ? 'Off' : 'On'}</dd>
          <dt>Sites web fetching may reach</dt>
          <dd><RuleList items={safePolicy.browser_allowlist} /></dd>
        </dl>
      </article>)}

      <article class="card pad stack">
        <h3>Keys and models</h3>
        <dl class="kv">
          {safePolicy.model !== undefined && <>
            <dt>Main model</dt>
            <dd>
              {text(safePolicy.model)}
              {safePolicy.provider === 'ollama'
                ? ' · on this computer'
                : safePolicy.provider ? ` (${text(safePolicy.provider)})` : ''}
            </dd>
          </>}
          {secrets.map(([k, v]) => <Fragment key={k}>
            <dt>{secretLabel(k)}</dt>
            <dd class="plain-text">{describeSecretSource(v)}</dd>
          </Fragment>)}
          {budget && <>
            <dt>Monthly budget</dt>
            <dd>
              {budget.budget_usd > 0
                ? `$${Number(budget.budget_usd).toFixed(2)} (it warns you as spending gets close)`
                : 'No monthly cap set'}
            </dd>
          </>}
        </dl>
        <details>
          <summary>Technical details</summary>
          <dl class="kv">
            {safePolicy.mode !== undefined && <>
              <dt>Policy mode</dt><dd><code>{text(safePolicy.mode)}</code></dd>
            </>}
            {safePolicy.provider !== undefined && <>
              <dt>Provider</dt><dd><code>{text(safePolicy.provider)}</code></dd>
            </>}
            {safePolicy.platform !== undefined && <>
              <dt>Platform</dt><dd><code>{text(safePolicy.platform)}</code></dd>
            </>}
            {safePolicy.version !== undefined && <>
              <dt>Atlas version</dt><dd><code>{text(safePolicy.version)}</code></dd>
            </>}
            <dt>Settings file</dt><dd><code>{configFile}</code></dd>
          </dl>
        </details>
      </article>

      <article class="card pad stack">
        <h3>Field tests</h3>
        <p class="hint">Results of the last test run on each test machine.</p>
        <FieldTestResults summary={summary} />
      </article>
    </div>
  </div>;
}

export function Settings({
  policy,
  budget
}: {
  policy: Data;
  budget?: LifecycleState['budget'];
}) {
  const [summary, setSummary] = useState<{
    summary: Data;
    no_results: boolean;
  }>();
  const [error, setError] = useState('');
  useEffect(() => {
    api.fieldtest().then(setSummary).catch(fail(setError));
  }, []);
  return <div class="stack">
    {error && <div role="alert" class="errorline">
      <Icon name="alert" />
      <span>{error}</span>
    </div>}
    <SettingsBody
      policy={policy}
      summary={summary}
      budget={budget}
      browserCard={<BrowserSites policy={policy} />}
    />
  </div>;
}

// The sites you allowed Atlas to use in its own browser, and at which level (P4e).
export function BrowserSites({ policy }: { policy?: Data }) {
  const [sites, setSites] = useState<BrowserSite[] | null>(null);
  const [confirm, setConfirm] = useState('');
  const [removing, setRemoving] = useState('');
  const [error, setError] = useState('');
  const load = () => api.browserSites()
    .then(r => setSites(Array.isArray(r?.sites) ? r.sites : []))
    .catch(fail(setError));

  useEffect(() => {
    void load();
  }, []);

  const safeSites = Array.isArray(sites) ? sites : [];

  return <article class="card pad stack">
    <h3>Browser</h3>
    {policy && <dl class="kv">
      <dt>Web and browser tools</dt>
      <dd>{policy.allow_browser === false ? 'Off' : 'On'}</dd>
      <dt>Sites web fetching may reach</dt>
      <dd><RuleList items={policy.browser_allowlist} /></dd>
    </dl>}
    <p class="hint">
      Sites Atlas's browser may use. “Read” only looks; “Read and act” can also click and type, and still asks
      you each time. Each site includes its subdomains (except <code>localhost</code> and bare addresses).
    </p>
    {error && <div role="alert" class="errorline">
      <Icon name="alert" />
      <span>{error}</span>
    </div>}
    {sites === null ? <p class="muted">Loading sites…</p>
      : safeSites.length === 0 ? <p class="hint">
        None yet. Atlas asks you before its browser uses a new one.
      </p>
      : <div class="list">
        {safeSites.map(s => <div key={s.site} class="item site-item">
          <code class="plain-text">{s.site}</code>
          <span class="sr"> · </span>
          <span class="pill">{s.level === 'act' ? 'Read and act' : 'Read'}</span>
          {confirm === s.site ? <div
            class="row ml-auto"
            role="group"
            aria-label={'Confirm removing ' + s.site}
          >
            <button
              type="button"
              class="btn small"
              disabled={removing === s.site}
              onClick={() => setConfirm('')}
            >
              Cancel
            </button>
            <button
              type="button"
              class="btn small danger"
              disabled={removing === s.site}
              onClick={async () => {
                setRemoving(s.site);
                setError('');
                try {
                  await api.removeSite(s.site);
                  setConfirm('');
                  await load();
                } catch (e) {
                  fail(setError)(e);
                } finally {
                  setRemoving('');
                }
              }}
            >
              {removing === s.site ? 'Removing…' : `Remove ${s.site}`}
            </button>
          </div> : <button
            type="button"
            class="btn small ml-auto"
            aria-label={'Remove ' + s.site}
            onClick={() => { setConfirm(s.site); setError(''); }}
          >
            Remove
          </button>}
        </div>)}
      </div>}
  </article>;
}
