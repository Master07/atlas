import { useEffect, useState } from 'preact/hooks';
import { api } from './api';
import type { BrowserSite, Data, UsageSummary } from './types';
import { Markdown } from './Markdown';
const text = (v: unknown): string => typeof v === 'string' ? v : JSON.stringify(v, null, 2) ?? '—';
const fail = (set: (s: string) => void) => (e: unknown) => set(e instanceof Error ? e.message : String(e));
export function MemoryBody({
  memory: m
}: {
  memory: {
    text: string;
    size: number;
    proposal_pending: boolean;
  };
}) {
  return <>
    {m.proposal_pending && <p class="warning">A memory update needs approval.{' '}
      <a href="#approvals/memory">Approvals › Memory</a>
    </p>}
    <p class="muted">MEMORY.md · {m.size} bytes</p>
    {m.text ? <Markdown text={m.text} /> : <p>No memory yet.</p>}
  </>;
}
export function Memory() {
  const [data, setData] = useState<{
    text: string;
    size: number;
    proposal_pending: boolean;
  }>();
  const [error, setError] = useState('');
  useEffect(() => {
    api.memory().then(setData).catch(fail(setError));
  }, []);
  return error ? <p role="alert">
    {error}
  </p> : data ? <MemoryBody memory={data} /> : <p>Loading memory…</p>;
}
export function Schedules() {
  const [jobs, setJobs] = useState<Data[]>();
  const [error, setError] = useState('');
  useEffect(() => {
    api.jobs().then(r => setJobs(r.jobs)).catch(fail(setError));
  }, []);
  return <>
    {error && <p role="alert">
      {error}
    </p>}
    {jobs?.length === 0 && <p>No schedules configured.</p>}
    {jobs?.map(j => <article class="card">
      <div class="row">
        <h2>
          {text(j.name)}
        </h2>
        <span class="badge">
          {j.enabled ? 'Enabled' : 'Disabled'}
        </span>
      </div>
      <dl>
        {[
          ['Schedule', j.cron],
          ['Skill or instruction', j.skill || j.instruction],
          ['Inputs', j.inputs],
          ['Next run', j.next_fire_time],
          ['Last result', j.last_result]
        ].map(([k, v]) => <>
          <dt>
            {text(k)}
          </dt>
          <dd>
            {text(v)}
          </dd>
        </>)}
      </dl>
    </article>)}
  </>;
}
export function AuditTable({
  records
}: {
  records: Data[];
}) {
  return <div class="table-wrap">
    <table class="audit-table">
      <thead>
        <tr>
          {[
            'Time', 'Session', 'Surface', 'Tool', 'Verdict',
            'Approval', 'Result', 'Duration', 'Argument shapes'
          ].map(c => <th>
            {c}
          </th>)}
        </tr>
      </thead>
      <tbody>
        {records.map(r => <tr>
          <td>
            {typeof r.ts === 'number' ? <time title={new Date(r.ts * 1000).toLocaleString()}>
              {new Date(r.ts * 1000).toLocaleTimeString('en-GB', {
                hour12: false
              })}
            </time> : text(r.ts)}
          </td>
          <td>
            {text(r.session_id)}
          </td>
          <td>
            {text(r.surface)}
          </td>
          <td>
            {text(r.tool)}
          </td>
          <td>
            <span class={'badge ' + (['allow', 'ask', 'deny'].includes(String(r.verdict)) ? r.verdict : '')}>
              {text(r.verdict)}
            </span>
          </td>
          <td>
            {text(r.approval)}
          </td>
          <td>
            {r.ok === true ? 'ok' : r.ok === false ? 'error' : '—'} {text(r.error)}
          </td>
          <td>
            {text(r.duration_ms)} ms</td>
          <td>
            <pre>
              {text(r.args)}
            </pre>
          </td>
        </tr>)}
      </tbody>
    </table>
  </div>;
}
const count = (n: number) => n.toLocaleString('en-US');
export const money = (v: number | null) => v === null ? 'unknown' : '$' + (v < 1 ? v.toFixed(4) : v.toFixed(2));
export function UsagePanel() {
  const [data, setData] = useState<UsageSummary | null>(null);
  const [days, setDays] = useState(30);
  const [error, setError] = useState('');
  useEffect(() => {
    let active = true;
    setError('');
    api.usage(days).then(r => {
      if (active) {
        setData(r);
      }
    }).catch(fail(e => active && setError(e)));
    return () => {
      active = false;
    };
  }, [days]);
  return <section class="card usage" aria-label="Model usage">
    <div class="row">
      <h3>Model usage</h3>
      <label>Period <select
          value={String(days)}
          onChange={e => setDays(Number(e.currentTarget.value))}
        >
          {[1, 7, 30, 90].map(d => <option value={String(d)}>
            {d === 1 ? 'Today' : 'Last ' + d + ' days'}
          </option>)}
        </select>
      </label>
    </div>
    {error && <p role="alert">
      {error}
    </p>}
    {data && !data.total.calls && <p>No model calls recorded in this period.</p>}
    {data && data.total.calls > 0 && <>
      <p class="usage-total">
        <strong>{money(data.total.cost_usd)}</strong> estimated · {count(data.total.calls)} calls ·{' '}
        {count(data.total.input + data.total.cached)} tokens in ({count(data.total.cached)} cached) ·{' '}
        {count(data.total.output)} out
        {data.total.reasoning ? ' (' + count(data.total.reasoning) + ' of it hidden reasoning)' : ''}
      </p>
      {!data.total.cost_complete && <p class="muted">Some models have no price set, so this is incomplete.</p>}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              {['Model', 'Calls', 'Input', 'Cached input', 'Output', 'Estimated cost'].map(c => <th>
                {c}
              </th>)}
            </tr>
          </thead>
          <tbody>
            {data.models.map(m => <tr>
              <td>
                {m.model}{m.local ? ' (local)' : ''}
              </td>
              <td>
                {count(m.calls)}
              </td>
              <td>
                {count(m.input)}
              </td>
              <td>
                {count(m.cached)}
              </td>
              <td>
                {count(m.output)}
              </td>
              <td>
                {m.priced ? money(m.cost_usd) : 'no price set'}
              </td>
            </tr>)}
          </tbody>
        </table>
      </div>
    </>}
    <p class="muted">Token counts only. Atlas never records what was said.</p>
  </section>;
}
export function Audit() {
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
      ...(before ? {
        before
      } : {})
    }).then(r => {
      if (active) {
        setRecords(old => before ? [...old, ...r.records] : r.records);
        setMore(r.records.length === 50);
      }
    }).catch(fail(setError)).finally(() => {
      if (active) {
        setPending(false);
      }
    });
    return () => {
      active = false;
    };
  }, [filters, before]);
  return <>
    <UsagePanel />
    <form
      class="row"
      onSubmit={e => {
        e.preventDefault();
        setRecords([]);
        setBefore('');
        setError('');
        setFilters({
          ...(tool ? {
            tool
          } : {}),
          ...(verdict ? {
            verdict
          } : {})
        });
      }}
    >
      <label>Tool <input
          value={tool}
          onInput={e => setTool(e.currentTarget.value)}
        />
      </label>
      <label>Verdict <select
          value={verdict}
          onChange={e => setVerdict(e.currentTarget.value)}
        >
          <option value="">All</option>
          {['allow', 'ask', 'deny'].map(v => <option>
            {v}
          </option>)}
        </select>
      </label>
      <button>Apply filters</button>
    </form>
    {error && <p role="alert">
      {error}
    </p>}
    <p class="muted">Argument shapes only. Raw arguments and tool output are excluded.</p>
    <AuditTable records={records} />
    {!records.length && !pending && <p>No audit records.</p>}
    <button
      disabled={pending || !more}
      onClick={() => setBefore(String(records.at(-1)?.ts || ''))}
    >
      {pending ? 'Loading…' : 'Older'}
    </button>
  </>;
}
function SettingValue({
  value
}: {
  value: unknown;
}) {
  if (Array.isArray(value)) {
    return value.length ? <ul>
      {value.map(item => <li>
        <SettingValue value={item} />
      </li>)}
    </ul> : <span>None</span>;
  }
  if (value && typeof value === 'object') {
    return <dl>
      {Object.entries(value).map(([key, item]) => <>
        <dt>
          {key.replaceAll('_', ' ')}
        </dt>
        <dd>
          <SettingValue value={item} />
        </dd>
      </>)}
    </dl>;
  }
  return <span>
    {text(value)}
  </span>;
}
export function SettingsBody({
  policy,
  summary
}: {
  policy: Data;
  summary: {
    summary: Data;
    no_results: boolean;
  } | undefined;
}) {
  return <>
    <p class="muted">Effective configuration · read only</p>
    <p>Edit <code>
        {text(policy.config_file)}
      </code> to change these.</p>
    <dl class="card">
      {Object.entries(policy).filter(([k]) => k !== 'secrets' && k !== 'config_file').map(([k, v]) => <>
        <dt>
          {k.replaceAll('_', ' ')}
        </dt>
        <dd>
          <SettingValue value={v} />
        </dd>
      </>)}
    </dl>
    <section class="card">
      <h2>Secret sources</h2>
      {Object.entries((policy.secrets || {}) as Data).map(([k, v]) => <p>
        {k}: <code>
          {text(v)}
        </code>
      </p>)}
    </section>
    <section class="card">
      <h2>Field-test summary</h2>
      {summary ? summary.no_results ? <p>No field-test results yet</p> : <pre class="wrapped">
        {text(summary.summary)}
      </pre> : <p>Loading field-test results…</p>}
    </section>
  </>;
}
export function Settings({
  policy
}: {
  policy: Data;
}) {
  const [summary, setSummary] = useState<{
    summary: Data;
    no_results: boolean;
  }>();
  const [error, setError] = useState('');
  useEffect(() => {
    api.fieldtest().then(setSummary).catch(fail(setError));
  }, []);
  return <>
    {error && <p role="alert">
      {error}
    </p>}
    <SettingsBody
      policy={policy}
      summary={summary}
    />
    <BrowserSites />
  </>;
}
// The sites you allowed Atlas to use in its own browser, and at which level (P4e).
export function BrowserSites() {
  const [sites, setSites] = useState<BrowserSite[] | null>(null);
  const [error, setError] = useState('');
  const load = () => api.browserSites().then(r => setSites(r.sites)).catch(fail(setError));
  useEffect(() => {
    void load();
  }, []);
  return <section class="card">
    <h2>Sites Atlas can use in its browser</h2>
    <p class="muted">Atlas asks before it uses a new site. Read: it opens and reads pages. Read and act: it
      can also click, type and choose, with your OK each time.</p>
    {error && <p role="alert">{error}</p>}
    {sites === null ? <p>Loading sites…</p> : sites.length === 0 ? <p>None yet.</p>
      : <ul class="site-list">{sites.map(s => <li key={s.site}>
        <span class="plain-text">{s.site}</span> · {s.level === 'act' ? 'Read and act' : 'Read'}
        <button
          aria-label={'Remove ' + s.site}
          onClick={async () => {
            try {
              await api.removeSite(s.site);
              await load();
            } catch (e) {
              fail(setError)(e);
            }
          }}
        >Remove</button>
      </li>)}</ul>}
  </section>;
}
