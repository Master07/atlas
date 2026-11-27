import type { ComponentChildren } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';
import type { Approval, Message, ToolEvent } from './types';
import { Markdown } from './Markdown';
const json = (v: unknown) => JSON.stringify(v, null, 2);
export function MessageView({
  message,
  results = [],
  afterTool = () => null
}: {
  message: Message;
  results?: Message[];
  afterTool?: (callId: string) => ComponentChildren;
}) {
  return <article class={'message ' + message.role}>
    <b>
      {message.role === 'user' ? 'You' : message.role === 'assistant' ? 'Atlas' : message.role}
    </b>
    <Markdown text={message.text} />
    {message.tool_calls?.map(t => <div key={t.id}><ToolChip tool={{
      call_id: t.id,
      tool: t.tool,
      args: t.args,
      output: results.find(m => m.call_id === t.id)?.text
    }} />{afterTool(t.id)}</div>)}
  </article>;
}
export function ToolChip({
  tool: t
}: {
  tool: ToolEvent;
}) {
  return <details class="tool">
    <summary>
      <code>
        {t.tool}
      </code> · <span>
        {json(t.args)?.slice(0, 90)}
      </span> <span class={'badge ' + (t.ok === undefined ? 'ask' : t.ok ? 'allow' : 'deny')}>
        {t.ok === undefined ? t.output === undefined ? 'Running' : 'Recorded' : t.ok ? 'Complete' : 'Error'}
      </span> {t.duration_ms !== undefined && `${t.duration_ms} ms`}
    </summary>
    <h4>Arguments</h4>
    <pre>
      {json(t.args)}
    </pre>
    {t.output !== undefined && <>
      <h4>Output</h4>
      <pre>
        {t.output}
      </pre>
      {t.truncated && <p>output truncated</p>}
    </>}
  </details>;
}
export function ApprovalCard({
  approval: a,
  decide,
  queue = false,
  decision
}: {
  approval: Approval;
  decide: (id: string, d: string) => Promise<unknown>;
  queue?: boolean;
  decision?: string;
}) {
  const ref = useRef<HTMLElement>(null);
  const [now, setNow] = useState(Date.now());
  const [chosen, setChosen] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const seconds = (value: unknown) => {
    if (typeof value === 'number') {
      return value * 1000;
    }
    return typeof value === 'string' ? Date.parse(value) : 0;
  };
  const expires = seconds(a.expires_at);
  const created = seconds(a.created_at);
  const remaining = expires ? Math.max(0, Math.ceil((expires - now) / 1000)) : null;
  const resolved = decision || chosen;
  useEffect(() => {
    if (resolved) {
      return;
    }
    ref.current?.focus();
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [a.id, resolved]);
  async function choose(d: string) {
    if (busy || resolved || remaining === 0) {
      return;
    }
    setBusy(true);
    setError('');
    try {
      await decide(a.id, d);
      setChosen(d);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not record decision. Try again.');
    } finally {
      setBusy(false);
    }
  }
  const percent = expires && expires > created
    ? Math.max(0, Math.min(100, (expires - now) / (expires - created) * 100))
    : 100;
  const riskClass = a.risk === 'deny' ? 'deny' : a.risk === 'safe' ? 'allow' : 'ask';
  return <article
    ref={ref}
    tabIndex={0}
    class={'approval ' + (resolved ? 'resolved ' : '') + 'risk-' + riskClass}
    aria-label={'Approval for ' + (a.tool || 'proposal')}
    onKeyDown={e => {
      if (e.key === 'Escape') {
        e.preventDefault();
        void choose('deny');
      }
      if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        void choose('allow');
      }
    }}
  >
    <div class="row">
      <h3>
        {a.tool || 'Proposal'}
      </h3>
      <span class={'badge ' + (a.risk === 'deny' ? 'deny' : a.risk === 'safe' ? 'allow' : 'ask')}>
        {a.risk || 'Confirm'}
      </span>
      {remaining !== null && <ApprovalCountdown
        remaining={remaining}
        percent={percent}
      />}
    </div>
    <p>
      {a.reason}
    </p>
    <p>
      {a.question}
    </p>
    <h4>Full arguments</h4>
    <pre class="wrapped">
      {json(a.args ?? a)}
    </pre>
    {a.preview && <>
      <h4>Preview</h4>
      <pre class="wrapped">
        {a.preview}
      </pre>
    </>}
    {a.tainted && <p class="warning">Part of this came from a file or tool result, not from you</p>}
    <ApprovalUrls approval={a} />
    {error && <p
      role="alert"
      class="error"
    >
      {error}
    </p>}
    {resolved ? <p class="decision">Decision: {decisionLabel(resolved)}
    </p> : remaining === 0 ? <p>Expired. Reload approvals to check its status.</p> : <div class="row">
      <button
        class="primary"
        disabled={busy}
        onClick={() => choose('allow')}
      >
        {queue ? 'Allow' : 'Allow once'}
      </button>
      {!queue && a.grantable && <button
        disabled={busy}
        onClick={() => choose('session')}
      >Allow for this session</button>}
      <button
        class="danger"
        disabled={busy}
        onClick={() => choose('deny')}
      >Deny</button>
      <small>⌘/Ctrl+Enter · Esc</small>
    </div>}
  </article>;
}
function ApprovalCountdown({
  remaining,
  percent
}: {
  remaining: number;
  percent: number;
}) {
  return <span
    class="countdown"
    aria-label={`${remaining} seconds remaining`}
  >
    <svg
      viewBox="0 0 36 36"
      aria-hidden="true"
    >
      <circle
        cx="18"
        cy="18"
        r="15"
      />
      <circle
        class="remaining"
        cx="18"
        cy="18"
        r="15"
        pathLength="100"
        stroke-dasharray={`${percent} 100`}
      />
    </svg>
    {remaining}s</span>;
}
function ApprovalUrls({
  approval: a
}: {
  approval: Approval;
}) {
  return <>
    {Object.entries(a.url_parts || {}).map(([key, url]) => <section>
      <h4>
        {key}
      </h4>
      <dl>
        <dt>Scheme</dt>
        <dd>
          {url.scheme}
        </dd>
        <dt>Host</dt>
        <dd>
          {url.host}
          {url.port !== null ? ':' + url.port : ''}
        </dd>
        <dt>Path</dt>
        <dd>
          {url.path}
        </dd>
      </dl>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Query</th>
              <th>Value</th>
            </tr>
          </thead>
          <tbody>
            {url.query.map(([k, v]) => <tr>
              <td>
                {k}
              </td>
              <td>
                {a.tainted && a.query_has_tainted_text !== false ? <mark>
                  {v}
                </mark> : v}
              </td>
            </tr>)}
          </tbody>
        </table>
      </div>
    </section>)}
  </>;
}
function decisionLabel(value: string) {
  if (value === 'session') {
    return 'Allowed for this session';
  }
  return value === 'allow' ? 'Allowed once' : 'Denied';
}
