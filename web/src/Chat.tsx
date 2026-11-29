import type { ComponentChildren } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';
import type { Approval, Message, ToolEvent } from './types';
import { Permissions, SandboxState, safetyReview, summaryLabel } from './ToolReview';
import { Inputs, toolName, words, toolError, englishValue } from './ToolLanguage';
import { Markdown } from './Markdown';
// A tool's output is the user's data: show it exactly as returned, never reworded.
function outputText(value: string) {
  return value;
}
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
    {message.role === 'assistant' && <span class="message-avatar" aria-hidden="true">A</span>}
    <div class="message-content">
      <b>{message.role === 'user' ? 'You' : message.role === 'assistant' ? 'Atlas' : message.role}</b>
      <Markdown text={message.text} />
      {message.tool_calls?.map(t => <div key={t.id}><ToolChip tool={{
        call_id: t.id,
        tool: t.tool,
        args: t.args,
        output: results.find(m => m.call_id === t.id)?.text
      }} />{afterTool(t.id)}</div>)}
    </div>
  </article>;
}
// A call's inputs in a line. Browser element references (e13) mean nothing to you, so they're
// left out; a site's level is said in words.
function chipArgs(t: ToolEvent) {
  const browser = t.tool.startsWith('browser_');
  return Object.entries(t.args).filter(([key]) => !(browser && key === 'ref'))
    .map(([key, v]) => t.tool === 'browser_allow_site' && key === 'level'
      ? (v === 'act' ? 'Read and act' : 'Read') : words(key) + ': ' + englishValue(v))
    .join(' · ').slice(0, 90);
}
export function ToolChip({
  tool: t
}: {
  tool: ToolEvent;
}) {
  const proposal = t.tool === 'tool_propose';
  // You stopped it, or the policy didn't allow it: say so, rather than calling it an error.
  const stopped = t.ok === false && (t.output || '').startsWith('STOPPED');
  const refused = t.ok === false && /^(DENIED|Tool not approved)/.test(t.output || '');
  return <details class="tool">
    <summary>
      <code>
        {toolName(t.tool)}
      </code> · <span>
        {proposal ? words(String(t.args.name || '')) : chipArgs(t)}
      </span> <span class={'badge ' + (t.ok === undefined || stopped ? 'ask' : t.ok ? 'allow' : 'deny')}>
        {t.ok === undefined ? t.output === undefined ? 'Running' : 'Recorded'
          : t.ok ? 'Complete' : stopped ? 'Stopped' : refused ? 'Not allowed' : 'Error'}
      </span> {t.duration_ms !== undefined && `${t.duration_ms} ms`}
    </summary>
    {proposal ? <p>Review the permissions and code in the approval.</p>
      : <><h4>Arguments</h4><Inputs args={t.args} /></>}
    {t.output !== undefined && <>
      <h4>Output</h4>
      <pre>
        {outputText(t.output)}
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
      setError(toolError(e instanceof Error ? e.message : 'Could not record decision. Try again.'));
    } finally {
      setBusy(false);
    }
  }
  const percent = expires && expires > created
    ? Math.max(0, Math.min(100, (expires - now) / (expires - created) * 100))
    : 100;
  const operation = a.kind === 'tool_operation';
  const browserAction = a.kind === 'browser_action';
  const browserSite = a.kind === 'browser_site';
  const toolCard = operation || a.kind === 'tool_propose' || a.kind === 'learned_call';
  const proposing = a.kind === 'tool_propose';
  const riskClass = a.risk === 'deny' ? 'deny' : a.risk === 'safe' ? 'allow' : 'ask';
  return <article
    ref={ref}
    tabIndex={0}
    class={'approval ' + (resolved ? 'resolved ' : '') + 'risk-' + riskClass}
    aria-label={'Approval for ' + (toolCard ? toolName(a.tool) : a.tool || 'proposal')}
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
    <div class="approval-heading">
      <div>
        {!resolved && <p class="approval-kicker">◷ NEEDS YOUR OK</p>}
        {a.task_title && <p class="approval-task">From background task: {a.task_title}</p>}
        <h3>{browserAction ? browserTitle(a) : browserSite ? 'Atlas wants to use a website'
          : operation ? `Your ${a.display_name} tool wants to ${a.operation}` : toolCard ? proposing
          ? 'Add a new tool: ' + words(String(a.args?.name || a.display_name || ''))
          : 'Use your ' + words((a.tool || '').replace(/^learned_/, '')) + ' tool'
          : approvalTitle(a)}</h3>
      </div>
      {!resolved && remaining !== null && <ApprovalCountdown
        remaining={remaining}
        percent={percent}
      />}
    </div>
    {browserAction ? <BrowserActionBody approval={a} /> : browserSite ? <>
      <pre class="wrapped plain-text">{a.preview}</pre>
    </> : operation ? <>
      <p>{a.operation === 'list a folder' ? 'Folder' : a.operation === 'run a program' ? 'Program'
        : ['read a file', 'write a file'].includes(a.operation || '') ? 'File' : 'Address'}: {a.target}
        {a.in_workspace ? ' (in your workspace)' : ''}</p>
      {(a.operation === 'write a file' || a.operation === 'send data') && <>
        <h4>{a.operation === 'send data' ? 'What it would send' : 'What it would write'}</h4>
        <pre class="wrapped">{a.content}</pre>
        {a.content_truncated && <p>Only the first 2,000 characters are shown.</p>}
      </>}
    </> : toolCard ? <>
      {!proposing && <><h4>Arguments</h4><Inputs args={a.args} descriptions={a.input_descriptions} /></>}
      <Permissions manifest={a.manifest} />
      {proposing ? <>
        <p>{safetyReview}</p>
        <h4>Code</h4><pre class="tool-code" tabIndex={0}>{a.code}</pre>
      </> : <>
        <SandboxState sandbox={a.os_sandbox} />
        <p>Tools Atlas wrote ask every time.</p>
      </>}
      <h4>{summaryLabel}</h4><p class="plain-text">{a.description}</p>
    </> : <>
    {a.reason && <p><strong>Why Atlas is asking:</strong> {a.reason}</p>}
    {a.question && <p>{a.question}</p>}
    <div class="approval-impact"><strong>What could change:</strong> {approvalImpact(a)}</div>
    {a.preview && <section class="approval-preview">
      <h4>Review the proposed change</h4>
      <pre class="wrapped">{a.preview}</pre>
    </section>}
    </>}
    {a.tainted && <p class="warning">Part of this came from a file or tool result, not from you</p>}
    <details class="approval-details">
      <summary>Show technical details</summary>
      <p>Action: {toolName(a.tool)}</p>
      <p class="internal-name">Internal name: {a.tool || 'proposal'}</p>
      <p>Approval: {toolCard ? 'asks every time' : a.grantable
        ? 'can be allowed for this conversation' : 'asks every time'}</p>
      {!proposing && !operation && <><h4>Inputs</h4>
        <Inputs args={a.args} descriptions={a.input_descriptions} /></>}
      {!toolCard && <ApprovalUrls approval={a} />}
    </details>
    {error && <p
      role="alert"
      class="error"
    >
      {error}
    </p>}
    {resolved
      ? <p class="decision">Decision: {decisionLabel(resolved)}</p>
      : remaining === 0
        ? <p>Expired. Reload approvals to check its status.</p>
        : <div class="approval-actions">
      <small>{remaining !== null
        ? `Answer within ${formatRemaining(remaining)}`
        : 'Atlas is paused until you decide'}</small>
      <button
        class="danger"
        disabled={busy}
        onClick={() => choose('deny')}
      >{proposing ? "Don't save" : "Don't allow"}</button>
      {!toolCard && !queue && a.grantable && <button
        disabled={busy}
        onClick={() => choose('session')}
      >Allow for this conversation</button>}
      <button
        class="primary"
        disabled={busy}
        onClick={() => choose('allow')}
      >
        {proposing ? 'Save this tool' : toolCard ? 'Allow this time' : queue ? 'Allow' : 'Allow this time'}
      </button>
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
    aria-label={`${formatRemaining(remaining)} remaining`}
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
    {shortRemaining(remaining)}</span>;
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
// The page, the element outlined in a screenshot, and what would be typed or chosen. Element
// names, the address and typed text are the page's and your data: shown exactly as they are.
function BrowserActionBody({ approval: a }: { approval: Approval }) {
  const label = a.operation === 'type into' ? 'Where it will type'
    : a.operation === 'choose in' ? 'Where it will choose' : 'What it will click';
  return <>
    {a.screenshot && <img
      class="browser-shot"
      src={'/api/browser/shots/' + encodeURIComponent(a.screenshot)}
      alt={'The page in Atlas\'s browser, with ' + (a.target || 'the element') + ' outlined'}
    />}
    <p><strong>{label}:</strong> {a.target}</p>
    {a.operation === 'type into' && <><h4>What it will type</h4><pre class="wrapped">{a.content}</pre></>}
    {a.operation === 'choose in' && <p><strong>Option:</strong> {a.content}</p>}
    <p><strong>Page:</strong> <span class="plain-text">{a.browser_url}</span></p>
    {a.always_ask && <p class="warning">{a.always_ask}</p>}
    <p class="muted">Atlas asks before every action in its browser.</p>
  </>;
}
function browserTitle(a: Approval) {
  const verb = a.operation === 'type into' ? 'type' : a.operation === 'choose in' ? 'choose an option' : 'click';
  return `Atlas wants to ${verb} on ${(a.display_name || '').replace(/^Use /, '') || 'a website'}`;
}
function decisionLabel(value: string) {
  if (value === 'session') {
    return 'Allowed for this conversation';
  }
  return value === 'allow' ? 'Allowed this time' : 'Not allowed';
}
function friendlyTool(tool?: string) {
  const labels: Record<string, string> = {
    fs_write: 'Save a file',
    fs_read: 'Read a file',
    fs_list: 'List files',
    shell_run: 'Run a command',
    browser_open: 'Open a website',
    browser_read: 'Read a website',
    browser_click: 'Click on a website',
    browser_type: 'Type on a website',
    browser_select: 'Choose on a website',
    browser_screenshot: 'Save a picture of a website',
    browser_allow_site: 'Let Atlas use a website',
    web_fetch: 'Contact a website',
    web_search: 'Search DuckDuckGo',
    skill_propose: 'Save a routine',
    skill_forget: 'Forget a routine',
    memory_apply: 'Update what Atlas remembers',
    privacy_settings_open: 'Open privacy settings',
    screen_capture: 'Take a screenshot',
    peekaboo_screenshot: 'Take a screenshot'
  };
  return labels[tool || ''] || (tool ? tool.replaceAll('_', ' ') : 'Review a proposal');
}
function approvalTitle(a: Approval) {
  const args = a.args || {};
  const path = typeof args.path === 'string' ? args.path.split(/[\\/]/).filter(Boolean).at(-1) : '';
  const url = Object.values(a.url_parts || {})[0];
  if (a.tool === 'fs_write') return `Atlas wants to save ${path || 'a file'}.`;
  if (a.tool === 'shell_run') return 'Atlas wants to run a command.';
  if (a.tool === 'web_search') {
    // Say which engine: a search here doesn't go through the site you may have named.
    return `Atlas wants to search DuckDuckGo for "${String(args.query ?? '')}".`;
  }
  if (a.tool?.startsWith('browser_') || a.tool?.startsWith('web_')) {
    return `Atlas wants to contact ${url?.host || 'a website'}.`;
  }
  if (a.tool === 'skill_propose') return 'Atlas is ready to save this routine.';
  if (a.tool === 'memory_apply') return 'Atlas wants to update what it remembers.';
  return `Atlas needs your approval to ${friendlyTool(a.tool).toLowerCase()}.`;
}
function approvalImpact(a: Approval) {
  if (a.preview) return 'The proposed change is shown below. Nothing has been applied yet.';
  if (a.tool === 'fs_write') return 'This may create a new file or change an existing one.';
  if (a.tool === 'shell_run') return 'This command can make changes on your computer.';
  if (a.tool === 'web_search') return 'The search words are sent to DuckDuckGo.';
  if (a.tool?.startsWith('browser_') || a.tool?.startsWith('web_')) {
    return 'Information may be sent to the website shown above.';
  }
  if (a.tool === 'skill_propose') return 'This creates a reusable routine. Normal permissions will still apply.';
  if (a.tool === 'memory_apply') return 'This changes information Atlas can use in future conversations.';
  if (a.tool === 'privacy_settings_open') {
    const sections: Record<string, string> = {accessibility: 'Accessibility', automation: 'Automation',
      screen_recording: 'Screen Recording', full_disk_access: 'Full Disk Access'};
    const section = sections[String(a.args?.section || '')];
    return 'System Settings opens at Privacy & Security' + (section ? ' → ' + section : '')
      + '. Nothing changes unless you switch something on or off yourself.';
  }
  if (a.tool === 'screen_capture' || a.tool === 'peekaboo_screenshot') {
    return 'Atlas saves a picture of your screen. On a Mac it also reads the text on it, which is sent to the '
      + 'AI model, so close anything private first.';
  }
  return 'Atlas will continue with this action only if you allow it.';
}
function shortRemaining(seconds: number) {
  if (seconds >= 3600) return `${Math.ceil(seconds / 3600)}h`;
  if (seconds >= 60) return `${Math.ceil(seconds / 60)}m`;
  return `${seconds}s`;
}
function formatRemaining(seconds: number) {
  if (seconds >= 3600) {
    const hours = Math.ceil(seconds / 3600);
    return `${hours} hour${hours === 1 ? '' : 's'}`;
  }
  if (seconds >= 60) return `${Math.ceil(seconds / 60)} minute${seconds > 60 ? 's' : ''}`;
  return `${seconds} second${seconds === 1 ? '' : 's'}`;
}
