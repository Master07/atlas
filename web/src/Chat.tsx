import { Fragment, type ComponentChildren } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';
import { Icon, type IconName } from './Icons';
import type { Approval, Data, Message, ToolEvent } from './types';
import { Permissions, SandboxState, safetyReview, summaryLabel } from './ToolReview';
import { Inputs, capital, toolName, words, toolError, englishValue } from './ToolLanguage';
import { Markdown } from './Markdown';
import { api } from './api';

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
  const safeResults = Array.isArray(results) ? results : [];
  const toolCalls = Array.isArray(message.tool_calls) ? message.tool_calls : [];
  const isUser = message.role === 'user';
  const roleName = isUser ? 'You' : message.role === 'assistant' ? 'Atlas' : message.role;
  return <>
    {(message.text || toolCalls.length === 0) && <article
      class={isUser ? 'msg me message user' : 'msg message ' + (message.role || 'assistant')}>
      <span class={isUser ? 'avatar me' : 'avatar'} aria-hidden="true">{isUser ? 'Y' : 'A'}</span>
      <div class="bubble">
        <span class="sr">{roleName}</span>
        <Markdown text={message.text || ''} />
      </div>
    </article>}
    {toolCalls.map(t => <div key={t.id} class="tool-call">
      <ToolChip tool={{
        call_id: t.id,
        tool: t.tool,
        args: t.args || {},
        output: safeResults.find(m => m.call_id === t.id)?.text
      }} />
      {afterTool(t.id)}
    </div>)}
  </>;
}

// A call's inputs in a line. Browser element references (e13) mean nothing to you, so they're
// left out; a site's level is said in words.
function chipArgEntries(t: ToolEvent): [string, string][] {
  const browser = (t.tool || '').startsWith('browser_');
  return Object.entries(t.args || {})
    .filter(([key]) => !(browser && key === 'ref'))
    .map(([key, v]) => [
      capital(words(key)),
      t.tool === 'browser_allow_site' && key === 'level'
        ? (v === 'act' ? 'Read and act' : 'Read')
        : englishValue(v)
    ]);
}

function chipSummary(t: ToolEvent): string {
  if (t.tool === 'tool_propose') {
    return words(String(t.args?.name || ''));
  }
  const browser = (t.tool || '').startsWith('browser_');
  return Object.entries(t.args || {})
    .filter(([key]) => !(browser && key === 'ref'))
    .map(([key, v]) => t.tool === 'browser_allow_site' && key === 'level'
      ? (v === 'act' ? 'Read and act' : 'Read')
      : words(key) + ': ' + englishValue(v))
    .join(' · ')
    .slice(0, 90);
}

function formatTechCall(tool?: string, args?: Data): string {
  const safeName = tool || 'tool';
  const entries = Object.entries(args || {});
  if (!entries.length) return `${safeName}()`;
  const parts = entries.map(([k, v]) => `${k}=${JSON.stringify(v)}`);
  return `${safeName}(${parts.join(', ')})`;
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
  const running = t.ok === undefined && t.output === undefined;
  const done = t.ok === true || (t.ok === undefined && t.output !== undefined);
  const statusLabel = running ? 'running'
    : done ? 'done'
    : stopped ? 'stopped'
    : refused ? 'not allowed'
    : 'error';
  const statusIcon: IconName = running ? 'refresh'
    : done ? 'check'
    : stopped ? 'stop'
    : refused ? 'x'
    : 'alert';
  const statusTone = running ? 'info'
    : done ? 'ok'
    : refused ? 'bad'
    : 'warn';
  const detail = chipSummary(t);
  const argRows = proposal ? [] : chipArgEntries(t);

  return <details class="step tool">
    <summary>
      <Icon name={statusIcon} class={`step-ic ${statusTone}`} />
      <strong>{toolName(t.tool)}</strong>
      {detail && <span class="muted">{detail}</span>}
      <span class="when">
        {t.duration_ms !== undefined && `${t.duration_ms} ms · `}
        <span class="step-status">{statusLabel}</span>
      </span>
    </summary>
    {proposal ? <p class="muted">Review what it may touch and its code in the approval below.</p>
      : argRows.length > 0 && <div class="step-inputs">
        {argRows.map(([k, v]) => <p key={k} class="plain-text">{k}: {v}</p>)}
      </div>}
    {t.output !== undefined && <>
      <h4>What came back</h4>
      <pre class="code">{outputText(t.output)}</pre>
      {t.truncated && <p class="hint">Some output truncated.</p>}
    </>}
    <details class="step-tech">
      <summary>Technical details</summary>
      <pre class="code tool-code">{formatTechCall(t.tool, t.args)}</pre>
    </details>
  </details>;
}

function toEpochMs(value: unknown): number {
  if (typeof value === 'number') {
    return value * 1000;
  }
  return typeof value === 'string' ? Date.parse(value) || 0 : 0;
}

/** Every argument value, exactly as sent. Labels are Atlas's words; values are not. */
export function VerbatimArgs({ args }: { args?: Data }) {
  const entries = Object.entries(args || {});
  if (!entries.length) return null;
  return <div class="verbatim-args">{entries.map(([key, value]) => <div key={key}>
    <small>{capital(words(String(key)))}</small>
    <pre class="plain-text verbatim-value" data-arg={key}>{exactArg(value)}</pre>
  </div>)}</div>;
}

function exactArg(value: unknown): string {
  if (typeof value === 'string') return value;
  if (value == null) return '';
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function addedMemoryLines(preview: string | undefined): string[] {
  if (!preview) return [];
  const lines: string[] = [];
  for (const raw of preview.split('\n')) {
    if (!raw.startsWith('+') || raw.startsWith('+++')) continue;
    const text = raw.slice(1).replace(/^\s*[-*•]\s*/, '').trim();
    if (!text || text.startsWith('#')) continue;
    if (!lines.includes(text)) lines.push(text);
  }
  return lines;
}

function askingBecause(reason: string): string {
  if (reason === 'requires confirmation') return 'Atlas asks before it does this.';
  if (reason === 'folder policy requires confirmation') return 'The folder rules say to ask first.';
  return reason;
}

export function ApprovalCard({
  approval: a,
  decide,
  queue = false,
  queueKind,
  sessionTitle,
  decision,
  autoFocus = true
}: {
  approval: Approval;
  decide: (id: string, d: string, lines?: string[]) => Promise<unknown>;
  queue?: boolean;
  queueKind?: 'conv' | 'task' | 'jobs' | 'memory';
  sessionTitle?: string;
  decision?: string;
  autoFocus?: boolean;
}) {
  const ref = useRef<HTMLElement>(null);
  const [onPhone, setOnPhone] = useState(false);
  useEffect(() => {
    void api.phoneStatus().then(s => setOnPhone(s.caller === 'phone')).catch(() => {});
  }, []);
  const [now, setNow] = useState(Date.now());
  const [chosen, setChosen] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const expires = toEpochMs(a.expires_at ?? a.expires);
  const remaining = expires ? Math.max(0, Math.ceil((expires - now) / 1000)) : null;
  const resolved = decision || chosen;
  const expired = !resolved && remaining === 0;
  const settled = Boolean(resolved || expired);

  useEffect(() => {
    if (resolved) {
      return;
    }
    if (autoFocus) {
      ref.current?.focus();
    }
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [a.id, resolved, autoFocus]);

  async function neverSuggest() {
    if (busy || resolved || remaining === 0 || ticked.length === 0) return;
    setBusy(true);
    setError('');
    try {
      await decide(a.id, 'never', ticked);
      setChosen('never');
    } catch (e) {
      setError(toolError(e instanceof Error ? e.message : 'Could not record decision. Try again.'));
    } finally {
      setBusy(false);
    }
  }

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

  const operation = a.kind === 'tool_operation';
  const browserAction = a.kind === 'browser_action';
  const browserSite = a.kind === 'browser_site';
  const proposing = a.kind === 'tool_propose';
  const learnedCall = a.kind === 'learned_call';
  const toolCard = operation || proposing || learnedCall;
  const isMemory = queueKind === 'memory' || a.kind === 'memory_proposal' || a.tool === 'memory_apply';
  const isJob = !isMemory && (queueKind === 'jobs' || a.surface === 'schedule');
  const isSkillPropose = !toolCard && !isMemory && !isJob && a.tool === 'skill_propose';
  const canGrant = !toolCard && !browserAction && !browserSite && !isMemory && !isJob && !queue
    && a.tool !== 'skill_propose'
    && !a.task_id && Boolean(a.grantable);
  const risky = !settled && (
    a.risk === 'deny' || Boolean(a.tainted) || browserAction
    || a.tool === 'shell_run' || a.tool === 'web_fetch' || a.tool === 'fs_delete'
    || a.tool === 'screen_capture' || a.tool === 'peekaboo_screenshot'
  );
  const headingId = `ask-${a.id}-h`;
  const origin = cardOrigin(a, isMemory, isJob, sessionTitle);
  const urlEntries = Object.entries(a.url_parts || {});
  const codeLines = typeof a.code === 'string' && a.code ? a.code.split('\n').length : 0;
  const siteLevel = a.args?.level === 'act'
    ? 'Read and act: open pages, and click, type and choose (with your OK each time)'
    : 'Read: only look at pages';
  const memoryLines = isMemory ? addedMemoryLines(a.preview) : [];
  const [ticked, setTicked] = useState<string[]>(memoryLines);
  const jobFacts = isJob ? buildJobFacts(a) : [];
  const plainFactRows = !browserAction && !browserSite && !toolCard && !isMemory && !isJob
    ? buildPlainFacts(a, urlEntries.length > 0)
    : [];

  return <article
    ref={ref}
    tabIndex={0}
    class={`ask approval${risky ? ' risky' : ''}${resolved ? ' done resolved' : expired ? ' done' : ''}`}
    aria-labelledby={headingId}
    data-tool={a.tool || ''}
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
    <header>
      <span class={expired ? 'tile bad' : risky ? 'tile warn' : 'tile'}>
        <Icon name={expired ? 'clock' : cardIcon(a, isMemory, isJob)} />
      </span>
      <div>
        <span class={settled ? 'eyebrow' : 'eyebrow approval-kicker'}>
          {expired ? 'Ran out of time' : cardEyebrow(a, isMemory, isJob)}
        </span>
        <h3 id={headingId}>{cardTitle(a, isMemory, isJob)}</h3>
        {origin && <span class="faint">{origin}</span>}
      </div>
      {!resolved && remaining !== null && remaining > 0 && <span
        class="pill warn countdown"
        aria-label={`${formatRemaining(remaining)} remaining`}
      >
        Answer within {clockRemaining(remaining)}
      </span>}
    </header>

    <p class="muted">
      {expired ? 'Nobody answered in time, so Atlas did not allow this.' : cardLead(a, isMemory, isJob)}
    </p>

    {a.tainted && <div class="outside warning">
      <Icon name="alert" />
      <div><strong>Check this. </strong>Part of this came from a file or tool result, not from you.</div>
    </div>}

    {browserAction ? <BrowserActionBody approval={a} />
      : browserSite ? <>
        {(a.args?.site || a.args?.level) && <div class="facts">
          {a.args?.site && <div>
            <small>Site</small>
            <strong class="plain-text">{String(a.args.site)} (and its subdomains)</strong>
          </div>}
          {a.args?.level && <div>
            <small>It asks for</small>
            <strong>{siteLevel}</strong>
          </div>}
        </div>}
        {a.preview && <pre class="code wrapped plain-text">{a.preview}</pre>}
        <p class="hint">You can remove it any time in Settings.</p>
      </>
      : operation ? <>
        <div class="facts">
          <div>
            <small>{operationTargetLabel(a.operation)}</small>
            <strong class="plain-text">{a.target}</strong>
          </div>
          {a.in_workspace && <div>
            <small>Where</small>
            <strong>in your workspace</strong>
          </div>}
        </div>
        {(a.operation === 'write a file' || a.operation === 'send data') && <>
          <h4>{a.operation === 'send data' ? 'Exactly what it would send' : 'Exactly what it would write'}</h4>
          <pre class="code wrapped">{a.content}</pre>
          {a.content_truncated && <p class="hint">Only the first 2,000 characters are shown.</p>}
        </>}
      </>
      : proposing ? <>
        <Permissions manifest={a.manifest} />
        <div class="outside">
          <Icon name="info" />
          <div>{safetyReview}</div>
        </div>
        <h4>Code{codeLines > 0 ? ` (${codeLines} lines)` : ''}</h4>
        <pre class="code tool-code" tabIndex={0}>{a.code}</pre>
        <h4>{summaryLabel}</h4>
        <p class="plain-text">{a.description}</p>
      </>
      : learnedCall ? <>
        <h4>Arguments</h4>
        <Inputs args={a.args} descriptions={a.input_descriptions} />
        <Permissions manifest={a.manifest} />
        <SandboxState sandbox={a.os_sandbox} />
        <p class="hint">Tools Atlas wrote ask every time.</p>
        <h4>{summaryLabel}</h4>
        <p class="plain-text">{a.description}</p>
      </>
      : isMemory ? <>
        {a.preview && <pre class="diff">{a.preview}</pre>}
        {!settled && memoryLines.length > 0 && <fieldset class="stack">
          <legend>Tick the lines Atlas should never suggest</legend>
          {memoryLines.map(line => <label key={line} class="row">
            <input
              type="checkbox"
              checked={ticked.includes(line)}
              onChange={() => setTicked(old => old.includes(line) ? old.filter(item => item !== line) : [...old, line])}
            />
            <span class="plain-text">{line}</span>
          </label>)}
        </fieldset>}
      </>
      : isJob ? <>
        {typeof a.question === 'string' && a.question !== '' && (
          <p class="plain-text approval-question">{a.question}</p>
        )}
        {jobFacts.length > 0 && <div class="facts">
          {jobFacts.map(([label, val]) => <div key={label}>
            <small>{label}</small>
            <strong class="plain-text">{val}</strong>
          </div>)}
        </div>}
        {a.reason && <p class="hint">
          Why Atlas is asking: <span class="plain-text">{askingBecause(String(a.reason))}</span>
        </p>}
        {a.preview && <section class="approval-preview stack">
          <h4>Details</h4>
          <pre class="code wrapped">{a.preview}</pre>
        </section>}
      </>
      : <>
        {plainFactRows.length > 0 && <div class="facts">
          {plainFactRows.map(([label, val]) => <div key={label}>
            <small>{label}</small>
            <strong class="plain-text">{val}</strong>
          </div>)}
        </div>}
        {urlEntries.length > 0 && <ApprovalUrls approval={a} />}
        {a.question && <p class="plain-text approval-question">{a.question}</p>}
        <VerbatimArgs args={a.args} />
        {a.reason && <p class="hint">Why Atlas is asking: <span class="plain-text">{askingBecause(a.reason)}</span></p>}
        {a.preview && <section class="approval-preview stack">
          <h4>{previewHeading(a, isSkillPropose)}</h4>
          <pre class="code wrapped">{a.preview}</pre>
        </section>}
      </>}

    <details class="approval-details">
      <summary>Technical details</summary>
      <dl class="kv">
        <dt>Action</dt><dd>{toolName(a.tool)}</dd>
        <dt>Internal name</dt><dd><code class="internal-name">{a.tool || 'proposal'}</code></dd>
        <dt>Approval</dt><dd>{canGrant ? 'can be allowed for this conversation' : 'asks every time'}</dd>
      </dl>
      {!proposing && !operation && !isJob && <>
        <h4>Inputs</h4>
        <Inputs args={a.args} descriptions={a.input_descriptions} />
      </>}
      {isJob && a.args && Object.keys(a.args).length > 0 && <>
        <h4>Detail kinds</h4>
        <Inputs args={a.args} />
      </>}
    </details>

    {error && <div role="alert" class="errorline">
      <Icon name="alert" />
      <span>{error}</span>
    </div>}

    {proposing && onPhone && <p class="hint review-on-computer">Review on your computer</p>}

    {resolved ? <div class="choices">
      <span class={`pill ${resolved === 'deny' ? 'bad' : 'ok'}`}>
        Decision: {decisionLabel(resolved)}
      </span>
    </div> : expired ? <p class="hint">
      Expired. Reload approvals to check its status.
    </p> : <div class="choices">
      <span class="hint">
        {isMemory
          ? ''
          : canGrant
            ? '“For this conversation” allows this exact action again here, nothing wider.'
            : 'Asks every time: no “for this conversation” option for this kind.'}
      </span>
      <button
        type="button"
        class="btn small"
        disabled={busy}
        onClick={() => void choose('deny')}
      >{proposing || isMemory ? "Don't save" : "Don't allow"}</button>
      {browserSite && a.args?.level === 'act' && !onPhone && <button
        type="button"
        class="btn small"
        disabled={busy}
        onClick={() => void choose('allow_read')}
      >Allow reading only</button>}
      {isMemory && !onPhone && memoryLines.length > 0 && <button
        type="button"
        class="btn small"
        disabled={busy || ticked.length === 0}
        onClick={() => void neverSuggest()}
      >Never suggest this</button>}
      {canGrant && <button
        type="button"
        class="btn small"
        disabled={busy || (proposing && onPhone)}
        onClick={() => void choose('session')}
      >Allow for this conversation</button>}
      <button
        type="button"
        class="btn small primary"
        disabled={busy || (proposing && onPhone)}
        onClick={() => void choose('allow')}
      >{allowButtonLabel(proposing, toolCard, isMemory, isSkillPropose)}</button>
    </div>}
  </article>;
}

function ApprovalUrls({
  approval: a
}: {
  approval: Approval;
}) {
  const entries = Object.entries(a.url_parts || {});
  if (!entries.length) return null;
  const markQuery = Boolean(a.tainted && a.query_has_tainted_text !== false);
  return <div class="stack">
    {entries.map(([key, url]) => {
      const query = Array.isArray(url?.query) ? url.query : [];
      return <div key={key} class="table-wrap">
        {entries.length > 1 && <h4>{capital(words(key))}</h4>}
        <table class="urlparts">
          <tbody>
            <tr><td>Kind</td><td><code>{url?.scheme ?? ''}</code></td></tr>
            <tr>
              <td>Site</td>
              <td><code>
                {url?.host ?? ''}{url?.port !== null && url?.port !== undefined ? ':' + url.port : ''}
              </code></td>
            </tr>
            <tr><td>Path</td><td><code>{url?.path ?? ''}</code></td></tr>
            {query.map(([k, v], i) => <tr key={i}>
              <td>?{k}</td>
              <td>{markQuery ? <mark><code>{v}</code></mark> : <code>{v}</code>}</td>
            </tr>)}
          </tbody>
        </table>
        {markQuery && query.length > 0 && <p class="hint">
          Highlighted: the values after “?” may contain text from a page or file Atlas read.
        </p>}
      </div>;
    })}
  </div>;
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
    <div class="facts">
      <div>
        <small>{label}<span class="sr">: </span></small>
        <strong class="plain-text">{a.target}</strong>
      </div>
      <div>
        <small>Page<span class="sr">: </span></small>
        <strong class="plain-text">{a.browser_url}</strong>
      </div>
      {a.operation === 'choose in' && <div>
        <small>Option<span class="sr">: </span></small>
        <strong class="plain-text">{a.content}</strong>
      </div>}
    </div>
    {a.operation === 'type into' && <>
      <h4>What it will type</h4>
      <pre class="code wrapped">{a.content}</pre>
    </>}
    {a.always_ask && <div class="outside warning">
      <Icon name="alert" />
      <div>{a.always_ask}</div>
    </div>}
    <p class="hint">Atlas asks before every action in its browser.</p>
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
  return value === 'allow' ? 'Allowed once' : 'Not allowed';
}

function allowButtonLabel(
  proposing: boolean,
  toolCard: boolean,
  isMemory: boolean,
  isSkillPropose: boolean
): string {
  if (proposing) return 'Save this tool';
  if (isMemory) return 'Save change';
  if (isSkillPropose) return 'Save skill';
  return 'Allow once';
}

function operationTargetLabel(op?: string): string {
  if (op === 'list a folder') return 'Folder';
  if (op === 'run a program') return 'Program';
  if (op === 'read a file' || op === 'write a file') return 'File';
  return 'Address';
}

function cardIcon(a: Approval, isMemory: boolean, isJob: boolean): IconName {
  if (isMemory) return 'book';
  if (isJob) return 'clock';
  if (a.kind === 'browser_action') return 'pointer';
  if (a.kind === 'browser_site') return 'globe';
  if (a.kind === 'tool_propose') return 'code';
  if (a.kind === 'learned_call' || a.kind === 'tool_operation') return 'wrench';
  const tool = a.tool || '';
  if (tool === 'shell_run') return 'term';
  if (tool === 'web_fetch') return 'link';
  if (tool === 'web_search' || tool.startsWith('browser_')) return 'globe';
  if (tool === 'skill_propose' || tool === 'skill_forget') return 'skill';
  if (tool === 'privacy_settings_open') return 'lock';
  if (tool === 'screen_capture' || tool === 'peekaboo_screenshot') return 'panel';
  if (tool === 'fs_list' || tool === 'fs_mkdir' || tool === 'fs_search') return 'folder';
  if (tool.startsWith('fs_')) return 'file';
  if (tool.includes('reminder') || tool.includes('notify')) return 'bell';
  return 'shield';
}

function cardEyebrow(a: Approval, isMemory: boolean, isJob: boolean): string {
  if (isMemory) return 'Change memory';
  if (isJob) return 'Scheduled job';
  if (a.kind === 'browser_action') return 'Act on a website';
  if (a.kind === 'browser_site') return 'New website';
  if (a.kind === 'tool_propose') return 'Make a new tool';
  if (a.kind === 'learned_call') return 'Use a tool Atlas wrote';
  if (a.kind === 'tool_operation') return `A tool Atlas wrote wants to ${a.operation || 'act'}`;
  if (a.tool === 'skill_propose') return 'Save a skill';
  return friendlyTool(a.tool);
}

function cardOrigin(
  a: Approval,
  isMemory: boolean,
  isJob: boolean,
  sessionTitle?: string
): string {
  if (a.task_title) return `From background task: ${a.task_title}`;
  if (a.task_id) return 'From background task';
  if (isJob) {
    const created = typeof a.created === 'string' ? formatIsoShort(a.created) : '';
    return created ? `A scheduled job, ${created}` : 'A scheduled job';
  }
  if (isMemory) return 'Memory update suggestion';
  if (sessionTitle) return `Conversation: ${sessionTitle}`;
  return '';
}

function formatIsoShort(iso: string): string {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return '';
  return new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
}

function friendlyTool(tool?: string) {
  const labels: Record<string, string> = {
    fs_write: 'Save a file',
    fs_read: 'Read a file',
    fs_list: 'List files',
    shell_run: 'Run a program',
    browser_open: 'Open a website',
    browser_read: 'Read a website',
    browser_click: 'Click on a website',
    browser_type: 'Type on a website',
    browser_select: 'Choose on a website',
    browser_screenshot: 'Save a picture of a website',
    browser_allow_site: 'Let Atlas use a website',
    web_fetch: 'Fetch a web address',
    web_search: 'Search DuckDuckGo',
    skill_propose: 'Save a skill',
    skill_forget: 'Forget a skill',
    memory_apply: 'Change memory',
    privacy_settings_open: 'Open privacy settings',
    screen_capture: 'Take a screenshot',
    peekaboo_screenshot: 'Take a screenshot'
  };
  return labels[tool || ''] || (tool ? capital(words(tool)) : 'Review a proposal');
}

function cardTitle(a: Approval, isMemory: boolean, isJob: boolean): string {
  if (a.kind === 'browser_action') return browserTitle(a);
  if (a.kind === 'browser_site') return 'Atlas wants to use a website';
  if (a.kind === 'tool_operation') return `Your ${a.display_name || 'learned'} tool wants to ${a.operation}`;
  if (a.kind === 'tool_propose') return 'Add a new tool: ' + words(String(a.args?.name || a.display_name || ''));
  if (a.kind === 'learned_call') return 'Use your ' + words((a.tool || '').replace(/^learned_/, '')) + ' tool';
  if (isMemory) return 'Update what Atlas remembers?';
  if (isJob) {
    const who = typeof a.job_name === 'string' && a.job_name ? a.job_name : 'A scheduled job';
    return a.tool ? `${who} is asking: ${friendlyTool(a.tool)}` : `${who} needs your OK.`;
  }
  return approvalTitle(a);
}

function approvalTitle(a: Approval) {
  const args = a.args || {};
  const path = typeof args.path === 'string' ? args.path.split(/[\\/]/).filter(Boolean).at(-1) : '';
  const url = Object.values(a.url_parts || {})[0];
  if (a.tool === 'fs_write') return `Atlas wants to save ${path || 'a file'}.`;
  if (a.tool === 'shell_run') return 'Atlas wants to run a program.';
  if (a.tool === 'web_search') {
    // Say which engine: a search here doesn't go through the site you may have named.
    return `Atlas wants to search DuckDuckGo for "${String(args.query ?? '')}".`;
  }
  if (a.tool?.startsWith('browser_') || a.tool?.startsWith('web_')) {
    return `Atlas wants to contact ${url?.host || 'a website'}.`;
  }
  if (a.tool === 'skill_propose') {
    const skillName = typeof args.name === 'string' && args.name ? ` “${args.name}”` : '';
    return `Save the skill${skillName}?`;
  }
  if (a.tool === 'memory_apply') return 'Atlas wants to update what it remembers.';
  return `Atlas needs your OK to ${friendlyTool(a.tool).toLowerCase()}.`;
}

function cardLead(a: Approval, isMemory: boolean, isJob: boolean): string {
  if (a.kind === 'browser_action') {
    return "Atlas's browser will carry out the action shown below on this page.";
  }
  if (a.kind === 'browser_site') {
    return 'Atlas wants to add this site so its browser can open it.';
  }
  if (a.kind === 'tool_propose') {
    return "Saving it doesn't turn it on. It stays off until you read it under Skills and tools and turn it on.";
  }
  if (a.kind === 'learned_call') {
    return 'The tool is on. Atlas asks before each use.';
  }
  if (a.kind === 'tool_operation') {
    return 'The tool is running and asks to carry out this step. Nothing else changes.';
  }
  if (isMemory) {
    return 'Atlas reads its memory at the start of every conversation.';
  }
  if (isJob) {
    return "Jobs run with nobody watching, so Atlas keeps only the kind of each detail here, not the details. "
      + "If you're not sure what it's for, don't allow it.";
  }
  if (a.tool === 'web_search') return 'The search words are sent to DuckDuckGo.';
  if (a.tool === 'web_fetch') {
    return a.tainted && a.query_has_tainted_text !== false
      ? 'Atlas wants to load this address. Read it piece by piece: the highlighted values may hold text from '
        + 'something Atlas read, and would be sent to that site.'
      : 'Atlas wants to load this address. Read it piece by piece before allowing it.';
  }
  if (a.tool === 'fs_write') {
    return 'Atlas wants to save this file. Check the path and text below before allowing it.';
  }
  if (a.tool === 'shell_run') return 'Programs can change files and reach the internet, so Atlas asks every time.';
  if (a.tool === 'skill_propose') {
    return 'This is exactly what Atlas would save and follow next time. Normal permissions still apply.';
  }
  if (a.tool === 'privacy_settings_open') {
    const sections: Record<string, string> = {
      accessibility: 'Accessibility',
      automation: 'Automation',
      screen_recording: 'Screen Recording',
      full_disk_access: 'Full Disk Access'
    };
    const section = sections[String(a.args?.section || '')];
    return 'System Settings opens at Privacy & Security' + (section ? ' → ' + section : '')
      + '. Nothing changes unless you switch something on or off yourself.';
  }
  if (a.tool === 'screen_capture' || a.tool === 'peekaboo_screenshot') {
    return 'Atlas saves a picture of your screen. On a Mac it also reads the text on it, which is sent to the '
      + 'AI model, so close anything private first.';
  }
  if (a.preview) return 'The proposed change is shown below. Nothing has been applied yet.';
  return 'Atlas will carry on with this action only if you allow it.';
}

function previewHeading(a: Approval, isSkillPropose: boolean): string {
  if (a.tool === 'fs_write') return 'Everything it will write';
  if (isSkillPropose) return 'The whole skill';
  return 'Review the proposed change';
}

function buildJobFacts(a: Approval): [string, string][] {
  const rows: [string, string][] = [];
  if (a.tool) {
    rows.push(['Action', friendlyTool(a.tool)]);
  }
  const argEntries = Object.entries(a.args || {});
  if (argEntries.length > 0) {
    const summary = argEntries.map(([k, v]) => `${words(k)}: ${describeJobShape(v)}`).join(' · ');
    rows.push(['Details', summary]);
  }
  return rows;
}

function describeJobShape(v: unknown): string {
  if (typeof v !== 'string') return englishValue(v);
  const match = /^<([a-zA-Z_]+):(\d+)>$/.exec(v);
  if (!match) return v;
  const [, kind, len] = match;
  const plainKind = kind === 'str' ? 'text' : kind === 'int' || kind === 'float' ? 'number'
    : kind === 'bool' ? 'yes/no' : kind === 'list' ? 'list' : kind;
  return `${plainKind} (${len} chars)`;
}

function buildPlainFacts(a: Approval, hasUrls: boolean): [string, string][] {
  const args = a.args || {};
  const rows: [string, string][] = [];
  if (a.tool === 'fs_write') {
    if (typeof args.path === 'string' && args.path) rows.push(['Where', args.path]);
    if (typeof args.content === 'string') {
      const lines = args.content.split('\n').length;
      const wordCount = args.content.split(/\s+/).filter(Boolean).length;
      rows.push(['Size', `${lines} ${lines === 1 ? 'line' : 'lines'} · ${wordCount} words`]);
    }
    return rows;
  }
  if (a.tool === 'shell_run') {
    if (typeof args.command === 'string' && args.command) rows.push(['Command', args.command]);
    if (typeof args.cwd === 'string' && args.cwd) rows.push(['Folder', args.cwd]);
    return rows;
  }
  if (a.tool === 'web_search') {
    if (typeof args.query === 'string' && args.query) rows.push(['Search words', args.query]);
    rows.push(['Engine', 'DuckDuckGo']);
    return rows;
  }
  for (const [k, v] of Object.entries(args)) {
    if (hasUrls && k === 'url') continue;
    if (a.preview && (k === 'content' || k === 'body' || k === 'preview')) continue;
    if (rows.length >= 4) break;
    rows.push([capital(words(k)), englishValue(v)]);
  }
  return rows;
}

function clockRemaining(seconds: number): string {
  if (seconds >= 3600) {
    const h = Math.floor(seconds / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    const s = seconds % 60;
    return `${h}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  }
  if (seconds >= 60) {
    const m = Math.floor(seconds / 60);
    const s = seconds % 60;
    return `${m}:${String(s).padStart(2, '0')}`;
  }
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
