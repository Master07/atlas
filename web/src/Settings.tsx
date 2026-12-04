import { Fragment, type ComponentChildren } from 'preact';
import { useState } from 'preact/hooks';
import { Icon } from './Icons';
import { capital, words } from './ToolLanguage';
import type { Data, LifecycleState } from './types';

const text = (v: unknown): string => typeof v === 'string' ? v : JSON.stringify(v, null, 2) ?? '—';

type GroupEntry = { path: string; display: string; label: string };
type Group = { title: string; count: number; entries: GroupEntry[] };

function groupsOf(policy: Data, key: string): Group[] {
  const groups = (policy.groups as Data | undefined)?.[key];
  if (!Array.isArray(groups)) return [];
  return groups.map(g => {
    const group = g as Data;
    const entries = Array.isArray(group.entries) ? (group.entries as Data[]).map(e => ({
      path: String(e.path ?? ''), display: String(e.display ?? e.path ?? ''), label: String(e.label ?? '')
    })) : [];
    return { title: String(group.title ?? ''), count: entries.length, entries };
  }).filter(g => g.entries.length > 0);
}

function fallbackGroups(policy: Data, key: string, title: string): Group[] {
  const fromServer = groupsOf(policy, key);
  if (fromServer.length) return fromServer;
  const raw = policy[key === 'allowed' ? 'allowed_roots' : key === 'denied' ? 'deny_paths' : 'protected_paths'];
  const items = Array.isArray(raw) ? raw.map(String) : [];
  return items.length ? [{ title, count: items.length,
    entries: items.map(p => ({ path: p, display: p, label: '' })) }] : [];
}

/** A path shown exactly, breaking only after a slash so no word is split.

Spaces, tabs and line breaks stay visible, so two paths that differ only
there do not look the same.
*/
export function PathText({ value }: { value: string }) {
  const parts = value.split('/');
  return <code class="path" style={{ whiteSpace: 'pre-wrap' }}>{parts.map((part, i) => <Fragment key={i}>
    {i > 0 && <>/<wbr /></>}{part}
  </Fragment>)}</code>;
}

function countWord(title: string, count: number): string {
  const one = /\bfiles\b/i.test(title) ? 'file' : 'place';
  return count === 1 ? one : `${one}s`;
}

function GroupSummary({
  groups, showLabels = false, omitTitle = false
}: {
  groups: Group[];
  showLabels?: boolean;
  omitTitle?: boolean;
}) {
  const [open, setOpen] = useState<Record<string, boolean>>({});
  if (!groups.length) return <span>None</span>;
  return <div class="stack">{groups.map(g => {
    const long = g.entries.length > 3;
    const expanded = !long || Boolean(open[g.title]);
    return <div key={g.title} class="stack">
      <p class="plain-text">{omitTitle ? null : <>{g.title}: </>}{g.count} {countWord(g.title, g.count)}
        {long && <> · <button type="button" class="linkish"
          onClick={() => setOpen(old => ({ ...old, [g.title]: !old[g.title] }))}>
          {expanded ? 'Hide' : 'Show all'}</button></>}
      </p>
      {expanded && <ul class="rule-list">{g.entries.map((e, i) => <li key={i}>
        <PathText value={e.display || e.path} />
        {showLabels && e.label && <span class="hint"> — {e.label}</span>}
        {e.display && e.display !== e.path && <span class="sr"> {e.path}</span>}
      </li>)}</ul>}
    </div>;
  })}</div>;
}

function PlainList({ items }: { items: unknown }) {
  const list = Array.isArray(items) ? items : [];
  if (!list.length) return <span>None</span>;
  return <ul class="rule-list">{list.map((item, i) => <li key={i}><code>{text(item)}</code></li>)}</ul>;
}

function describeMode(mode: unknown): string {
  if (mode === 'readonly') return 'Read-only: looks only, changes nothing';
  if (mode === 'full-auto') return 'Runs most actions without asking';
  if (typeof mode === 'string' && mode && mode !== 'normal') return 'Custom rules (see Technical details)';
  return 'Normal: asks before it changes files, runs programs or acts on websites';
}

function describeSecretSource(source: unknown): string {
  if (source === 'keychain' || source === 'keyring') return "from your Mac's keychain (the key itself is never shown)";
  if (source === 'env') return 'from an environment setting';
  if (source === 'unset') return 'not set';
  return 'Source unavailable';
}

export function secretLabel(name: string): string {
  const labels: Record<string, string> = {
    atlas_web_token: 'Cockpit sign-in code', web_token: 'Cockpit sign-in code',
    telegram_bot_token: 'Telegram bot key', openai_api_key: 'OpenAI key',
    xai_api_key: 'xAI key', anthropic_api_key: 'Anthropic key', gemini_api_key: 'Gemini key'
  };
  return labels[name.toLowerCase()] || capital(words(name.toLowerCase()));
}

function surfaceLabel(name: string): string {
  if (name === 'web') return 'This cockpit';
  if (name === 'cli') return 'Terminal';
  if (name === 'telegram') return 'Telegram';
  return capital(words(name));
}

type FieldTestRow = { total: number; pass: number; fail: number; skip: number;
  error?: number; pass_rate?: number; p50_ms?: number; p95_ms?: number };

function isFieldTestRow(v: unknown): v is FieldTestRow {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
  const r = v as Record<string, unknown>;
  return typeof r.total === 'number' && typeof r.pass === 'number'
    && typeof r.fail === 'number' && typeof r.skip === 'number';
}

function formatDuration(ms: unknown): string {
  if (typeof ms !== 'number' || !Number.isFinite(ms)) return '—';
  return ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.round(ms)} ms`;
}

export function FieldTestResults({ summary }: {
  summary: { summary: Data; no_results: boolean } | undefined;
}) {
  if (!summary) return <p class="muted">Loading field-test results…</p>;
  if (summary.no_results || !Object.keys(summary.summary ?? {}).length) {
    return <div class="empty"><span class="tile"><Icon name="pulse" /></span>
      <strong>No field-test results yet</strong></div>;
  }
  const entries = summary.summary && typeof summary.summary === 'object'
    ? Object.entries(summary.summary) : [];
  const structured = entries.length > 0 && entries.every(([, v]) => isFieldTestRow(v));
  if (!structured) {
    return <details><summary>Technical details</summary><pre class="code">{text(summary.summary)}</pre></details>;
  }
  return <div class="stack"><div class="table-wrap"><table><thead><tr>
    {['Machine · test pack', 'Passed', 'Failed', 'Skipped', 'Typical (median)', '95th percentile']
      .map(c => <th key={c}>{c}</th>)}
  </tr></thead><tbody>{entries.map(([key, raw]) => {
    const row = raw as FieldTestRow;
    const pct = typeof row.pass_rate === 'number' ? Math.round(row.pass_rate * 100)
      : row.total > 0 ? Math.round((row.pass / row.total) * 100) : 0;
    const failed = row.fail + (typeof row.error === 'number' ? row.error : 0);
    return <tr key={key}><td>{key.replace('/', ' · ')}</td><td>{row.pass} ({pct}%)</td>
      <td>{failed}</td><td>{row.skip}</td><td>{formatDuration(row.p50_ms)}</td>
      <td>{formatDuration(row.p95_ms)}</td></tr>;
  })}</tbody></table></div>
    <details><summary>Technical details</summary><pre class="code">{text(summary.summary)}</pre></details></div>;
}

export function SettingsBody({ policy, summary, budget, browserCard }: {
  policy: Data;
  summary: { summary: Data; no_results: boolean } | undefined;
  budget?: LifecycleState['budget'];
  browserCard?: ComponentChildren;
}) {
  const safePolicy = policy && typeof policy === 'object' ? policy : {};
  const configFile = typeof safePolicy.config_file === 'string' && safePolicy.config_file
    ? safePolicy.config_file : '~/.config/atlas/config.toml';
  const workspace = typeof safePolicy.workspace_display === 'string' && safePolicy.workspace_display
    ? safePolicy.workspace_display
    : typeof safePolicy.workspace === 'string' ? safePolicy.workspace : '~/Atlas/workspace';
  const sandbox = safePolicy.sandbox && typeof safePolicy.sandbox === 'object'
    ? safePolicy.sandbox as Data : {};
  const sandboxSentence = typeof sandbox.sentence === 'string' && sandbox.sentence
    ? sandbox.sentence
    : sandbox.wrapped === true
      ? 'Programs run in a sandbox on this computer.'
      : 'No sandbox was reported, so programs run without a sandbox';
  const secrets = safePolicy.secrets && typeof safePolicy.secrets === 'object'
    ? Object.entries(safePolicy.secrets as Data) : [];
  const surfacesObj = safePolicy.surfaces && typeof safePolicy.surfaces === 'object'
    ? safePolicy.surfaces as Data : null;
  const allowMutations = Array.isArray(surfacesObj?.allow_mutations)
    ? surfacesObj.allow_mutations.map(String) : [];
  const allowSecurity = Array.isArray(surfacesObj?.allow_security)
    ? surfacesObj.allow_security.map(String) : [];
  const surfaceNames = surfacesObj
    ? Array.from(new Set(['web', 'cli', 'telegram', ...allowMutations, ...allowSecurity])) : [];
  const hasBrowserPolicy = 'allow_browser' in safePolicy || 'browser_allowlist' in safePolicy;
  const deniedGroups = fallbackGroups(safePolicy, 'denied', 'Never touches');
  const protectedGroups = fallbackGroups(safePolicy, 'protected', "Atlas's protected files");
  const allowedGroups = fallbackGroups(safePolicy, 'allowed', 'Folders Atlas may work in');
  const warnAt = typeof budget?.warn_at === 'number' ? budget.warn_at : undefined;
  const warnUsd = typeof budget?.warn_usd === 'number' ? budget.warn_usd
    : budget && warnAt !== undefined ? budget.budget_usd * warnAt : undefined;

  return <div class="stack">
    <div class="settings-intro stack">
      <p>Atlas works in <PathText value={workspace} />.</p>
      <p>{describeMode(safePolicy.mode)}</p>
      <p>{sandboxSentence}</p>
      <p class="muted">
        These rules are read from your settings file. Change them there; only browser sites can be removed here.
      </p>
    </div>
    <div class="settings-cards">
      <article class="card pad stack">
        <h3>Safety</h3>
        <dl class="kv">
          <dt>How Atlas asks</dt><dd class="plain-text">{describeMode(safePolicy.mode)}</dd>
            <dt>Folders it may work in</dt><dd><GroupSummary groups={allowedGroups} omitTitle /></dd>
          <dt>Never touches</dt><dd><GroupSummary groups={deniedGroups} /></dd>
          <dt>Atlas's protected files</dt><dd><GroupSummary groups={protectedGroups} showLabels />
            <span class="hint"> Tools can read them but never change them.</span></dd>
          <dt>Programs it may run</dt><dd><PlainList items={safePolicy.shell_allowlist} /></dd>
          <dt>Mac apps and tools it may use</dt><dd><PlainList items={safePolicy.app_allowlist} /></dd>
          <dt>Security scanning tools</dt><dd>{safePolicy.security_enabled === true ? 'On' : 'Off'}</dd>
        </dl>
      </article>
      <article class="card pad stack">
        <h3>Where Atlas can be reached</h3>
        {surfaceNames.length > 0 ? <dl class="kv">{surfaceNames.map(s => {
          const canMutate = s === 'cli' || allowMutations.includes(s);
          const canSec = s === 'cli' || allowSecurity.includes(s);
          return <Fragment key={s}><dt>{surfaceLabel(s)}</dt><dd>
            {canMutate ? 'Can approve changes' : 'Can only approve reading'} ·{' '}
            {canSec ? "can run security tools when they're on" : "can't run security tools"}
          </dd></Fragment>;
        })}</dl> : <p class="hint">Surface permissions are read from your settings file.</p>}
      </article>
      {browserCard ?? (hasBrowserPolicy && <article class="card pad stack">
        <h3>Browser</h3><dl class="kv">
          <dt>Web and browser tools</dt><dd>{safePolicy.allow_browser === false ? 'Off' : 'On'}</dd>
          <dt>Sites web fetching may reach</dt><dd><PlainList items={safePolicy.browser_allowlist} /></dd>
        </dl></article>)}
      <article class="card pad stack">
        <h3>Keys and models</h3>
        <dl class="kv">
          {safePolicy.model !== undefined && <><dt>Main model</dt><dd>
            {text(safePolicy.model)}{safePolicy.provider === 'ollama' ? ' · on this computer' : ''}
          </dd></>}
          {secrets.map(([k, v]) => <Fragment key={k}><dt>{secretLabel(k)}</dt>
            <dd class="plain-text">{describeSecretSource(v)}</dd></Fragment>)}
          {budget && <><dt>Monthly budget</dt><dd>
            {budget.budget_usd > 0
              ? `$${Number(budget.budget_usd).toFixed(2)} a month`
                + (warnAt !== undefined && warnUsd !== undefined
                  ? ` · warns you at ${Math.round(warnAt * 100)}% ($${Number(warnUsd).toFixed(2)})`
                  : ' (it warns you as spending gets close)')
              : 'No monthly cap set'}
          </dd></>}
        </dl>
        <details>
          <summary>Technical details</summary>
          <dl class="kv">
            {safePolicy.mode !== undefined && <><dt>Policy mode</dt><dd><code>{text(safePolicy.mode)}</code></dd></>}
            {safePolicy.provider !== undefined && <>
              <dt>Provider</dt><dd><code>{text(safePolicy.provider)}</code></dd>
            </>}
            {safePolicy.platform !== undefined && <>
              <dt>Platform</dt><dd><code>{text(safePolicy.platform)}</code></dd>
            </>}
            {safePolicy.version !== undefined && <>
              <dt>Atlas version</dt><dd><code>{text(safePolicy.version)}</code></dd>
            </>}
            <dt>Settings file</dt><dd><PathText value={configFile} /></dd>
          </dl>
          <p class="hint">
            A sandbox that fails to start shows only when a program runs; Atlas cannot know in advance.
          </p>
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

