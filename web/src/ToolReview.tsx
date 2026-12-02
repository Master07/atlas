import { savedDate } from './ToolLanguage';
import type { ComponentChildren } from 'preact';
import type { Manifest, Sandbox, SkillDetail } from './types';

export const summaryLabel = "Atlas's summary (written by the model, not the permissions)";
export const safetyReview = 'You are the safety check. Read the code before you save it. '
  + 'Atlas limits what the tool can do; its own code checks are an extra layer.';

export function Permissions({ manifest }: { manifest?: Manifest }) {
  const groups: [keyof Manifest, string][] = [
    ['hosts', 'Websites and devices'],
    ['read_paths', 'Files it can read'],
    ['write_paths', 'Files it can write'],
    ['programs', 'Programs']
  ];
  return <section class="tool-permissions stack">
    <h4>What it may touch</h4>
    <div class="facts">
      {groups.map(([key, label]) => {
        const items = Array.isArray(manifest?.[key]) ? manifest[key] : [];
        return <div key={key}>
          <small>{label}</small>
          {items.length
            ? <ul class="perm-list">{items.map((value, i) => <li key={i}>{value}</li>)}</ul>
            : <strong>None</strong>}
        </div>;
      })}
    </div>
  </section>;
}

export function SandboxState({ sandbox }: { sandbox?: Sandbox }) {
  return <p class="muted">{sandbox?.state === 'on' ? 'Extra protection: on. '
    + ((sandbox.reason ?? '').toLowerCase().includes('macos') ? 'macOS' : 'This computer')
    + ' keeps the tool itself off the network and away from your files. It reaches only the places listed'
    + ' above, and only through Atlas.'
    : "Extra protection: not available on this computer. Atlas's own checks still apply."}</p>;
}

export function ToolDetail({ detail, children }: { detail: SkillDetail; children?: ComponentChildren }) {
  const code = typeof detail.code === 'string' ? detail.code : '';
  const lineCount = code ? code.split('\n').length : 0;
  return <div class="stack">
    <div class="row between">
      <span class="eyebrow">A tool Atlas wrote</span>
      <span class="pill">
        Version {detail.version} · <time>{savedDate(detail.date)}</time>
      </span>
    </div>
    <Permissions manifest={detail.manifest} />
    <SandboxState sandbox={detail.os_sandbox} />
    <p class="hint">When it runs: asks you every time. Can't be allowed for a whole conversation.</p>
    <div class="stack">
      <h4>Its code{lineCount > 0 ? ` (${lineCount} ${lineCount === 1 ? 'line' : 'lines'})` : ''}</h4>
      <pre class="code tool-code" tabIndex={0}>{code}</pre>
    </div>
    <div class="stack">
      <h4>Atlas's own summary, not the permissions</h4>
      <p class="plain-text">{detail.description}</p>
    </div>
    {children}
  </div>;
}
