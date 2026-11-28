import { savedDate } from './ToolLanguage';
import type { ComponentChildren } from 'preact';
import type { Manifest, Sandbox, SkillDetail } from './types';
export const summaryLabel = "Atlas's summary (written by the model, not the permissions)";
export const safetyReview = 'You are the safety check. Read the code before you save it. '
  + 'The runner limits what the tool can do. Static checks are defence in depth.';
export function Permissions({manifest}: {manifest?: Manifest}) {
  return <section class="tool-permissions">
    <h3>What it may touch</h3>
    {(['hosts', 'read_paths', 'write_paths', 'programs'] as const).map((key, i) => <div>
      <h4>{['Websites and devices', 'Files it can read', 'Files it can write', 'Programs'][i]}</h4>
      {manifest?.[key]?.length ? <ul>{manifest[key].map(value => <li>{value}</li>)}</ul> : <p>None</p>}
    </div>)}
  </section>;
}
export function SandboxState({sandbox}: {sandbox?: Sandbox}) {
  return <p>{sandbox?.state === 'on' ? 'Extra protection: on. '
    + (sandbox.reason.toLowerCase().includes('macos') ? 'macOS' : 'This computer')
    + ' keeps the tool itself off the network and away from your files. It reaches only the places listed'
    + ' above, and only through Atlas.'
    : "Extra protection: not available on this computer. Atlas's own checks still apply."}</p>;
}
export function ToolDetail({detail, children}: {detail: SkillDetail; children?: ComponentChildren}) {
  return <>
    <p>A tool Atlas wrote</p>
    <p>Version {detail.version} · <time>{savedDate(detail.date)}</time></p>
    <h3>What it does</h3>
    <p>Atlas's own summary, not the permissions</p>
    <p class="plain-text">{detail.description}</p>
    <Permissions manifest={detail.manifest} />
    <p>When it runs: asks you every time. Can't be allowed for a whole conversation.</p>
    <SandboxState sandbox={detail.os_sandbox} />
    {children}
    <h3>Code</h3>
    <pre class="tool-code" tabIndex={0}>{detail.code}</pre>
  </>;
}
