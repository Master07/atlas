import { useEffect, useRef, useState } from 'preact/hooks';
import { api } from './api';
import type { Data, Skill, SkillDetail } from './types';
import { Permissions, ToolDetail } from './ToolReview';
import { toolTitle, toolError } from './ToolLanguage';
import { Markdown } from './Markdown';
const text = (v: unknown) => typeof v === 'string' ? v : JSON.stringify(v, null, 2);
export function SkillBody({
  body,
  steps
}: {
  body: string;
  steps: Data[] | null;
}) {
  const header = /^(?:\uFEFF)?---\r?\n[\s\S]*?\r?\n---(?:\r?\n|$)/.exec(body)?.[0] || '';
  return <>
    {header && <pre class="wrapped skill-frontmatter">{header}</pre>}
    <Markdown text={body.slice(header.length)} />
    {steps && <section>
      <h3>Dry run: nothing was executed</h3>
      {steps.length === 0 && <p>No steps.</p>}
      {steps.map((s, i) => <article class="card">
        <h4>Step {i + 1} · {text(s.tool)}
        </h4>
        <pre class="wrapped">
          {text(s.args)}
        </pre>
        <span class={'badge ' + (['allow', 'ask', 'deny'].includes(String(s.verdict)) ? String(s.verdict) : '')}>
          {text(s.verdict)}
        </span>
        <p>
          {text(s.reason)}
        </p>
      </article>)}
    </section>}
  </>;
}
export function Skills({
  teach
}: {
  teach: () => void;
}) {
  const requestId = useRef(0);
  useEffect(() => () => { requestId.current++; }, []);
  const [skills, setSkills] = useState<Skill[]>([]);
  const [selected, setSelected] = useState('');
  const [confirmation, setConfirmation] = useState<SkillDetail | null>(null);
  const [detail, setDetail] = useState<SkillDetail | null>(null);
  const [body, setBody] = useState('');
  const [versions, setVersions] = useState<number[]>([]);
  const [version, setVersion] = useState('current');
  const [inputs, setInputs] = useState('{}');
  const [steps, setSteps] = useState<Data[] | null>(null);
  const [error, setError] = useState('');
  const [pending, setPending] = useState(false);
  const fail = (e: unknown) => setError(toolError(e instanceof Error ? e.message : String(e)));
  const refresh = () => api.skills().then(s => setSkills(s.skills)).catch(fail);
  useEffect(() => {
    refresh();
  }, []);
  async function open(name: string) {
    const id = ++requestId.current;
    setSelected(name);
    setConfirmation(null);
    setPending(false);
    setBody('');
    setDetail(null);
    setSteps(null);
    setError('');
    setVersion('current');
    setInputs('{}');
    try {
      const d = await api.skill(name);
      if (id !== requestId.current) return;
      setBody(d.rendered);
      setDetail(d);
      setVersions(d.versions || []);
    } catch (e) {
      if (id === requestId.current) fail(e);
    }
  }
  async function toggle(s: Skill, reviewed?: SkillDetail) {
    const id = requestId.current;
    setPending(true);
    setError('');
    try {
      await api.toggle(s.name, !s.enabled, reviewed?.version);
      if (id !== requestId.current) return;
      setConfirmation(null);
      setSkills(old => old.map(item => item.name === s.name ? {...item, enabled: !s.enabled} : item));
      await refresh();
    } catch (e) {
      if (id !== requestId.current) return;
      setConfirmation(null);
      if (s.kind === 'tool' && !s.enabled && e instanceof Error && 'status' in e && e.status === 409) {
        setError('This tool changed since you opened it. Review the new version first.');
        setDetail(null);
        try {
          const d = await api.skill(s.name);
          if (id !== requestId.current) return;
          setDetail(d);
          setVersions(d.versions || []);
          setVersion('current');
          await refresh();
        } catch (e) { if (id === requestId.current) fail(e); }
      } else fail(e);
    } finally {
      if (id === requestId.current) setPending(false);
    }
  }
  const active = skills.find(s => s.name === selected);
  return <>
    <div class="row">
      <p class="muted">Reusable routines, reviewed by you.</p>
      <button
        class="primary"
        onClick={teach}
      >Teach Atlas a routine</button>
    </div>
    {error && <p
      role="alert"
      class="error"
    >
      {error}
    </p>}
    {!selected ? <div class="cards">
      {skills.length === 0 && <p>No routines yet. Teach Atlas a repeated task in chat.</p>}
      {skills.map(s => <article class="card">
        <div class="row">
          <button onClick={() => open(s.name)}>
            {s.kind === 'tool' ? toolTitle(s.name) : s.name}
          </button>
          <span class="badge">v{s.version ?? 'invalid'}
          </span>
          {s.kind === 'tool' ? <span class="badge">{s.enabled ? 'On' : 'Off'}</span> : <label>
            <input
              type="checkbox"
              checked={s.enabled}
              disabled={pending || !!s.error}
              onChange={() => toggle(s)}
            />Enabled</label>}
          {s.kind === 'tool' && !s.ever_enabled && <p>New tool · review the code</p>}
        </div>
        <p>
          {s.kind === 'tool' ? "Atlas's summary: " : ''}{s.description}
        </p>
        <p class={s.available ? '' : 'warning'}>
          {s.available ? 'Available' : 'Unavailable'}
          {s.reason && ': ' + toolError(s.reason)}
        </p>
        {s.error && <p
          role="alert"
          class="error"
        >
          {toolError(s.error)}
        </p>}
        {s.kind !== 'tool' && <dl>
          <dt>Triggers</dt>
          <dd>
            {text(s.triggers)}
          </dd>
          <dt>Allowed tools</dt>
          <dd>
            {text(s.allowed_tools)}
          </dd>
        </dl>}
      </article>)}
    </div> : <section>
      <div class="row">
        <button onClick={() => {
          requestId.current++; setSelected(''); setPending(false); setConfirmation(null);
        }}>Back to Routines</button>
        <h2>
          {active?.kind === 'tool' ? toolTitle(selected) : selected}
        </h2>
        {active?.kind !== 'tool' && <label>Version <select
            value={version}
            onChange={async e => {
              const id = ++requestId.current;
              const v = e.currentTarget.value;
              setVersion(v);
              setPending(false);
              setSteps(null);
              try {
                const d = v === 'current' ? await api.skill(selected) : await api.version(selected, v);
                if (id === requestId.current) { setBody(d.rendered); setDetail(d); }
              } catch (e) {
                if (id === requestId.current) fail(e);
              }
            }}
          >
            <option value="current">Current</option>
            {versions.map(v => <option value={String(v)}>v{v}
            </option>)}
          </select>
        </label>}
        {active && active.kind !== 'tool' && <button
          disabled={pending}
          onClick={() => toggle(active)}
        >
          {active.enabled ? 'Disable' : 'Enable'}
        </button>}
        {active?.kind === 'tool' && <span class="badge">{active.enabled ? 'On' : 'Off'}</span>}
        {active?.kind === 'tool' && version === 'current' && detail && <button
          disabled={pending || !!confirmation}
          onClick={() => active.enabled ? void toggle(active) : setConfirmation(detail)}
        >{active.enabled ? 'Turn off' : 'Turn on'}</button>}
      </div>
      {confirmation && active && <section role="group" aria-label="Confirm turning on" class="card">
        <h3>Turn on {active?.kind === 'tool' ? toolTitle(selected) : selected}?</h3>
        <p>Atlas will be able to use this tool in any conversation. Every use still asks you first. It can only:</p>
        <Permissions manifest={confirmation.manifest} />
        <button disabled={pending} onClick={() => setConfirmation(null)}>Cancel</button>
        <button class="primary" disabled={pending} onClick={() => toggle(active, confirmation)}>Turn on</button>
      </section>}
      {active?.kind === 'tool' ? <>
        {detail && <ToolDetail detail={detail}>
        <h3>Versions</h3>
        <a href="#skills" onClick={e => { e.preventDefault(); void open(selected); }}>View current version</a>
        {versions.map(v => <p><a href="#skills" onClick={async e => {
          e.preventDefault();
          const id = ++requestId.current;
          setVersion(String(v));
          setConfirmation(null);
          setDetail(null);
          try {
            const d = await api.version(selected, String(v));
            if (id === requestId.current) setDetail(d);
          } catch (e) { if (id === requestId.current) fail(e); }
        }}>View code v{v}</a></p>)}
        </ToolDetail>}
      </> : <><SkillBody
        body={body}
        steps={steps}
      />
      <form
        class="card"
        onSubmit={async e => {
          e.preventDefault();
          const id = requestId.current;
          setError('');
          setPending(true);
          try {
            const parsed: unknown = JSON.parse(inputs);
            if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object') {
              throw new Error('Inputs must be a JSON object.');
            }
            const d = await api.test(selected, parsed as Data);
            if (id === requestId.current) setSteps(d.steps);
          } catch (e) {
            if (id === requestId.current) fail(e);
          } finally {
            if (id === requestId.current) setPending(false);
          }
        }}
      >
        <h3>Test current skill</h3>
        <p>Enter the inputs declared in SKILL.md as a JSON object. Testing uses the current saved version.</p>
        <label for="skill-inputs">Skill inputs (JSON)</label>
        <textarea
          id="skill-inputs"
          rows={5}
          value={inputs}
          onInput={e => setInputs(e.currentTarget.value)}
        />
        <button
          class="primary"
          disabled={pending}
        >Dry run</button>
      </form></>}
    </section>}
  </>;
}
