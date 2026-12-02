import { useEffect, useRef, useState } from 'preact/hooks';
import { Icon } from './Icons';
import { api } from './api';
import type { Data, Skill, SkillDetail } from './types';
import { Permissions, ToolDetail } from './ToolReview';
import { toolName, toolTitle, toolError, englishValue, Inputs } from './ToolLanguage';
import { Markdown } from './Markdown';

const text = (v: unknown) => typeof v === 'string' ? v : JSON.stringify(v, null, 2);

function parseDryRunInputs(raw: string): Data {
  const trimmed = raw.trim();
  if (!trimmed) return {};
  if (trimmed.startsWith('{')) {
    const parsed: unknown = JSON.parse(trimmed);
    if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object') {
      throw new Error('Inputs must be a JSON object or name = value lines.');
    }
    return parsed as Data;
  }
  const out: Data = {};
  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) {
      throw new Error('Each input line must be "name = value", or enter a JSON object.');
    }
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    out[key] = val;
  }
  return out;
}

function verdictPill(verdict: unknown): { cls: string; label: string } {
  const v = String(verdict ?? '');
  if (v === 'allow') return { cls: 'pill ok', label: 'would run by itself' };
  if (v === 'ask') return { cls: 'pill warn', label: 'would need your OK' };
  if (v === 'deny') return { cls: 'pill bad', label: 'not allowed' };
  return { cls: 'pill', label: v || 'unknown' };
}

export function SkillBody({
  body,
  steps
}: {
  body: string;
  steps: Data[] | null;
}) {
  const safeBody = typeof body === 'string' ? body : '';
  const safeSteps = Array.isArray(steps) ? steps : null;
  const header = /^(?:\uFEFF)?---\r?\n[\s\S]*?\r?\n---(?:\r?\n|$)/.exec(safeBody)?.[0] || '';
  return <div class="stack">
    {header && <details>
      <summary>Technical details</summary>
      <pre class="code wrapped skill-frontmatter">{header}</pre>
    </details>}
    <Markdown text={safeBody.slice(header.length)} />
    {safeSteps && <section class="stack">
      <h4>Dry run: nothing was executed</h4>
      {safeSteps.length === 0 ? <p class="hint">No steps.</p> : <div class="list">
        {safeSteps.map((s, i) => {
          const pill = verdictPill(s.verdict);
          return <article key={i} class="item">
            <div class="item-head">
              <div>
                <strong>Step {i + 1} · {toolName(String(s.tool || ''))}</strong>
                {s.reason && <span class="muted plain-text">{text(s.reason)}</span>}
              </div>
              <span class={pill.cls}>{pill.label}</span>
            </div>
            <Inputs args={s.args && typeof s.args === 'object' && !Array.isArray(s.args) ? s.args as Data : {}} />
            <details>
              <summary>Technical details</summary>
              <pre class="code wrapped">{text(s.tool)}: {text(s.args)}</pre>
            </details>
          </article>;
        })}
      </div>}
    </section>}
  </div>;
}

export function Skills({
  teach
}: {
  teach: () => void;
}) {
  const requestId = useRef(0);
  useEffect(() => () => { requestId.current++; }, []);
  const [teachingOpen, setTeachingOpen] = useState(false);
  const [skills, setSkills] = useState<Skill[] | null>(null);
  const [selected, setSelected] = useState('');
  const [confirmation, setConfirmation] = useState<SkillDetail | null>(null);
  const [detail, setDetail] = useState<SkillDetail | null>(null);
  const [body, setBody] = useState('');
  const [versions, setVersions] = useState<number[]>([]);
  const [version, setVersion] = useState('current');
  const [inputs, setInputs] = useState('');
  const [steps, setSteps] = useState<Data[] | null>(null);
  const [error, setError] = useState('');
  const [pending, setPending] = useState(false);

  const fail = (e: unknown) => setError(toolError(e instanceof Error ? e.message : String(e)));
  const refresh = () => api.skills()
    .then(s => setSkills(Array.isArray(s?.skills) ? s.skills : []))
    .catch(e => {
      setSkills(old => old ?? []);
      fail(e);
    });

  useEffect(() => {
    void refresh();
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
    setInputs('');
    try {
      const d = await api.skill(name);
      if (id !== requestId.current) return;
      setBody(d.rendered || '');
      setDetail(d);
      setVersions(Array.isArray(d.versions) ? d.versions : []);
    } catch (e) {
      if (id === requestId.current) fail(e);
    }
  }

  function closeDetail() {
    requestId.current++;
    setSelected('');
    setPending(false);
    setConfirmation(null);
    setDetail(null);
    setSteps(null);
  }

  async function toggle(s: Skill, reviewed?: SkillDetail) {
    const id = requestId.current;
    setPending(true);
    setError('');
    try {
      await api.toggle(s.name, !s.enabled, reviewed?.version);
      if (id !== requestId.current) return;
      setConfirmation(null);
      setSkills(old => (old ?? []).map(item => item.name === s.name ? { ...item, enabled: !s.enabled } : item));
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
          setVersions(Array.isArray(d.versions) ? d.versions : []);
          setVersion('current');
          await refresh();
        } catch (err) {
          if (id === requestId.current) fail(err);
        }
      } else {
        fail(e);
      }
    } finally {
      if (id === requestId.current) setPending(false);
    }
  }

  const safeSkills = Array.isArray(skills) ? skills : [];
  const active = safeSkills.find(s => s.name === selected);
  const safeVersions = Array.isArray(versions) ? versions : [];
  const activeTools = Array.isArray(active?.allowed_tools) ? active.allowed_tools : [];
  const activeTriggers = Array.isArray(active?.triggers)
    ? active.triggers
    : active?.triggers ? [active.triggers] : [];

  return <div class="stack">
    <div class="row between">
      <p class="muted">
        Skills are step lists Atlas follows. Tools are small programs Atlas wrote; each one stays off until
        you've read it and turned it on.
      </p>
      <button type="button" class="btn primary" onClick={teach}>
        <Icon name="skill" />Teach Atlas a skill
      </button>
    </div>

    <article class="card pad">
      <h3><button
        type="button"
        class="linkish"
        aria-expanded={teachingOpen}
        aria-controls="teaching-explanation"
        onClick={() => setTeachingOpen(!teachingOpen)}
      >How teaching works</button></h3>
      <p id="teaching-explanation" class="muted" hidden={!teachingOpen}>
        It starts a new conversation with “Teach me a skill”. You do the task together; Atlas follows along
        through its normal steps, asking before any change. When you're done, it shows you the exact skill
        it would save, and saves it only if you allow it. What you show Atlas is sent to the model like any
        conversation; only keys Atlas knows about are hidden.
      </p>
    </article>

    {error && <div role="alert" class="errorline">
      <Icon name="alert" />
      <span>{error}</span>
    </div>}

    {skills === null ? <p class="muted">Loading skills and tools…</p>
      : safeSkills.length === 0 ? <div class="empty card">
        <span class="tile"><Icon name="skill" /></span>
        <strong>No skills yet.</strong>
        <span>Teach Atlas one: do a task together once, then save it.</span>
      </div>
      : <>
        <div class="grid3">
          {safeSkills.map(s => {
            const isTool = s.kind === 'tool';
            const label = isTool ? toolTitle(s.name) : s.name;
            const chosen = selected === s.name;
            return <article key={s.name} class={`item${chosen ? ' chosen' : ''}`}>
              <button
                type="button"
                class="pick"
                aria-label={label}
                aria-pressed={chosen}
                onClick={() => void open(s.name)}
              >
                <span class="item-head">
                  <span class={isTool ? 'tile warn' : 'tile'}>
                    <Icon name={isTool ? 'code' : 'skill'} />
                  </span>
                  <span class="pick-copy">
                    <strong>{label}</strong>
                    <span class="muted">
                      {isTool ? 'Tool Atlas wrote' : 'Skill'} ·{' '}
                      {s.version != null ? `version ${s.version}` : 'invalid'}
                    </span>
                  </span>
                </span>
                {s.description && <span class="muted plain-text">
                  {isTool ? `Atlas's summary: ${s.description}` : s.description}
                </span>}
              </button>

              <div class="row">
                <span class={s.enabled ? 'pill ok' : 'pill'}>{s.enabled ? 'On' : 'Off'}</span>
                {isTool && !s.ever_enabled && <span class="pill warn">New tool · review the code</span>}
                {!s.available && <span class="pill warn">Unavailable</span>}
              </div>

              {!s.available && s.reason && <p class="hint">
                Unavailable: <span class="plain-text">{toolError(s.reason)}</span>
              </p>}

              {s.error && <div role="alert" class="errorline">
                <Icon name="alert" />
                <span>{toolError(s.error)}</span>
              </div>}
            </article>;
          })}
        </div>

        {selected && active && <article class="card pad stack">
          <div class="row between">
            <div>
              {active.kind !== 'tool' && <span class="eyebrow">Skill</span>}
              <h3>{active.kind === 'tool' ? toolTitle(selected) : selected}</h3>
            </div>
            <div class="row">
              {active.kind !== 'tool' && <>
                <label class="sr" for="skill-version">Version</label>
                <select
                  id="skill-version"
                  class="compact-select"
                  value={version}
                  onChange={async e => {
                    const id = ++requestId.current;
                    const v = e.currentTarget.value;
                    setVersion(v);
                    setPending(false);
                    setSteps(null);
                    setDetail(null);
                    setBody('');
                    setError('');
                    try {
                      const d = v === 'current' ? await api.skill(selected) : await api.version(selected, v);
                      if (id === requestId.current) {
                        setBody(d.rendered || '');
                        setDetail(d);
                      }
                    } catch (err) {
                      if (id === requestId.current) fail(err);
                    }
                  }}
                >
                  <option value="current">Current</option>
                  {safeVersions.map(v => <option key={v} value={String(v)}>Version {v}</option>)}
                </select>
                <button
                  type="button"
                  class="btn small"
                  disabled={pending || !!active.error}
                  onClick={() => void toggle(active)}
                >
                  {active.enabled ? 'Turn off' : 'Turn on'}
                </button>
              </>}

              {active.kind === 'tool' && version === 'current' && detail && <button
                type="button"
                class={active.enabled ? 'btn small' : 'btn small primary'}
                disabled={pending || !!confirmation}
                onClick={() => active.enabled ? void toggle(active) : setConfirmation(detail)}
              >
                {active.enabled ? 'Turn off' : 'Turn on'}
              </button>}

              <button type="button" class="btn small" onClick={closeDetail}>Close</button>
            </div>
          </div>

          {!active.available && <div class="outside">
            <Icon name="alert" />
            <div>
              <strong>Unavailable on this computer.</strong>
              {active.reason && <> <span class="plain-text">{toolError(active.reason)}</span></>}
            </div>
          </div>}

          {active.error && <div role="alert" class="errorline">
            <Icon name="alert" />
            <span>{toolError(active.error)}</span>
          </div>}

          {confirmation && active.kind === 'tool' && <section
            role="group"
            aria-label="Confirm turning on"
            class="card pad stack"
          >
            <h4>Turn on {toolTitle(selected)}?</h4>
            <p class="muted">
              Atlas will be able to use this tool in any conversation. Every use still asks you first. It can only:
            </p>
            <Permissions manifest={confirmation.manifest} />
            <p class="muted">Turn on version {confirmation.version}, exactly as shown above?</p>
            <div class="row end">
              <button type="button" class="btn small" disabled={pending} onClick={() => setConfirmation(null)}>
                Cancel
              </button>
              <button
                type="button"
                class="btn small primary"
                disabled={pending}
                onClick={() => void toggle(active, confirmation)}
              >
                Turn on version {confirmation.version}
              </button>
            </div>
          </section>}

          {active.kind === 'tool' ? (
            detail ? <ToolDetail detail={detail}>
              <div class="stack">
                <h4>Version history</h4>
                <div class="row">
                  <a href="#skills" onClick={e => { e.preventDefault(); void open(selected); }}>
                    View current version
                  </a>
                  {safeVersions.map(v => <a
                    key={v}
                    href="#skills"
                    onClick={async e => {
                      e.preventDefault();
                      const id = ++requestId.current;
                      setVersion(String(v));
                      setConfirmation(null);
                      setDetail(null);
                      try {
                        const d = await api.version(selected, String(v));
                        if (id === requestId.current) setDetail(d);
                      } catch (err) {
                        if (id === requestId.current) fail(err);
                      }
                    }}
                  >
                    View code v{v}
                  </a>)}
                </div>
              </div>
            </ToolDetail> : <p class="muted">Loading tool…</p>
          ) : <>
            <dl class="kv">
              <dt>Triggers</dt>
              <dd class="plain-text">
                {activeTriggers.length ? activeTriggers.map(englishValue).join(', ') : 'None'}
              </dd>
              <dt>Uses</dt>
              <dd class="plain-text">
                {activeTools.length ? activeTools.map(toolName).join(', ') : 'None'}
              </dd>
            </dl>

            <SkillBody body={body} steps={steps} />
            {!detail && <p class="muted">{error ? 'Could not load this skill.' : 'Loading skill…'}</p>}

            <form
              class="stack"
              onSubmit={async e => {
                e.preventDefault();
                const id = requestId.current;
                setError('');
                setPending(true);
                try {
                  const parsed = parseDryRunInputs(inputs);
                  const d = await api.test(selected, parsed);
                  if (id === requestId.current) setSteps(Array.isArray(d?.steps) ? d.steps : []);
                } catch (err) {
                  if (id === requestId.current) fail(err);
                } finally {
                  if (id === requestId.current) setPending(false);
                }
              }}
            >
              <h4>Try it without doing anything (dry run)</h4>
              <div class="field">
                <label for="skill-inputs">Inputs, one per line (name = value)</label>
                <textarea
                  id="skill-inputs"
                  rows={3}
                  placeholder="name = value"
                  value={inputs}
                  onInput={e => setInputs(e.currentTarget.value)}
                />
              </div>
              <div class="row end">
                <button type="submit" class="btn small primary" disabled={pending}>
                  {pending ? 'Running…' : 'Dry run'}
                </button>
              </div>
              <p class="hint">
                A dry run is a prediction from today's rules. The real run can differ if a file or a rule
                changes. Testing uses the current saved version.
              </p>
            </form>
          </>}
        </article>}
      </>}
  </div>;
}
