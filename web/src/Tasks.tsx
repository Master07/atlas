// Background tasks (P5a): proposals you can change and start, tasks at work with Stop, and their reports.
import { useEffect, useState } from 'preact/hooks';
import { Icon, type IconName } from './Icons';
import { api } from './api';
import { Markdown } from './Markdown';
import { toolName } from './ToolLanguage';
import type { Task, TaskLimits } from './types';
import { fillClass } from './Meter';

const STATE: Record<Task['state'], string> = {
  proposed: 'Waiting for you to start it',
  queued: 'In the queue',
  running: 'Working',
  waiting: 'Waiting for your OK',
  done: 'Done',
  stopped: 'Stopped',
  failed: 'Failed',
  discarded: 'Discarded'
};

const DEFAULT_LIMITS: TaskLimits = { minutes: 10, steps: 20, spend_usd: 1 };

function money(n: number) {
  const safe = Number.isFinite(n) ? n : 0;
  return '$' + (safe < 0.01 && safe > 0 ? safe.toFixed(4) : safe.toFixed(2));
}

function message(e: unknown) {
  return e instanceof Error ? e.message : 'That didn’t work. Try again.';
}

function formatTime(ts: number | null): string {
  if (typeof ts !== 'number' || !Number.isFinite(ts) || ts <= 0) return '';
  const date = new Date(ts * 1000);
  if (Number.isNaN(date.getTime())) return '';
  const now = new Date();
  const sameDay = date.getFullYear() === now.getFullYear()
    && date.getMonth() === now.getMonth()
    && date.getDate() === now.getDate();
  const hhmm = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
  if (sameDay) return hhmm;
  return `${date.toLocaleDateString([], { day: 'numeric', month: 'short' })} ${hhmm}`;
}

function statePillClass(state: Task['state']): string {
  if (state === 'done') return 'pill ok';
  if (state === 'waiting' || state === 'proposed') return 'pill warn';
  if (state === 'stopped' || state === 'failed') return 'pill bad';
  if (state === 'running') return 'pill info';
  return 'pill';
}

function stateTile(state: Task['state'], outside = false): { tone: string; icon: IconName } {
  if (state === 'proposed') return outside ? { tone: 'warn', icon: 'alert' } : { tone: '', icon: 'tasks' };
  if (state === 'queued') return { tone: '', icon: 'clock' };
  if (state === 'running' || state === 'waiting') return { tone: 'info', icon: 'tasks' };
  if (state === 'done') return { tone: 'ok', icon: 'check' };
  if (state === 'stopped') return { tone: 'bad', icon: 'stop' };
  return { tone: 'bad', icon: 'alert' };
}

function safeLimits(limits?: TaskLimits): TaskLimits {
  return {
    minutes: typeof limits?.minutes === 'number' ? limits.minutes : DEFAULT_LIMITS.minutes,
    steps: typeof limits?.steps === 'number' ? limits.steps : DEFAULT_LIMITS.steps,
    spend_usd: typeof limits?.spend_usd === 'number' ? limits.spend_usd : DEFAULT_LIMITS.spend_usd
  };
}

export function Tasks({ tick }: { tick: number }) {
  const [tasks, setTasks] = useState<Task[] | null>(null);
  const [error, setError] = useState('');
  const refresh = () => api.tasks()
    .then(r => setTasks(Array.isArray(r?.tasks) ? r.tasks : []))
    .catch(e => setError(message(e)));
  useEffect(() => { void refresh(); }, [tick]);

  if (tasks === null) {
    return error
      ? <div role="alert" class="errorline"><Icon name="alert" /><span>{error}</span></div>
      : <p class="muted">Loading tasks…</p>;
  }

  const safeTasks = Array.isArray(tasks) ? tasks : [];
  const proposed = safeTasks.filter(t => t.state === 'proposed');
  const active = safeTasks.filter(t => ['queued', 'running', 'waiting'].includes(t.state));
  const finished = safeTasks.filter(t => ['done', 'stopped', 'failed'].includes(t.state));
  const totalVisible = proposed.length + active.length + finished.length;

  const act = (work: Promise<unknown>) => work
    .then(() => { setError(''); return refresh(); })
    .catch(e => setError(message(e)));

  return <div class="stack">
    {error && <div role="alert" class="errorline">
      <Icon name="alert" />
      <span>{error}</span>
    </div>}

    <div class="split">
      {totalVisible === 0 ? <div class="empty card self-start">
        <span class="tile"><Icon name="tasks" /></span>
        <span class="lead-strong">No background tasks yet.</span>
        <span>Give Atlas a goal on the right; it works on it while you do other things.</span>
      </div> : <div class="stack">
        <section aria-label="Proposed tasks" class="stack">
          <div class="section-title">
            <h2>To start</h2>
            <span class="pill">{proposed.length}</span>
          </div>
          {proposed.length === 0 ? <p class="hint">
            No tasks waiting to start. Ask Atlas for something to do in the background, or add one on the right.
          </p> : <div class="list">
            {proposed.map(t => <Proposal key={t.id} task={t} act={act} />)}
          </div>}
        </section>

        <section aria-label="Tasks at work" class="stack">
          <div class="section-title">
            <h2>At work</h2>
            <span class="pill">{active.length}</span>
          </div>
          {active.length === 0 ? <p class="hint">Nothing is running.</p> : <div class="list">
            {active.map(t => <ActiveTaskCard key={t.id} task={t} act={act} />)}
          </div>}
        </section>

        <section aria-label="Finished tasks" class="stack">
          <div class="section-title">
            <h2>Finished</h2>
            <span class="pill">{finished.length}</span>
          </div>
          {finished.length === 0 ? <p class="hint">No finished tasks yet.</p> : <div class="list">
            {finished.map(t => <FinishedTaskCard key={t.id} task={t} act={act} />)}
          </div>}
        </section>
      </div>}

      <NewTask onAdded={refresh} />
    </div>
  </div>;
}

function ActiveTaskCard({
  task: t,
  act
}: {
  task: Task;
  act: (w: Promise<unknown>) => Promise<unknown>;
}) {
  const limits = safeLimits(t.limits);
  const tile = stateTile(t.state);
  const startedLabel = formatTime(t.started);
  const stepPct = limits.steps > 0
    ? Math.max(0, Math.min(100, Math.round((Number(t.steps || 0) / limits.steps) * 100)))
    : 0;
  return <article class="item task">
    <div class="item-head">
      <span class={tile.tone ? `tile ${tile.tone}` : 'tile'}>
        <Icon name={tile.icon} />
      </span>
      <div>
        <h3>{t.title}</h3>
        <span class="muted">
          {t.state === 'queued'
            ? `Queued: starts when a place frees up · limit ${limits.minutes} minutes · `
            : startedLabel
              ? `Started ${startedLabel} · limit ${limits.minutes} minutes · `
              : `Limit ${limits.minutes} minutes · `}
          {t.steps} of {limits.steps} steps · {money(t.cost_usd)} of {money(limits.spend_usd)}
          {!t.cost_complete && ' (estimate incomplete)'}
        </span>
      </div>
      <span class={statePillClass(t.state)}>{STATE[t.state]}</span>
    </div>

    <TaskGoal goal={t.goal} />

    {t.state !== 'queued' && <div
      class="meter"
      role="img"
      aria-label={`${t.steps} of ${limits.steps} steps used`}
    >
      <span class={fillClass(stepPct)} />
    </div>}

    {t.last_step && <p class="muted">last step: {toolName(t.last_step).toLowerCase()}</p>}

    {t.state === 'waiting' && <p class="hint">
      It's waiting for your OK on one step.{' '}
      <a href="#approvals/task">Answer it in Waiting for you</a>.
    </p>}

    {!t.cost_complete && <p class="hint">
      Cost is an estimate: one or more models have no price set.
    </p>}

    <div class="row end">
      {t.session_id && <a class="btn small" href={'#chat/' + t.session_id}>Open conversation</a>}
      <StopButton id={t.id} act={act} />
    </div>
  </article>;
}

function FinishedTaskCard({
  task: t,
  act
}: {
  task: Task;
  act: (w: Promise<unknown>) => Promise<unknown>;
}) {
  const tile = stateTile(t.state);
  const endedLabel = formatTime(t.ended);
  return <article class="item task">
    <div class="item-head">
      <span class={tile.tone ? `tile ${tile.tone}` : 'tile'}>
        <Icon name={tile.icon} />
      </span>
      <div>
        <h3>{t.title}</h3>
        <span class="muted">
          {endedLabel ? `${STATE[t.state]} ${endedLabel} · ` : ''}
          {t.steps} steps · {money(t.cost_usd)}
          {!t.cost_complete && ' (estimate incomplete)'}
        </span>
      </div>
      <span class={statePillClass(t.state)}>{STATE[t.state]}</span>
    </div>

    <TaskGoal goal={t.goal} />

    {t.last_step && <p class="muted">last step: {toolName(t.last_step).toLowerCase()}</p>}

    {t.reason && <p class="muted plain-text">{t.reason}</p>}

    {!t.cost_complete && <p class="hint">
      Cost is an estimate: one or more models have no price set.
    </p>}

    {t.report && <details open={t.state === 'done'}>
      <summary>Report</summary>
      <Markdown text={t.report} />
    </details>}

    {t.state === 'stopped' && <ResumeControl task={t} act={act} />}

    <div class="row end">
      {t.session_id && <a class="btn small" href={'#chat/' + t.session_id}>Open conversation</a>}
      <button type="button" class="btn small" onClick={() => act(api.clearTask(t.id))}>
        Clear from list
      </button>
    </div>
  </article>;
}

function TaskGoal({ goal }: { goal: string }) {
  return <div class="field">
    <span class="lab">Goal</span>
    <pre class="code task-goal">{goal}</pre>
  </div>;
}

function StopButton({ id, act }: { id: string; act: (w: Promise<unknown>) => Promise<unknown> }) {
  // A model reply already being written can't be cut off, so a stop can take a few seconds to land.
  const [stopping, setStopping] = useState(false);
  return <button
    type="button"
    class="btn small danger"
    disabled={stopping}
    onClick={() => { setStopping(true); void act(api.stopTask(id)); }}
  >
    {stopping ? 'Stopping…' : 'Stop'}
  </button>;
}

function LimitFields({ limits, onChange, prefix }: {
  limits: TaskLimits;
  onChange: (l: TaskLimits) => void;
  prefix: string;
}) {
  const set = (key: keyof TaskLimits) => (e: Event) =>
    onChange({ ...limits, [key]: Number((e.target as HTMLInputElement).value) });
  return <div class="grid3">
    <div class="field">
      <label for={prefix + '-minutes'}>Time limit (minutes, 1–480)</label>
      <input
        id={prefix + '-minutes'}
        type="number"
        min="1"
        max="480"
        value={limits.minutes}
        onInput={set('minutes')}
      />
    </div>
    <div class="field">
      <label for={prefix + '-steps'}>Most steps</label>
      <input
        id={prefix + '-steps'}
        type="number"
        min="1"
        max="500"
        value={limits.steps}
        onInput={set('steps')}
      />
    </div>
    <div class="field">
      <label for={prefix + '-spend'}>Spending cap ($, 0–50)</label>
      <input
        id={prefix + '-spend'}
        type="number"
        min="0"
        max="50"
        step="0.5"
        value={limits.spend_usd}
        onInput={set('spend_usd')}
      />
    </div>
  </div>;
}

function Proposal({ task: t, act }: { task: Task; act: (w: Promise<unknown>) => Promise<unknown> }) {
  const [limits, setLimits] = useState<TaskLimits>(() => safeLimits(t.limits));
  const [folders, setFolders] = useState(() => (Array.isArray(t.folders) ? t.folders : []).join('\n'));
  const [checking, setChecking] = useState(false);
  const tile = stateTile(t.state, t.outside);

  const start = () => act(api.startTask(t.id, {
    limits,
    folders: folders.split('\n').map(f => f.trim()).filter(Boolean)
  }));

  return <article class="item task proposal">
    <div class="item-head">
      <span class={tile.tone ? `tile ${tile.tone}` : 'tile'}>
        <Icon name={tile.icon} />
      </span>
      <div>
        <h3>{t.title}</h3>
        <span class="muted">
          {t.outside ? 'Suggested after reading outside content' : 'Ready to start when you are'}
        </span>
      </div>
      <span class={statePillClass(t.state)}>{STATE[t.state]}</span>
    </div>

    {t.outside && <div class="outside" role="note">
      <Icon name="alert" />
      <div>
        <span class="lead-strong">Suggested after reading outside content</span>{' '}
        (a page, file or command output). Check the goal below before you start it.
      </div>
    </div>}

    <div class="field">
      <span class="lab">Goal, exactly as suggested</span>
      <pre class="code task-goal">{t.goal}</pre>
    </div>

    <LimitFields limits={limits} onChange={setLimits} prefix={'p-' + t.id} />

    <div class="field">
      <label for={'p-' + t.id + '-folders'}>
        Extra folders it may write to (one per line, optional). It always writes freely in its own folder;
        anywhere else asks you.
      </label>
      <textarea
        id={'p-' + t.id + '-folders'}
        rows={2}
        value={folders}
        onInput={e => setFolders((e.target as HTMLTextAreaElement).value)}
      />
    </div>

    {checking ? <div class="stack" role="group" aria-label="Check before starting">
      <div class="outside">
        <Icon name="alert" />
        <div>
          This task was suggested after Atlas read outside content. Is the goal above really what you want?
        </div>
      </div>
      <div class="row end">
        <button type="button" class="btn small" onClick={() => setChecking(false)}>Cancel</button>
        <button type="button" class="btn small danger" onClick={start}>Start anyway</button>
      </div>
    </div> : <div class="row end">
      <button type="button" class="btn small" onClick={() => act(api.discardTask(t.id))}>Discard</button>
      <button
        type="button"
        class="btn small primary"
        onClick={() => (t.outside ? setChecking(true) : void start())}
      >
        Start
      </button>
    </div>}
  </article>;
}

function ResumeControl({ task: t, act }: { task: Task; act: (w: Promise<unknown>) => Promise<unknown> }) {
  const [open, setOpen] = useState(false);
  const [limits, setLimits] = useState<TaskLimits>(() => safeLimits(t.limits));
  if (!open) {
    return <div class="row">
      <button type="button" class="btn small" onClick={() => setOpen(true)}>Resume…</button>
    </div>;
  }
  return <div class="stack resume-box">
    <LimitFields limits={limits} onChange={setLimits} prefix={'r-' + t.id} />
    <div class="row end">
      <button type="button" class="btn small" onClick={() => setOpen(false)}>Cancel</button>
      <button type="button" class="btn small primary" onClick={() => act(api.resumeTask(t.id, limits))}>
        Resume
      </button>
    </div>
  </div>;
}

function NewTask({ onAdded }: { onAdded: () => unknown }) {
  const [title, setTitle] = useState('');
  const [goal, setGoal] = useState('');
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);

  const submit = async (e: Event) => {
    e.preventDefault();
    if (saving) return;
    setSaving(true);
    try {
      await api.addTask(title, goal);
      setTitle('');
      setGoal('');
      setError('');
      await onAdded();
    } catch (err) {
      setError(message(err));
    } finally {
      setSaving(false);
    }
  };

  return <article class="card pad stack self-start">
    <div class="row">
      <span class="tile"><Icon name="plus" /></span>
      <div>
        <span class="eyebrow">New background task</span>
        <h3>Set the goal</h3>
      </div>
    </div>
    <form class="stack" onSubmit={submit}>
      <div class="field">
        <label for="new-task-title">Title</label>
        <input
          id="new-task-title"
          placeholder="e.g. Research launch messaging"
          value={title}
          onInput={e => setTitle((e.target as HTMLInputElement).value)}
        />
      </div>
      <div class="field">
        <label for="new-task-goal">What should it do?</label>
        <textarea
          id="new-task-goal"
          rows={3}
          placeholder="What should Atlas finish, and what should the report contain?"
          value={goal}
          onInput={e => setGoal((e.target as HTMLTextAreaElement).value)}
        />
      </div>
      {error && <div role="alert" class="errorline">
        <Icon name="alert" />
        <span>{error}</span>
      </div>}
      <p class="hint">
        It goes to “To start” first, where you can set its limits and extra folders. It still asks you
        before changes, just as in a conversation.
      </p>
      <button type="submit" class="btn primary wide" disabled={saving}>
        {saving ? 'Adding…' : 'Add to “To start”'}
      </button>
    </form>
  </article>;
}
