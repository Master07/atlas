// Background tasks (P5a): proposals you can change and start, tasks at work with Stop, and their reports.
import { useEffect, useState } from 'preact/hooks';
import { api } from './api';
import { Markdown } from './Markdown';
import { toolName } from './ToolLanguage';
import type { Task, TaskLimits } from './types';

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

function money(n: number) {
  return '$' + (n < 0.01 && n > 0 ? n.toFixed(4) : n.toFixed(2));
}

function message(e: unknown) {
  return e instanceof Error ? e.message : 'That didn’t work. Try again.';
}

export function Tasks({ tick }: { tick: number }) {
  const [tasks, setTasks] = useState<Task[] | null>(null);
  const [error, setError] = useState('');
  const refresh = () => api.tasks().then(r => setTasks(r.tasks)).catch(e => setError(message(e)));
  useEffect(() => { void refresh(); }, [tick]);
  if (tasks === null) return error ? <p role="alert">{error}</p> : <p>Loading tasks…</p>;
  const proposed = tasks.filter(t => t.state === 'proposed');
  const active = tasks.filter(t => ['queued', 'running', 'waiting'].includes(t.state));
  const finished = tasks.filter(t => ['done', 'stopped', 'failed'].includes(t.state));
  const act = (work: Promise<unknown>) => work.then(() => { setError(''); return refresh(); })
    .catch(e => setError(message(e)));
  return <div class="tasks">
    {error && <p role="alert" class="error">{error}</p>}
    <NewTask onAdded={refresh} />
    <section aria-label="Proposed tasks">
      <h2>To start</h2>
      {proposed.length === 0 ? <p class="empty">No tasks waiting to start. Ask Atlas for something to do in the
        background, or add one above.</p> : proposed.map(t => <Proposal key={t.id} task={t} act={act} />)}
    </section>
    <section aria-label="Tasks at work">
      <h2>At work</h2>
      {active.length === 0 ? <p class="empty">Nothing is running.</p> : active.map(t =>
        <article class="task" key={t.id}>
        <TaskHeading task={t} />
        <p class="task-progress">
          {t.steps} of {t.limits.steps} steps · {money(t.cost_usd)} of {money(t.limits.spend_usd)}
          {!t.cost_complete && ' (estimate incomplete)'}
          {t.last_step && <> · last step: {toolName(t.last_step).toLowerCase()}</>}
        </p>
        {t.state === 'waiting' && <p><a href="#approvals">Answer it in Waiting for you</a></p>}
        <div class="task-actions">
          {t.session_id && <a href={'#chat/' + t.session_id}>Open conversation</a>}
          <StopButton id={t.id} act={act} />
        </div>
      </article>)}
    </section>
    <section aria-label="Finished tasks">
      <h2>Finished</h2>
      {finished.length === 0 ? <p class="empty">No finished tasks yet.</p> : finished.map(t =>
        <article class="task" key={t.id}>
        <TaskHeading task={t} />
        {t.reason && <p class="task-reason">{t.reason}</p>}
        {t.report && <details open={t.state === 'done'}><summary>Report</summary><Markdown text={t.report} /></details>}
        <p class="task-progress">
          {t.steps} steps · {money(t.cost_usd)}{!t.cost_complete && ' (estimate incomplete)'}
        </p>
        <div class="task-actions">
          {t.session_id && <a href={'#chat/' + t.session_id}>Open conversation</a>}
          {t.state === 'stopped' && <ResumeButton task={t} act={act} />}
          <button onClick={() => act(api.clearTask(t.id))}>Clear from list</button>
        </div>
      </article>)}
    </section>
  </div>;
}

function StopButton({ id, act }: { id: string; act: (w: Promise<unknown>) => Promise<unknown> }) {
  // A model reply already being written can't be cut off, so a stop can take a few seconds to land.
  const [stopping, setStopping] = useState(false);
  return <button disabled={stopping} onClick={() => { setStopping(true); void act(api.stopTask(id)); }}>
    {stopping ? 'Stopping…' : 'Stop'}
  </button>;
}

function TaskHeading({ task: t }: { task: Task }) {
  return <div class="task-heading">
    <h3>{t.title}</h3>
    <span class={'task-state ' + t.state}>{STATE[t.state]}</span>
  </div>;
}

function LimitFields({ limits, onChange, prefix }: {
  limits: TaskLimits;
  onChange: (l: TaskLimits) => void;
  prefix: string;
}) {
  const set = (key: keyof TaskLimits) => (e: Event) =>
    onChange({ ...limits, [key]: Number((e.target as HTMLInputElement).value) });
  return <div class="task-limits">
    <label for={prefix + '-minutes'}>Time limit (minutes)
      <input id={prefix + '-minutes'} type="number" min="1" max="480" value={limits.minutes} onInput={set('minutes')} />
    </label>
    <label for={prefix + '-steps'}>Most steps
      <input id={prefix + '-steps'} type="number" min="1" max="500" value={limits.steps} onInput={set('steps')} />
    </label>
    <label for={prefix + '-spend'}>Spending cap ($)
      <input id={prefix + '-spend'} type="number" min="0" max="50" step="0.5" value={limits.spend_usd}
        onInput={set('spend_usd')} />
    </label>
  </div>;
}

function Proposal({ task: t, act }: { task: Task; act: (w: Promise<unknown>) => Promise<unknown> }) {
  const [limits, setLimits] = useState<TaskLimits>(t.limits);
  const [folders, setFolders] = useState(t.folders.join('\n'));
  const [checking, setChecking] = useState(false);
  const start = () => act(api.startTask(t.id, {
    limits, folders: folders.split('\n').map(f => f.trim()).filter(Boolean)
  }));
  return <article class="task proposal">
    <TaskHeading task={t} />
    {t.outside && <p class="task-warning" role="note">Suggested after reading outside content (a page, file or
      command output). Check the goal before you start it.</p>}
    <p class="task-goal">{t.goal}</p>
    <LimitFields limits={limits} onChange={setLimits} prefix={'p-' + t.id} />
    <label for={'p-' + t.id + '-folders'}>Extra folders it may write to (one per line, optional). It always
      writes freely in its own folder; anywhere else asks you.
      <textarea id={'p-' + t.id + '-folders'} rows={2} value={folders}
        onInput={e => setFolders((e.target as HTMLTextAreaElement).value)} />
    </label>
    {checking ? <div class="task-actions" role="group" aria-label="Check before starting">
      <p class="task-warning">This task was suggested after Atlas read outside content. Is the goal above really
        what you want?</p>
      <button class="primary" onClick={start}>Start anyway</button>
      <button onClick={() => setChecking(false)}>Cancel</button>
    </div> : <div class="task-actions">
      <button class="primary" onClick={() => (t.outside ? setChecking(true) : void start())}>Start</button>
      <button onClick={() => act(api.discardTask(t.id))}>Discard</button>
    </div>}
  </article>;
}

function ResumeButton({ task: t, act }: { task: Task; act: (w: Promise<unknown>) => Promise<unknown> }) {
  const [open, setOpen] = useState(false);
  const [limits, setLimits] = useState<TaskLimits>(t.limits);
  if (!open) return <button onClick={() => setOpen(true)}>Resume…</button>;
  return <div class="task-resume">
    <LimitFields limits={limits} onChange={setLimits} prefix={'r-' + t.id} />
    <button class="primary" onClick={() => act(api.resumeTask(t.id, limits))}>Resume</button>
    <button onClick={() => setOpen(false)}>Cancel</button>
  </div>;
}

function NewTask({ onAdded }: { onAdded: () => unknown }) {
  const [title, setTitle] = useState('');
  const [goal, setGoal] = useState('');
  const [error, setError] = useState('');
  return <details class="new-task">
    <summary>Add a task yourself</summary>
    <label for="new-task-title">Title<input id="new-task-title" value={title}
      onInput={e => setTitle((e.target as HTMLInputElement).value)} /></label>
    <label for="new-task-goal">What should it do?<textarea id="new-task-goal" rows={3} value={goal}
      onInput={e => setGoal((e.target as HTMLTextAreaElement).value)} /></label>
    {error && <p role="alert" class="error">{error}</p>}
    <button onClick={() => api.addTask(title, goal)
      .then(() => { setTitle(''); setGoal(''); setError(''); return onAdded(); })
      .catch(e => setError(message(e)))}>Add to To start</button>
  </details>;
}
