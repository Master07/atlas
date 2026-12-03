import { Icon, type IconName } from './Icons';
import type { Data, Session } from './types';

type Starter = {
  icon: IconName;
  tile: string;
  title: string;
  sub: string;
  fill?: string;
  teach?: boolean;
};

const STARTERS: Starter[] = [
  {
    icon: 'file',
    tile: '',
    title: 'Summarise my files',
    sub: 'Reads only; changes nothing',
    fill: 'Summarise the files in my workspace folder.'
  },
  {
    icon: 'skill',
    tile: 'info',
    title: 'Teach Atlas a skill',
    sub: 'Do it once together, then save it',
    teach: true
  },
  {
    icon: 'globe',
    tile: 'ok',
    title: 'Look something up',
    sub: 'Searches the web and shows sources',
    fill: 'Look up '
  },
  {
    icon: 'clock',
    tile: 'warn',
    title: 'Plan my week',
    sub: 'From notes you point it to',
    fill: 'Plan my week from '
  }
];

function formatSessionWhen(updated?: number): string {
  if (typeof updated !== 'number' || !Number.isFinite(updated) || updated <= 0) {
    return '';
  }
  const date = new Date(updated * 1000);
  if (Number.isNaN(date.getTime())) return '';
  const now = new Date();
  const sameDay = date.getFullYear() === now.getFullYear()
    && date.getMonth() === now.getMonth()
    && date.getDate() === now.getDate();
  if (sameDay) {
    return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
  }
  return date.toLocaleDateString([], { day: 'numeric', month: 'short' });
}

export function Home({
  policy,
  sessions,
  runningSessions,
  suspended,
  onFill,
  onTeach
}: {
  policy: Data;
  sessions: Session[];
  runningSessions: Record<string, boolean>;
  suspended: boolean;
  onFill: (text: string) => void;
  onTeach: () => void;
}) {
  const workspace = typeof policy?.workspace_display === 'string' && policy.workspace_display.trim()
    ? policy.workspace_display.trim()
    : typeof policy?.workspace === 'string' && policy.workspace.trim()
      ? policy.workspace.trim()
      : '';
  const recent = (Array.isArray(sessions) ? sessions : []).slice(0, 3);

  return <div class="welcome" id="home">
    <div class="stage">
      <div class="core">
        <div class={`being happy${suspended ? ' sleep' : ''}`} aria-hidden="true">
          <span /><span />
        </div>
        <span class="eyebrow">Your space is ready</span>
        <h2>What shall we work on?</h2>
        <p class="muted">
          Atlas works in {workspace ? <code>{workspace}</code> : 'your workspace folder'}. It shows each
          step, and asks you before it changes a file, runs a program or acts on a website.
        </p>
        {recent.length > 0 && <div class="recents" aria-label="Recent conversations">
          <span class="eyebrow">Recent conversations</span>
          {recent.map(s => <a key={s.id} href={'#chat/' + s.id}>
            <Icon name="chat" />
            <span class="recent-title">{s.title || 'New conversation'}</span>
            <small>{runningSessions?.[s.id] ? 'working now' : formatSessionWhen(s.updated)}</small>
          </a>)}
        </div>}
      </div>

      <div class="starters">
        {STARTERS.map(item => <button
          key={item.title}
          class="starter"
          type="button"
          onClick={() => (item.teach ? onTeach() : onFill(item.fill || ''))}
        >
          <span class={item.tile ? `tile ${item.tile}` : 'tile'}>
            <Icon name={item.icon} />
          </span>
          <span>
            <strong>{item.title}</strong>
            <br />
            <span class="faint">{item.sub}</span>
          </span>
        </button>)}
      </div>
    </div>
  </div>;
}
