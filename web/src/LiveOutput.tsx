import { useEffect, useRef, useState } from 'preact/hooks';
import { Icon } from './Icons';
import type { LiveOutput } from './types';

// 42 s → "0:42"; 3,903 s → "1:05:03".
export function elapsed(ms: number) {
  const total = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(total / 3600);
  const m = Math.floor(total / 60) % 60;
  const s = String(total % 60).padStart(2, '0');
  return h ? `${h}:${String(m).padStart(2, '0')}:${s}` : `${m}:${s}`;
}

// A running command's output, as it arrives. The command and its output are the user's
// data and are shown exactly as they are; only Atlas's own words are plain English.
export function LivePane({
  command,
  output,
  startedAt,
  afterReload = false,
  stopping,
  onStop
}: {
  command?: string;
  output?: LiveOutput;
  startedAt?: number;
  afterReload?: boolean;
  stopping: boolean;
  onStop: () => void;
}) {
  const [hidden, setHidden] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const box = useRef<HTMLPreElement>(null);
  const pinned = useRef(true);
  useEffect(() => {
    if (startedAt === undefined) {
      return;
    }
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [startedAt]);
  useEffect(() => {
    const el = box.current;
    if (el && pinned.current) {
      el.scrollTop = el.scrollHeight;
    }
  }, [output, hidden]);
  const parts = Array.isArray(output?.parts) ? output.parts : [];
  return <section class="live live-output" aria-label="Command output as it runs">
    <div class="row between">
      <div class="row">
        <span class="tile info"><Icon name="term" /></span>
        <div>
          <strong>Running a program</strong>
          {command
            ? <div class="muted mono">{command}</div>
            : afterReload
              ? <div class="muted">A program started before reload</div>
              : null}
        </div>
      </div>
      <div class="row">
        <span class="pill info">
          Running{startedAt !== undefined && <> · <span class="live-time">{elapsed(now - startedAt)}</span></>}
        </span>
        <button
          type="button"
          class="btn small"
          aria-expanded={!hidden}
          onClick={() => setHidden(h => !h)}
        >
          {hidden ? 'Show output' : 'Hide output'}
        </button>
        <button
          type="button"
          class="btn small danger"
          disabled={stopping}
          onClick={onStop}
        >
          <Icon name="stop" />{stopping ? 'Stopping…' : 'Stop'}
        </button>
      </div>
    </div>
    {!hidden && <>
      {afterReload && <p class="hint live-note">
        Earlier output isn't shown after a reload. New output appears here.
      </p>}
      <pre
        ref={box}
        class="code live-text"
        onScroll={e => {
          const el = e.currentTarget;
          pinned.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
        }}
      >{parts.map((p, i) => <span key={i} class={p.stream === 'stderr' ? 'err live-stderr' : undefined}>
        {p.text}
      </span>)}</pre>
      {output?.stderr && <p class="hint live-note">Lines in red came from the command's error output.</p>}
      {output?.skipped && <p class="hint live-note">Some output went by too fast to show here.</p>}
      <p class="hint live-note">Arrives as it runs. Keeps the last 16 KB, with secrets hidden as usual.</p>
    </>}
  </section>;
}
