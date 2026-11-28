import { useEffect, useRef, useState } from 'preact/hooks';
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
  return <section class="live-output" aria-label="Command output as it runs">
    <header>
      <span>
        <span class="badge ask">Running</span>
        {startedAt !== undefined && <> · <span class="live-time">{elapsed(now - startedAt)}</span></>}
        {command ? <> · <code>{command}</code></> : afterReload ? ' · a command' : null}
      </span>
      <span class="live-actions">
        <button type="button" aria-expanded={!hidden} onClick={() => setHidden(h => !h)}>
          {hidden ? 'Show output' : 'Hide output'}
        </button>
        <button type="button" class="danger" disabled={stopping} onClick={onStop}>
          {stopping ? 'Stopping…' : 'Stop'}
        </button>
      </span>
    </header>
    {!hidden && <>
      {afterReload && <p class="live-note">Earlier output isn't shown after a reload. New output appears here.</p>}
      <pre
        ref={box}
        class="live-text"
        onScroll={e => {
          const el = e.currentTarget;
          pinned.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
        }}
      >{output?.parts.map((p, i) => <span key={i} class={p.stream === 'stderr' ? 'live-stderr' : undefined}>
        {p.text}
      </span>)}</pre>
      {output?.stderr && <p class="live-note">Lines in red came from the command's error output.</p>}
      {output?.skipped && <p class="live-note">Some output went by too fast to show here.</p>}
      <p class="live-note">Arrives as it runs. Keeps the last 16 KB, with secrets hidden as usual.</p>
    </>}
  </section>;
}
