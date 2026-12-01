import type { Envelope, Message, ToolEvent, Approval, LiveOutput, BrowserState, LifecycleState } from './types';
export interface Live {
  completed: Approval[];
  timeline: Record<string, Envelope[]>;
  last: number;
  reload: number;
  messages: Record<string, Message[]>;
  tools: Record<string, ToolEvent[]>;
  markers: Record<string, string[]>;
  approvals: Approval[];
  decisions: Record<string, string>;
  running: Record<string, boolean>;
  // Per session, per running call: the output that has arrived so far.
  output: Record<string, Record<string, LiveOutput>>;
  // Atlas's own browser (P4e): open, closed, or in your hands. Null until an event says.
  browser: BrowserState | null;
  // Background tasks (P5a): bumped on every task change, and the latest task that ended.
  taskTick: number;
  taskFinished: { id: string; title: string; state: string; reason: string } | null;
  // Suspend (lifecycle L1): the latest state the server announced.
  lifecycle: LifecycleState | null;
}
// How much live output a card keeps: the newest 16 KB.
export const LIVE_LIMIT = 16384;
export function appendLive(prev: LiveOutput | undefined, d: Record<string, unknown>): LiveOutput {
  const seq = Number(d.seq);
  if (prev && seq <= prev.seq) {
    return prev;
  }
  const stream = d.stream === 'stderr' ? 'stderr' : 'stdout';
  const text = String(d.text ?? '');
  const parts = [...(prev?.parts || [])];
  const joined = (parts.length ? '\n' : '') + text;
  const last = parts[parts.length - 1];
  if (last && last.stream === stream) {
    parts[parts.length - 1] = { stream, text: last.text + joined };
  } else {
    parts.push({ stream, text: joined });
  }
  let size = parts.reduce((n, p) => n + p.text.length, 0);
  while (size > LIVE_LIMIT && parts.length) {
    const over = size - LIVE_LIMIT;
    if (parts[0].text.length <= over) {
      size -= parts[0].text.length;
      parts.shift();
    } else {
      parts[0] = { ...parts[0], text: parts[0].text.slice(over) };
      size -= over;
    }
  }
  return {
    parts,
    seq,
    skipped: Boolean(prev?.skipped) || Number(d.skipped_bytes) > 0,
    stderr: Boolean(prev?.stderr) || stream === 'stderr'
  };
}
export const initial: Live = {
  completed: [],
  timeline: {},
  last: 0,
  reload: 0,
  messages: {},
  tools: {},
  markers: {},
  approvals: [],
  decisions: {},
  running: {},
  output: {},
  browser: null,
  taskTick: 0,
  taskFinished: null,
  lifecycle: null
};
export function reduce(s: Live, e: Envelope): Live {
  if (e.kind === 'reconnected') {
    return {
      ...initial,
      reload: s.reload + 1
    };
  }
  if (e.kind === 'lagged') {
    return {
      ...s,
      reload: s.reload + 1
    };
  }
  if (e.id <= s.last) {
    return s;
  }
  const n = {
    ...s,
    last: e.id
  };
  const id = e.session_id || '';
  const d = e.data;
  if (['message', 'tool_start', 'skill_start', 'skill_end', 'error'].includes(e.kind)) {
    n.timeline = {
      ...s.timeline,
      [id]: [...(s.timeline[id] || []), e]
    };
  }
  if (e.kind === 'message') {
    n.messages = {
      ...s.messages,
      [id]: [...(s.messages[id] || []), d as unknown as Message]
    };
  }
  if (e.kind === 'run_started') {
    n.running = {
      ...s.running,
      [id]: true
    };
  }
  if (e.kind === 'tool_start') {
    n.tools = {
      ...s.tools,
      [id]: [...(s.tools[id] || []), { ...d, seen_at: Date.now() } as unknown as ToolEvent]
    };
  }
  if (e.kind === 'browser_state') {
    n.browser = d as unknown as BrowserState;
  }
  if (e.kind === 'lifecycle') {
    n.lifecycle = d as unknown as LifecycleState;
  }
  if (e.kind === 'task') {
    n.taskTick = (s.taskTick || 0) + 1;
  }
  if (e.kind === 'task_finished') {
    n.taskTick = (s.taskTick || 0) + 1;
    n.taskFinished = d as unknown as Live['taskFinished'];
  }
  if (e.kind === 'tool_output') {
    const call = String(d.call_id);
    const mine = s.output[id] || {};
    const next = appendLive(mine[call], d);
    if (next !== mine[call]) {
      n.output = { ...s.output, [id]: { ...mine, [call]: next } };
    }
  }
  if (e.kind === 'tool_end') {
    n.tools = {
      ...s.tools,
      [id]: (s.tools[id] || []).map(t => t.call_id === d.call_id ? {
        ...t,
        ...d
      } : t)
    };
    if (s.output[id]?.[String(d.call_id)]) {
      const rest = { ...s.output[id] };
      delete rest[String(d.call_id)];
      n.output = { ...s.output, [id]: rest };
    }
  }
  if (e.kind === 'skill_start' || e.kind === 'skill_end') {
    n.markers = {
      ...s.markers,
      [id]: [...(s.markers[id] || []), `${e.kind === 'skill_start' ? 'Started' : 'Finished'} skill · ${d.name}`]
    };
  }
  if (e.kind === 'approval') {
    n.approvals = [...s.approvals.filter(a => a.id !== d.id), d as unknown as Approval];
    n.reload = s.reload + 1;
  }
  if (e.kind === 'approval_resolved') {
    n.completed = [...s.completed, ...s.approvals.filter(a => a.id === d.id)];
    n.approvals = s.approvals.filter(a => a.id !== d.id);
    n.decisions = {
      ...s.decisions,
      [String(d.id)]: String(d.decision)
    };
    n.reload = s.reload + 1;
  }
  if (e.kind === 'done' || e.kind === 'error') {
    n.running = {
      ...s.running,
      [id]: false
    };
    n.reload = s.reload + 1;
  }
  return n;
}
export function connect(
  receive: (e: Envelope) => void,
  reload: () => void,
  unauthorized: () => void,
  connection: (unavailable: boolean) => void = () => {}
) {
  let source: EventSource | undefined;
  let timer: ReturnType<typeof setTimeout>;
  let stopped = false;
  let delay = 1000;
  let opened = false;
  let failures = 0;
  const start = () => {
    if (stopped) {
      return;
    }
    source = new EventSource('/api/events');
    source.onopen = () => {
      if (stopped) return;
      failures = 0;
      connection(false);
      if (opened) {
        reload();
      }
      opened = true;
      delay = 1000;
    };
    const kinds = [
      'run_started', 'message', 'tool_start', 'tool_output', 'tool_end', 'skill_start', 'skill_end', 'browser_state',
      'task', 'task_finished', 'lifecycle', 'approval', 'approval_resolved', 'done', 'error', 'lagged'
    ];
    for (const kind of kinds) source.addEventListener(kind, event => {
      if (stopped) return;
      if (event instanceof MessageEvent) {
        try {
          receive(JSON.parse(event.data));
        } catch {
          reload();
        }
      }
    });
    // The server has a named SSE event called `error` (an agent/model
    // failure, carried as data for the `error` listener above). A real
    // browser's EventSource also fires its own built-in `error` event, as a
    // plain Event with no `data`, when the connection itself fails — and
    // both dispatch through this same `onerror` handler. A MessageEvent here
    // means the named server event already reached `receive()` above; it is
    // not a connection failure, so skip the reconnect logic below for it.
    source.onerror = (event?: Event) => {
      if (event instanceof MessageEvent) return;
      if (stopped) return;
      failures++;
      if (failures >= 3) {
        connection(true);
      }
      source?.close();
      fetch('/api/health', {
        credentials: 'same-origin'
      }).then(r => {
        if (!stopped && r.status === 401) {
          unauthorized();
        }
      }).catch(() => {});
      reload();
      timer = setTimeout(start, delay);
      delay = Math.min(delay * 2, 30000);
    };
  };
  start();
  return () => {
    stopped = true;
    source?.close();
    clearTimeout(timer);
  };
}
