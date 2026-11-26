import type { Envelope, Message, ToolEvent, Approval } from './types';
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
  running: {}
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
      [id]: [...(s.tools[id] || []), d as unknown as ToolEvent]
    };
  }
  if (e.kind === 'tool_end') {
    n.tools = {
      ...s.tools,
      [id]: (s.tools[id] || []).map(t => t.call_id === d.call_id ? {
        ...t,
        ...d
      } : t)
    };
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
      'run_started', 'message', 'tool_start', 'tool_end', 'skill_start', 'skill_end',
      'approval', 'approval_resolved', 'done', 'error', 'lagged'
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
