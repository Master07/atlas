import type { Envelope, Message } from './types';

// Preserve every saved position, replacing only entries actually present in the
// live tail. Missing stream events must never discard the rest of a snapshot.
export function timeline(messages: Message[], events: Envelope[]): Envelope[] {
  const indexes = new Set(events.filter(e => e.kind === 'message').map(e => e.data.message_index));
  const calls = new Set(events.filter(e => e.kind === 'tool_start').map(e => e.data.call_id));
  const saved = messages.flatMap((message, i) => {
    if (message.message_index !== undefined && indexes.has(message.message_index)) return [];
    if (message.call_id && (calls.has(message.call_id) || messages.some(m =>
      m.tool_calls?.some(t => t.id === message.call_id)))) return [];
    const tool_calls = message.tool_calls?.filter(t => !calls.has(t.id));
    if (message.tool_calls?.length && !tool_calls?.length && !message.text) return [];
    return [{id: -i - 1, kind: 'saved', session_id: null, data: {...message, tool_calls}} as Envelope];
  });
  const out: Envelope[] = [];
  let cursor = 0;
  let position = -1;
  for (const event of events) {
    const owner = event.kind === 'tool_start'
      ? messages.find(m => m.tool_calls?.some(t => t.id === event.data.call_id)) : undefined;
    const index = event.kind === 'message' ? event.data.message_index : owner?.message_index;
    if (typeof index === 'number') position = index;
    while (cursor < saved.length) {
      const index = saved[cursor].data.message_index;
      if (typeof index === 'number' && index >= position) break;
      out.push(saved[cursor++]);
    }
    out.push(event);
  }
  return [...out, ...saved.slice(cursor)];
}
