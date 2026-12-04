import type {
  Data, Session, Message, Queues, Skill, SkillDetail, UsageSummary, BrowserState, BrowserSite, Task, TaskLimits,
  LifecycleState
} from './types';
export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}
let credentialEpoch = 0;
export async function request<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  if (path === 'login' || path === 'logout') credentialEpoch++;
  const epoch = credentialEpoch;
  const response = await fetch('/api/' + path, {
    method,
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json'
    },
    ...(body === undefined ? {} : {
      body: JSON.stringify(body)
    })
  });
  const payload = response.status === 204 ? undefined : await response.json().catch(error => {
    if (response.ok) throw error;
    return {};
  });
  if (epoch !== credentialEpoch) throw new DOMException('Obsolete request', 'AbortError');
  if (!response.ok) {
    if (response.status === 401) {
      credentialEpoch++;
      window.dispatchEvent(new CustomEvent('atlas:unauthorized', {detail: {path}}));
    }
    const message = response.status === 422
      ? 'The request was invalid. Check the inputs and try again.'
      : payload.detail || `Request failed (${response.status}). Try again.`;
    throw new ApiError(response.status, message);
  }
  return payload as T;
}
const name = (s: string) => encodeURIComponent(s);
export const api = {
  login: (token: string) => request('login', 'POST', {
    token
  }),
  logout: () => request('logout', 'POST'),
  health: () => request<Data>('health'),
  tools: () => request<{
    tools: Data[];
  }>('tools'),
  sessions: () => request<{
    sessions: Session[];
  }>('sessions'),
  session: (id: string) => request<{
    id: string;
    messages: Message[];
    running?: boolean;
  }>('sessions/' + name(id)),
  create: () => request<{
    id: string;
  }>('sessions', 'POST'),
  delete: (id: string) => request('sessions/' + name(id), 'DELETE'),
  run: (id: string, text: string) => request<{
    run_id: string;
  }>('sessions/' + name(id) + '/run', 'POST', {
    text
  }),
  stop: (id: string) => request<{
    stopped: boolean;
  }>('sessions/' + name(id) + '/stop', 'POST'),
  browserState: () => request<BrowserState>('browser/state'),
  takeOver: () => request<BrowserState>('browser/takeover', 'POST'),
  handBack: () => request<BrowserState>('browser/handback', 'POST'),
  closeBrowser: () => request<BrowserState>('browser/close', 'POST'),
  browserSites: () => request<{ sites: BrowserSite[] }>('browser/sites'),
  removeSite: (site: string) => request('browser/sites/' + name(site), 'DELETE'),
  legacyRun: (instruction: string) => request<{
    reply: string;
  }>('run', 'POST', {
    instruction
  }),
  reset: () => request('reset', 'POST'),
  lifecycle: () => request<LifecycleState>('lifecycle'),
  voice: () => request<{ on: boolean }>('voice'),
  suspendAtlas: (reason: string) => request<LifecycleState>('lifecycle/suspend', 'POST', { reason }),
  resumeAtlas: (reason: string) => request<LifecycleState>('lifecycle/resume', 'POST', { reason }),
  tasks: () => request<{ tasks: Task[]; max_running: number }>('tasks'),
  addTask: (title: string, goal: string) => request<Task>('tasks', 'POST', { title, goal }),
  startTask: (id: string, body: { limits?: TaskLimits; folders?: string[] }) =>
    request<Task>('tasks/' + name(id) + '/start', 'POST', body),
  stopTask: (id: string) => request<Task>('tasks/' + name(id) + '/stop', 'POST'),
  resumeTask: (id: string, limits?: TaskLimits) =>
    request<Task>('tasks/' + name(id) + '/resume', 'POST', limits ? { limits } : {}),
  discardTask: (id: string) => request<Task>('tasks/' + name(id) + '/discard', 'POST'),
  clearTask: (id: string) => request<Task>('tasks/' + name(id) + '/clear', 'POST'),
  approvals: () => request<Queues>('approvals'),
  decide: (id: string, decision: string, lines?: string[], proposal?: string) =>
    request('approvals/' + name(id), 'POST', {
      decision,
      ...(lines ? { lines } : {}),
      ...(proposal !== undefined ? { proposal_sha256: proposal } : {})
    }),
  memoryNever: () => request<{ entries: { id: string; text: string }[] }>('memory/never'),
  memoryNeverRemove: (id: string) => request('memory/never/' + name(id), 'DELETE'),
  usage: (days: number) => request<UsageSummary>('usage?' + new URLSearchParams({
    days: String(days)
  })),
  audit: (filters: Record<string, string>) => request<{
    records: Data[];
  }>('audit?' + new URLSearchParams(filters)),
  auditExport: async () => {
    const response = await fetch('/api/audit/export', { credentials: 'same-origin' });
    if (!response.ok) {
      throw new ApiError(response.status, response.status === 403
        ? 'Do this on your computer.'
        : 'The activity export could not be downloaded.');
    }
    const text = await response.text();
    const match = /filename="([^"]+)"/.exec(response.headers.get('Content-Disposition') || '');
    return { name: match?.[1] || 'activity.csv', text };
  },
  skills: () => request<{
    skills: Skill[];
  }>('skills'),
  skill: (s: string) => request<SkillDetail>('skills/' + name(s)),
  version: (s: string, v: string) => request<SkillDetail>('skills/' + name(s) + '/versions/' + name(v)),
  toggle: (s: string, enabled: boolean, version?: number) =>
    request('skills/' + name(s) + '/' + (enabled ? 'enable' : 'disable'), 'POST',
      enabled && version !== undefined ? {confirm: true, version} : undefined),
  test: (s: string, inputs: Data) => request<{
    dry_run: boolean;
    steps: Data[];
  }>('skills/' + name(s) + '/test', 'POST', {
    inputs
  }),
  memory: () => request<{
    text: string;
    size: number;
    proposal_pending: boolean;
    note?: string;
  }>('memory'),
  jobs: () => request<{
    jobs: Data[];
    note?: string;
  }>('jobs'),
  phoneStatus: () => request<{
    on: boolean; address: string | null; caller: string;
    phones: { name: string; added: number; last_used: number }[];
  }>('phone/status'),
  phonePairing: () => request<{ code: string; address: string; expires_in: number }>('phone/pairing', 'POST', {}),
  phonePair: (code: string, name: string) => request<{ ok: boolean }>('phone/pair', 'POST', { code, name }),
  phoneRemove: (phoneName: string) => request('phone/phones/' + name(phoneName), 'DELETE'),
  pushKey: () => request<{ public_key: string }>('phone/push/key'),
  pushSubscribe: (sub: unknown) =>
    request('phone/push/subscribe', 'POST', sub as Record<string, unknown>),
  policy: () => request<Data>('policy'),
  fieldtest: () => request<{
    summary: Data;
    no_results: boolean;
  }>('fieldtest/summary'),
  // Voice in the cockpit (phase 8): the raw recording is the body; the answer is the text, unsent.
  transcribe: async (recording: Blob): Promise<{ text: string; seconds: number }> => {
    const epoch = credentialEpoch;
    const response = await fetch('/api/voice/transcribe', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': recording.type || 'audio/webm' },
      body: recording
    });
    const payload = await response.json().catch(() => ({}));
    if (epoch !== credentialEpoch) throw new DOMException('Obsolete request', 'AbortError');
    if (!response.ok) {
      // The same as request(): a 401 means the session is gone, so ask the person to sign in or
      // pair again and expire every request in flight from before.
      if (response.status === 401) {
        credentialEpoch++;
        window.dispatchEvent(new CustomEvent('atlas:unauthorized', {detail: {path: 'voice/transcribe'}}));
      }
      throw new ApiError(response.status, payload.detail || 'Atlas couldn’t use that recording. Try again.');
    }
    return payload as { text: string; seconds: number };
  }
};
export async function consumeFragment() {
  let token = new URLSearchParams(location.hash.slice(1)).get('token');
  if (token !== null) {
    history.replaceState(null, '', location.pathname + location.search);
    try {
      await api.login(token);
    } finally {
      token = null;
    }
  }
}
