export type Data = Record<string, unknown>;
export interface Message {
  message_index?: number;
  role: string;
  text: string;
  call_id?: string;
  tool_calls?: {
    id: string;
    tool: string;
    args: Data;
  }[];
}
export interface Session {
  id: string;
  title: string;
  updated: number;
  message_count: number;
}
export interface Approval {
  // A background task's request (P5a): which task asked.
  task_id?: string | null;
  task_title?: string;
  kind?: '' | 'tool_propose' | 'learned_call' | 'tool_operation'
    | 'browser_action' | 'browser_site' | 'memory_proposal';
  // Atlas's own browser (P4e): the page, the outlined screenshot's name, and why it needs care.
  browser_url?: string;
  screenshot?: string;
  always_ask?: string;
  input_descriptions?: Record<string, string>;
  display_name?: string;
  operation?: string;
  target?: string;
  in_workspace?: boolean;
  content?: string;
  content_truncated?: boolean;
  manifest?: Manifest;
  os_sandbox?: Sandbox;
  description?: string;
  code?: string;
  id: string;
  tool?: string;
  job_name?: string;
  args?: Data;
  risk?: string;
  reason?: string;
  question?: string;
  preview?: string;
  proposal_sha256?: string;
  /** Server numbers for "Never suggest this". The card keeps n as sent. */
  memory_lines?: { n: number; label: string }[];
  grantable?: boolean;
  created_at?: number;
  expires_at?: number;
  session_id?: string;
  tainted?: boolean;
  tainted_args?: string[];
  query_has_tainted_text?: boolean;
  url_parts?: Record<string, {
    scheme: string;
    host: string;
    port: number | null;
    path: string;
    query: [string, string][];
  }>;
  [key: string]: unknown;
}
export interface BrowserState {
  open: boolean;
  taken_over: boolean;
  url: string | null;
  closed_by_you?: boolean;
  // A human check is on screen: you complete it in Atlas's window, and Atlas carries on by itself.
  waiting_for_you?: boolean;
}
export interface BrowserSite {
  site: string;
  level: 'read' | 'act';
}
export interface Queues {
  live: Approval[];
  jobs: Approval[];
  memory: Approval[];
  note?: string;
}
export interface Manifest {
  hosts: string[];
  programs: string[];
  read_paths: string[];
  write_paths: string[];
}
export interface Sandbox { state: 'on' | 'off' | 'unavailable'; reason: string; }
export interface SkillDetail {
  rendered: string;
  versions?: number[];
  kind?: 'steps' | 'tool';
  name?: string;
  description?: string;
  version?: number;
  date?: string;
  enabled?: boolean;
  manifest?: Manifest;
  code?: string;
  os_sandbox?: Sandbox;
}
export interface Skill {
  kind?: 'steps' | 'tool';
  ever_enabled?: boolean;
  name: string;
  description: string;
  version: number | null;
  enabled: boolean;
  available: boolean;
  reason: string;
  triggers: unknown;
  allowed_tools: string[];
  error?: string | null;
}
export interface ToolEvent {
  call_id: string;
  tool: string;
  args: Data;
  ok?: boolean;
  duration_ms?: number;
  output?: string;
  truncated?: boolean;
  // When this page saw the call start (its own clock), for the running timer.
  seen_at?: number;
}
// A running call's output as it arrives: the newest text, in order, by stream.
export interface LiveOutput {
  parts: { stream: 'stdout' | 'stderr'; text: string }[];
  seq: number;
  skipped: boolean;
  stderr: boolean;
}
export interface Envelope {
  id: number;
  kind: string;
  session_id: string | null;
  data: Data;
}
export interface UsageBucket {
  calls: number;
  input: number;
  cached: number;
  output: number;
  reasoning: number;
  cost_usd: number | null;
  cost_complete: boolean;
}
export interface UsageSummary {
  days: number;
  total: UsageBucket;
  by_day: (UsageBucket & { day: string })[];
  models: (UsageBucket & { model: string; local: boolean; priced: boolean })[];
  sources: (UsageBucket & { source: string })[];
  sessions: (UsageBucket & { session_id: string; last_ts: number })[];
}

// A background task (P5a).
export interface TaskLimits {
  minutes: number;
  steps: number;
  spend_usd: number;
}
export interface Task {
  id: string;
  title: string;
  goal: string;
  folders: string[];
  limits: TaskLimits;
  state: 'proposed' | 'queued' | 'running' | 'waiting' | 'done' | 'stopped' | 'failed' | 'discarded';
  session_id: string | null;
  created: number;
  started: number | null;
  ended: number | null;
  steps: number;
  cost_usd: number;
  cost_complete: boolean;
  report: string;
  reason: string;
  last_step: string;
  outside: boolean;
}

// Suspend (lifecycle L1) and read-only offboarding status (lifecycle L2).
export interface OffboardingStatus {
  active: boolean;
  complete: boolean;
  status: string;
  reason: string;
}
export interface LifecycleState {
  suspended: boolean;
  since: number | null;
  reason: string;
  by: string;
  trigger: string;
  budget: { budget_usd: number; spend_usd: number; complete: boolean; warn: boolean; reached: boolean;
    warn_at?: number; warn_usd?: number };
  offboarding?: OffboardingStatus;
}
