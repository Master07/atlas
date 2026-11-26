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
  id: string;
  tool?: string;
  args?: Data;
  risk?: string;
  reason?: string;
  question?: string;
  preview?: string;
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
export interface Queues {
  live: Approval[];
  jobs: Approval[];
  memory: Approval[];
}
export interface Skill {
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
}
export interface Envelope {
  id: number;
  kind: string;
  session_id: string | null;
  data: Data;
}
