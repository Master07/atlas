# Cockpit API (P3a backend, P3b screens)

The Preact cockpit is served at `/` from committed Vite build files. Browser tests follow in P3c.
No endpoint invokes a tool directly or saves a skill. Runs, triggers and skill steps use the
agent loop and `decide()`. Shell output streams while a command runs (`tool_output`, P4b), and the
final output arrives in `tool_end`.

## Authentication and boundary

`atlas web` loads `web.token_env` (default `ATLAS_WEB_TOKEN`) from keyring, then env/.env.
If absent it generates `secrets.token_urlsafe(32)` and saves it with `set_secret`.
An unusable keyring gives an ephemeral token and a console notice. Tokens are required on loopback too.
The console prints `http://127.0.0.1:<port>/#token=...`. The fragment never reaches HTTP logs.
`--print-login` prints the stored login URL and exits. `--rotate-token` replaces the token before
serving. Restart/rotation invalidates all in-memory cookie sessions. With an unavailable keyring,
a printed ephemeral token is useful only for its running process.

The entry module reads `#token=` once and removes the fragment with `history.replaceState` before
loading the app or POSTing `{token}` to `/api/login`. Pasted-token inputs are cleared on submit.
Tokens are never stored in browser storage. A 401 from any API returns to the login screen. A successful
login returns `{ok:true}` and a random server-side `atlas_session` cookie: HttpOnly,
SameSite=Strict, Path=/, Secure for HTTPS. Maximum eight sessions; oldest idle sessions are
evicted. Idle expiry is 12 hours. The cookie never holds the token.

All `/api/*` except login require either the cookie or `Authorization: Bearer <token>`.
Bearer comparison is constant-time. Every request, including `/`, errors and OPTIONS, requires
exact Host `127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>`; an explicitly configured
non-loopback host and port is also accepted. No wildcard Host or proxy forwarding trust.

Cookie-authenticated POST/PUT/PATCH/DELETE and GET `/api/events` require exact Origin
`<request scheme>://<accepted Host>`. Missing/null Origin is rejected. Bearer clients can omit
Origin. Login requires JSON with the secret token; a form cannot log in. There is no CORS middleware
and no `Access-Control-Allow-*` header, including on OPTIONS.

Every response has CSP `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'
data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`,
`X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. API responses use
`Cache-Control: no-store`. The unauthenticated static build contains no conversation/configuration data.
There are no inline scripts, styles, event handlers, fonts or remote dependencies in the build.

`/` serves `web_ui/index.html` with `Cache-Control: no-store`. A missing build returns plain-text
503 with `cd web && npm run build` instructions. `/assets/{file}` serves existing packaged assets
with their content type and `Cache-Control: public, max-age=31536000, immutable`.
Traversal (including encoded paths), missing files, directories and symlinks escaping the asset
folder return 404. Both static routes pass the exact Host boundary and require no authentication.

## Routes and guards

Every row has the Host check and security headers. **Auth** means Bearer or cookie.
**Cookie Origin** is required only for cookie auth; Bearer calls do not require Origin.

| Route | Method | Authentication | Cookie Origin | Result |
|---|---|---|---|---|
| `/` | GET | none | no | Built HTML; no-store; 503 if absent |
| `/assets/{file}` | GET | none | no | Packaged static asset; immutable cache |
| `/api/login` | POST | token in JSON | no | `{ok}` and cookie |
| `/api/logout` | POST | Auth | yes | `{ok}`, deletes cookie/server session |
| `/api/health` | GET | Auth | no | `{ok,provider,model,policy,tools,jobs}` |
| `/api/tools` | GET | Auth | no | `{tools:[{name,risk,description,on_demand,on_demand_label}]}` (`on_demand` marks groups offered on request) |
| `/api/events` | GET | Auth | yes | SSE; optional `session`, `Last-Event-ID` |
| `/api/sessions` | POST | Auth | yes | `{id}` |
| `/api/sessions` | GET | Auth | no | `{sessions:[{id,created,updated,title,message_count}]}` |
| `/api/sessions/{id}` | GET | Auth | no | `{id,messages}` |
| `/api/sessions/{id}` | DELETE | Auth | yes | 204 |
| `/api/sessions/{id}/run` | POST | Auth | yes | `{text}` → 202 `{run_id}` |
| `/api/sessions/{id}/stop` | POST | Auth | yes | → `{stopped}`: true when a run was going. Kills a running command with its process group, declines a waiting approval, drops a model reply still on its way; the run ends with `done` (`stopped: true`) |
| `/api/run` | POST | Auth | yes | `{instruction}` → `{reply}`, synchronous compatibility |
| `/api/reset` | POST | Auth | yes | `{ok}`, clears default session history |
| `/api/approvals` | GET | Auth | no | `{live,jobs,memory,approvals}` |
| `/api/approvals/{id}` | POST | Auth | yes | `{decision:"allow"\|"session"\|"deny"\|"never"\|"allow_read", lines?}` → `{ok}`. `never` is only for a memory suggestion. `allow_read` is only for a website card that asks to act, and it grants reading. A phone gets 403 for both and nothing changes. |
| `/api/audit` | GET | Auth | no | `{records}`; optional `kind` (a listed kind of action, else 400) |
| `/api/audit/export` | GET | Auth | no | CSV download of the log without arguments. Computer only: a phone session gets 403 |
| `/api/usage` | GET | Auth | no | `?days=1..366` (default 30) → `{days,total,by_day,models,sources,sessions}` token counts and estimated cost |
| `/api/skills` | GET | Auth | no | `{skills}` |
| `/api/skills/{name}` | GET | Auth | no | `{rendered,versions}` |
| `/api/skills/{name}/versions/{version}` | GET | Auth | no | `{rendered,version}` |
| `/api/skills/{name}/enable` | POST | Auth | yes | tools: `{confirm:true,version:N}` → `{ok}`; missing confirmation/stale version: 409 |
| `/api/skills/{name}/disable` | POST | Auth | yes | `{ok}` |
| `/api/skills/{name}/test` | POST | Auth | yes | `{inputs}` → `{dry_run:true,steps}` |
| `/api/memory` | GET | Auth | no | `{text,size,proposal_pending}` |
| `/api/memory/never` | GET | Auth | no | `{entries:[{id,text}]}`. Secret-shaped text is masked. A phone may read it. |
| `/api/memory/never/{id}` | DELETE | Auth | yes | Removes one line. A phone gets 403 and the line stays. |
| `/api/jobs` | GET | Auth | no | `{jobs}`; each job gains `waiting`, the ids of its pending approvals |
| `/api/policy` | GET | Auth | no | effective policy, `workspace`, `sandbox` and plain `groups` over the exact lists, plus the config edit path |
| `/api/fieldtest/summary` | GET | Auth | no | `{dir,summary,no_results}` |
| `/api/browser/state` | GET | Auth | no | `{open,taken_over,url,closed_by_you}`; never starts the browser |
| `/api/browser/takeover` | POST | Auth | yes | you have the browser: nothing is blocked, Atlas's browser tools wait |
| `/api/browser/handback` | POST | Auth | yes | Atlas may use the browser again |
| `/api/browser/close` | POST | Auth | yes | closes Atlas's window |
| `/api/browser/sites` | GET | Auth | no | `{sites:[{site,level}]}`, level `read` or `act` |
| `/api/browser/sites/{site}` | DELETE | Auth | yes | 204, or 404 when it wasn't allowed |
| `/api/browser/shots/{name}` | GET | Auth | no | the outlined screenshot for a browser card (`[a-f0-9]{32}.jpg` only), `image/jpeg` |
| `/api/voice` | GET | Auth | yes | → `{on}`: whether voice in the cockpit is switched on |
| `/api/voice/transcribe` | POST | Auth | yes | body = the recording, `Content-Type` = `audio/webm`, `audio/ogg` or `audio/mp4` → `{text,seconds}`; 403 switched off, 413 too big, 415 wrong type, 422 couldn't (plain `detail`), 423 suspended, 429 one at a time |

Unknown API paths and unsupported methods still pass the same boundary before 404/405.
OPTIONS has no special exemption and supplies no CORS permission.

Every response, at both doors and on refusals, also carries
`Permissions-Policy: microphone=(self), camera=(), geolocation=()`: only the cockpit's own page may
ask for the microphone (its voice button). The voice route is chat, so a paired phone may use it;
it turns the upload into text on this computer (see [VOICE.md](VOICE.md)) and never starts a run.

## Voice (phase 8) — `POST /api/voice/transcribe`

Shipped switched off (`voice.cockpit = false`): while off, the route answers 403 with a plain sentence before
reading the body, and `GET /api/voice` answers `{"on": false}`, which the cockpit uses to label its button.

The microphone button next to the message box records in the browser and uploads the raw
recording as the request body (no multipart), with the `Content-Type` MediaRecorder gave
(`audio/webm`, `audio/ogg` or `audio/mp4`; parameters such as `codecs=opus` are ignored). The
route checks the label **and** the first bytes name the same container, turns the recording into
text on this computer, and returns `{"text": "…", "seconds": 12.3}`. It never starts a run, writes
to a conversation or touches the agent, and nothing is sent: the person edits and presses Send.

- **Who may call it:** a signed-in computer session or the Bearer token at loopback (a write needs
  the exact Origin), or a phone session at the private name (a write needs `Origin: https://<name>`).
  Without a session: 401; a computer session with a foreign Origin: 403; a phone cookie at
  loopback: 401.
- **Limits:** at most 2 MB and 60 seconds; one transcription at a time (a second gets 429);
  refused while Atlas is suspended (423).
- **Refusals** carry one plain sentence in `detail`: 413 too big, 415 wrong type, 422 couldn't use
  it (too long, nothing heard, took too long, speech-to-text not set up, sandbox refusal),
  423 suspended, 429 busy, 400 nothing was recorded. A program's own output never reaches it.
- **The recording** lives only in a private owner-only temp folder and is deleted however the work
  ends. **The transcript** is the person's own words: it is returned through the same masking as
  every answer, never written to a log, the audit log or a conversation; the audit gets one
  `atlas_voice` line per transcription (who, how many seconds, whether it worked).

## Phone access (P5b)

While phone access is on (`atlas phone on`), exactly one more authority is accepted: the
computer's private name (`<machine>.<tailnet>.ts.net`, with or without `:443`). There the only
credential is the `atlas_phone` cookie (a stored phone session, hashed server-side, 30 days);
the cockpit token, a `Bearer` header and a computer session are refused, and phone sessions are
refused at the loopback door. `/api/login` at the private name is 403. A write at the private
name needs `Origin: https://<private name>` exactly; `/api/events` needs that or
`Sec-Fetch-Site: same-origin`. The phone cookie is always `Secure; HttpOnly; SameSite=Strict`.

| Route | Method | Who | Result |
|---|---|---|---|
| `/api/phone/pairing` | POST | computer (loopback) | `{code,address,expires_in}` — the one-time code, shown here only |
| `/api/phone/pair` | POST | no session, private name only | `{code,name}` → `{ok}` and the `atlas_phone` cookie |
| `/api/phone/status` | GET | computer or phone | `{on,address,caller,phones:[{name,added,last_used}]}` — never an id or code |
| `/api/phone/phones/{name}` | DELETE | computer (loopback) | `{ok}`; signs that phone (and its push) out |
| `/api/phone/push/key` | GET | phone | the push public key for subscribing |
| `/api/phone/push/subscribe` | POST | phone | `{endpoint,keys}` → `{ok}`; only push-service hosts over HTTPS |

A phone session gets 403 ("Do this on your computer") for allowing a card that would
save a skill or a tool, change what Atlas remembers or let its browser use a new site
(denying any card is allowed), for allowing a tool for the whole conversation, for
resuming, for starting, proposing, discarding or clearing a background task (stopping
one is allowed), for controlling Atlas's browser window, for deleting a conversation,
for settings writes, and for adding or signing out other phones; signing out on the
phone itself ends that phone's own session. The app shell (`/`, `/assets/*`,
`/manifest.webmanifest`, `/sw.js`, `/icon.svg`) needs no session at either door.

## Sessions and runs

IDs are 12 hexadecimal characters. Listing accepts `limit` (clamped to 500) and `offset`.
Titles are the first user message, control characters removed, at most 80 characters.
Counts omit system messages. Existing databases are migrated additively and backfilled.
Display messages contain `role`, `text`, optional `tool_calls:[{id,tool,args}]` or `call_id`
for tool results. System prompts/provider payloads are excluded.

Runners load saved history lazily. `web.max_runners` defaults to four. Only idle runners
are evicted, in least-recently-used order. Different sessions run concurrently; one session
is serialized. A run reserves its slot before returning 202. Deleting a busy session returns 409.
Deleting an idle session removes its runner and persisted history. Reset keeps the default ID.
The `run_id` identifies the accepted request; events are correlated by session ID.

## Background tasks (P5a)

Task IDs are 12 hexadecimal characters. A task is `{id, title, goal, folders, limits:{minutes, steps, spend_usd},
state, session_id, created, started, ended, steps, cost_usd, cost_complete, report, reason, last_step, outside}`.
States: `proposed`, `queued`, `running`, `waiting`, `done`, `stopped`, `failed` (and `discarded`, not listed).

| Route | What it does |
|---|---|
| `GET /api/tasks` | `{tasks, max_running}`, oldest first, without discarded or cleared ones |
| `POST /api/tasks` | The user's own proposal: `{title, goal, folders?, limits?}` |
| `POST /api/tasks/{id}/start` | Start a proposal with the user's `{folders?, limits?}`; 400 with a plain reason when out of bounds |
| `POST /api/tasks/{id}/stop` | Stop a queued, running or waiting task (its command and approval too) |
| `POST /api/tasks/{id}/resume` | Queue a stopped task again in its own conversation, with optional new `{limits}` |
| `POST /api/tasks/{id}/discard` | Drop a proposal |
| `POST /api/tasks/{id}/clear` | Hide a finished task from the list |

A conversation that belongs to an unfinished task refuses `run` and `DELETE` with 409; its session's `stop` stops the
task. Events: `task` (the task record, on every change) and `task_finished` (`{id, title, state, reason}`), both
without a session ID. Approvals from a task carry `task_id` and `task_title`, and their `expires_at` uses the task's
wait (24 hours by default).

## Suspend (lifecycle L1)

| Route | What it does |
|---|---|
| `GET /api/lifecycle` | `{suspended, since, reason, by, trigger, history, budget:{budget_usd, spend_usd, complete, warn_at, warn_usd, warn, reached}}` |
| `POST /api/lifecycle/suspend` | `{reason}`: suspend Atlas; everything running stops |
| `POST /api/lifecycle/resume` | `{reason}`: resume; 400 without a reason |

While suspended, `POST /api/sessions/{sid}/run`, `POST /api/tasks/{id}/start` and `/resume` answer 423 with the plain
message; reading stays open. A `lifecycle` event (no session ID) carries the new state.

## Event stream

SSE frames: `id: <integer>`, `event: <kind>`, `data: <JSON envelope>`, blank line.
Envelope: `{id,kind,session_id,data}`. IDs increase across sessions within one server process.
A connection comment arrives immediately, and heartbeat comments every 15 seconds.
`?session=<id>` filters events; omission includes every session. `Last-Event-ID` replays events
after that ID from a 500-event ring. Older cursors receive `lagged` before available history.
`tool_output` is live-only: it reaches current subscribers but is never kept for replay, so a
long command can't push approvals and messages out of the ring (its ids never cause `lagged`).
Each subscriber has a bounded queue; overflow drops oldest entries and keeps a single lag marker
and the newest events. On `lagged`, reload session/history/approvals via their read APIs.
Disconnecting releases the subscriber. Callback failures never escape into the agent.

| Kind | Data |
|---|---|
| `run_started` | `{}` |
| `message` | `{role,text}` for user and final assistant |
| `tool_start` | `{call_id,tool,args}` |
| `tool_output` | `{call_id,stream,text,seq,skipped_bytes}`: `stream` is `stdout` or `stderr`; `text` is at most 4 KiB of newline-joined lines (the newest), already held back and masked; `seq` counts up per call; `skipped_bytes` is what was left out. At most one per stream every 250 ms; all sent before `tool_end` |
| `tool_end` | `{call_id,ok,duration_ms,output,truncated}`; output ≤16 KiB UTF-8 |
| `skill_start`, `skill_end` | `{name}` |
| `approval` | full live approval payload |
| `approval_resolved` | `{id,decision}` |
| `done` | `{reply}`, plus `stopped: true` when the user stopped the run |
| `browser_state` | `{open,taken_over,url,closed_by_you}` whenever Atlas's browser opens, closes or changes hands |
| `error` | `{error,category}`: a plain-language message (what to do next included) and one of `unreachable`, `auth`, `not_found`, `invalid_request`, `rate_limit`, `provider_error` |
| `lagged` | `{}` |

Approvals queued by unattended jobs/memory also emit `approval` and `approval_resolved` through
state-directory-scoped observers. Their `session_id` is null; `/api/approvals` supplies the
current snapshot. These queue events use the existing job record shape.

## Approvals and audit

Live approvals contain full untruncated `args`, `risk`, `reason`, `question`, `preview`,
`grantable`, `created_at`, `expires_at`, `session_id`, `surface`, `id`, `tool`,
`url_parts`, `tainted`, `tainted_args` and `query_has_tainted_text`.
`url_parts` is keyed by argument name (dotted paths for nested values), with
`{scheme,host,port,path,query:[[key,value],...]}`; explicit ports are numbers, absent ports null.
Query strings are decoded, preserving repeated keys and blank values.
The `tainted` flag is **advisory**: it detects exact overlaps of 12 or more characters
with tool results since the last user message. Text split into shorter pieces, case-changed,
or encoded (for example, base64) can escape detection. URL query percent-encoding is decoded
before comparison, but arbitrary encodings are not. Shared boilerplate can be flagged even
when it is harmless. The UI must never present `tainted: false` as "safe".
Record storage and candidate inspection are bounded to 64 KiB.
User messages alone never taint. Query values are inspected before other string arguments.

`live` uses the broker; `jobs` uses the existing job queue; `memory` contains pending memory
proposal records with the full diff in `preview`. `approvals` aliases `live` for older clients.
Jobs/memory accept only allow/deny. Memory resolution uses the shared hash-checked resolver;
stale/tampered proposals cannot be applied. Teaching and security/shell calls cannot get session
grants. Live grants are scoped to session plus exact tool arguments.

`audit.jsonl` and one rotated backup use `log_max_bytes` and UTF-8. Records contain epoch `ts`,
`session_id`, `surface`, `tool`, `verdict`, a safe categorical `reason`, `approval` (nullable),
`ok`, `error` (nullable category), `duration_ms`, and `args` shapes (`<type:length>`).
Raw policy reasons can contain arguments, so only fixed reason categories are persisted.
Arguments, tool outputs and exception text never enter audit records. Both files are protected.
`/api/audit` accepts `limit` (≤500), epoch `before`, exact `tool`, `verdict` and `kind`
(`files`, `programs`, `websites`, `memory`, `skills`, `screen`, `messages`, `voice`,
`security`, `apps`, `other`). Anything else for `kind` is 400 with a plain message. It
returns newest first and skips malformed lines across both files. `before` still means
"older than this time" when `kind` is set. `GET /api/audit/export` downloads a CSV whose
columns are when, kind of action, tool, decision, how it was decided, where from and how
long. It never includes argument names or shapes, ids, or a reason that is not a fixed
category. A tool name that is not one of Atlas's tools is "an unknown tool". A phone
session is refused by the computer-only read list on the door.

## Screen data

Skills include name, description, version, enabled, available, reason, triggers, allowed_tools
and validation errors. Rendered skill content is Markdown text, not HTML. Toggle writes use
SkillStore, without creating versions. For `kind: tool`, enabling requires the
JSON body `{"confirm": true, "version": N}` where N is the current integer
version. Missing/false confirmation, a missing version, or a stale version
returns **409** with a plain `detail` reason and leaves the enabled state unchanged.
Stored source and manifest are checked again before enabling. Enabling does
not approve calls: every `learned_<name>` invocation still asks. Disabling
requires no body and takes effect on the next model call. Routine enabling
continues to accept an empty body. Testing validates/coerces inputs and evaluates each
step with `decide()`; it never invokes a tool. Saved step outputs are represented with symbolic
placeholders, so output-dependent args/verdicts are a preview rather than an execution guarantee.

Memory size is UTF-8 bytes. Jobs include `describe_job`, `next_fire_time` (ISO timestamp) and
`last_result` (latest matching jobs.log line). Policy reports mode, shell allowlist, effective
roots/deny/protected paths, browser/app allowlists, surface rules, provider/model, platform,
Atlas version, and `config_file` to edit. Secret metadata uses `source_of`, never secret values.
Fieldtest `dir` defaults to `<state_dir>/fieldtest`; directory and resolved results file must
stay inside state dir or workspace, including through symlinks. The existing report aggregation
code supplies the summary; absent results give an empty summary.

## Errors

| Status | Meaning |
|---|---|
| 400 | Invalid event cursor, decision, run text, skill/input or fieldtest directory |
| 401 | Missing/invalid/expired credentials or bad login JSON/token |
| 403 | Cookie request with missing/null/foreign Origin |
| 404 | Unknown resource, deleted/invalid session ID or unknown approval |
| 405 | Unsupported method after boundary checks |
| 409 | Session/all slots busy, stale job or stale/tampered memory approval |
| 421 | Unaccepted Host (empty body) |
| 422 | Invalid request shape or query type (no input values echoed) |
| 500 | Unexpected server failure (empty body) |

A failed model run reports `error` via SSE: a sanitized, plain-language `message` (never the raw
exception text, a traceback or anything key-shaped — capped at 300 characters) and a categorical
`category` (never free text, so it stays audit-safe). The cockpit renders it as an Atlas message
styled as an error, in the conversation, with what to do next; the composer re-enables. `atlas run`
and `atlas chat` print the identical plain message instead of a traceback for the same failure. The
`/api/run` synchronous compatibility endpoint retains its `ERROR <type>: ...` reply behavior.
Consumers must render all text/Markdown/arguments as untrusted.

Session messages and live `message` events include `message_index`: the stable zero-based position in the saved session (including its system message). Clients use it to reconcile live and saved messages without comparing text.

### Tool review fields (P4a S5)

Skill list rows include `kind` (`steps` or `tool`) and `ever_enabled`.
Current and historical tool detail responses retain `rendered` for compatibility and add
`kind`, `name`, `description`, `version`, `enabled`, `ever_enabled`, `date` (source file
modification time, UTC ISO timestamp), `code` (full tool.py text), `manifest` (object with
`hosts`, `programs`, `read_paths`, `write_paths`, each a list of strings), and `os_sandbox`
(`{state: "on"|"off"|"unavailable", reason: string}`). Historical `enabled` and
`ever_enabled` describe the tool's current activation, not a historical grant.
Sandbox status is what the runner would select now; it does not guarantee startup.
All fields pass through the common response masker. Render tool content as plain text.
`ever_enabled` persists across disable and source updates; older state without this flag
can only establish prior activation while a tool is currently enabled.

Live `Confirmation` payloads also contain `kind` (empty, `tool_propose`, or `learned_call`),
`manifest` (the structured lists above), and `os_sandbox` (`{state,reason}` for calls,
empty for proposals). `description` and `code` carry the complete masked plain text used
by the tool cards. Cards use these fields rather than extracting permissions from the
question. The full `question` and `preview` remain available to CLI and Telegram clients.

Tool operation approvals use `kind: tool_operation`. They include `display_name`,
`operation` (plain words), `target`, `in_workspace`, `content` (first 2,000 characters),
and `content_truncated`, alongside the existing taint flags. File targets are derived
from the resolved path, relative to the workspace when inside it. CLI and Telegram
receive the same review in plain lines. Content is secret-masked; deriving a relative
path happens before masking so a secret-like workspace parent cannot hide the target.

A `session` decision for an action that asks every time returns HTTP 400 with a
plain explanation, leaving the approval pending. The broker enforces this for
all surfaces, including Telegram callbacks; tool operation kinds cannot receive
conversation grants even if their underlying operation normally can.

Tool approval payloads also include `input_descriptions`, mapping input names to
plain explanations. All tool reviews use labelled input lines, readable tool names,
local saved dates, and plain protection wording. The internal tool identifier is
shown only as a labelled line in expanded technical details. Tool code remains
exact plain text. Scheduled reviews retain the operation fields and taint flags.
