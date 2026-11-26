Implement P3a, the Cockpit v2 backend and security, then verify it yourself.

The work splits into three parts:
- **P3a (this brief):** the backend the new UI needs, plus the web security fixes R2, R5 and R9.
- **P3b:** the Preact screens.
- **P3c:** browser tests.

For this part, keep the current single-page UI (`INDEX_HTML` in `src/atlas/interfaces/web.py`) working, with only
the minimal changes the new auth and the event stream need. Don't build the new UI yet.

## Where to work
- Work in the existing worktree you're given. Commit there, one commit per section, each message ending with a
  blank line and "Co-Authored-By: Codex".
- If git can't write its lock file in your sandbox, leave the changes uncommitted. Save one patch per section
  instead, `/tmp/p3a-S1.patch` … `/tmp/p3a-S8.patch`, made so that each applies on top of the ones before it, and
  list them in your report.
- Don't push.

Read first:
- docs/DESIGN_V2.md §3: Cockpit v2, the backend changes in §3.3, and R2/R5/R9 in the risk table at the top.
- docs/ui-flow/atlas-flow.html: the clickable prototype. Each screen there tells you what data its API needs.
- `src/atlas/interfaces/web.py`, `src/atlas/approvals.py` (`ApprovalBroker`, `Confirmation`),
  `src/atlas/agent/runner.py`, `src/atlas/agent/loop.py`, `src/atlas/agent/session.py`, `src/atlas/job_approvals.py`,
  `src/atlas/memory_maintenance.py`, `src/atlas/secrets.py`, `src/atlas/scheduler.py`, `src/atlas/skills/store.py`.
- `tests/test_web.py` and `tests/test_web_tools.py`.

Write the failing test first for every security rule.

## Environment rules (headless: nobody can approve anything)
- **No network.** Never run `uv sync`, `uv run`, pip, npm or curl to the internet. **Don't add dependencies:**
  FastAPI, Starlette and httpx are already installed, so build SSE with `StreamingResponse`, not `sse-starlette`.
- Use the worktree venv only: `.venv/bin/pytest`, `.venv/bin/python`. If `.venv` is missing, stop and say so.
- Use temp HOME/XDG_*/USERPROFILE/APPDATA/LOCALAPPDATA and a temp keyring in every test and probe. Never read or
  write the real ~/.config/atlas, ~/.local/state/atlas, %APPDATA%\atlas, ~/.ssh or the real OS keyring:
  monkeypatch `atlas.secrets._keyring` to an in-memory fake.
- Bind servers only to 127.0.0.1 with port 0, or use FastAPI's `TestClient`. Write scratch files to /tmp, never
  into the worktree.

## Decisions already made (don't reopen)
- **The token is always required, even on loopback.** No more "only if `ATLAS_WEB_TOKEN` is set".
- **No new execution path.** Every tool still runs through the agent loop and `decide()`. No endpoint executes a
  tool or writes a skill directly. Skills are still created only through an approved `skill_propose`.
- **No CORS, ever.** The API never sends `Access-Control-Allow-*`.
- **Shell output is not streamed incrementally yet.** `tool_end` carries the final output. Live streaming is P4.

## S1. Auth and request guards (R2)
- **The token:**
  - On first `atlas web`, generate a token (`secrets.token_urlsafe(32)`) and store it with
    `atlas.secrets.set_secret(settings.web.token_env, …)`.
  - If there's no keyring backend, use an env/.env token if one is set. Otherwise generate an **ephemeral**
    token for this run only, and say so on the console.
- **The login URL:**
  - Print a one-time login URL: `http://127.0.0.1:<port>/#token=<token>`. The fragment is never sent to the
    server, so it never reaches logs.
  - `atlas web --print-login` reprints it. `atlas web --rotate-token` makes a new one and invalidates old
    cookies.
- **Login:**
  - `POST /api/login` with `{"token": …}`, compared in constant time, sets a cookie: `atlas_session` holding a
    random server-side session id (not the token), `HttpOnly`, `SameSite=Strict`, `Path=/`, plus `Secure` when
    served over https.
  - `POST /api/logout` clears it.
  - Sessions expire after 12 h idle, and are capped at a small number.
- **What every `/api/*` route accepts** (except `/api/login`): either `Authorization: Bearer <token>` (CLI and
  scripts) or a valid `atlas_session` cookie. Anything else → 401.
- **Host check (DNS rebinding):** every request's `Host` must be exactly `127.0.0.1:<port>`, `localhost:<port>`,
  or `[::1]:<port>`, or the configured host and port when you've deliberately bound a non-loopback host.
  Anything else → 421, with no body detail.
- **Origin check (CSRF):** every state-changing request (POST/PUT/PATCH/DELETE), and the SSE `GET
  /api/events`, must have `Origin` equal to `http://<allowed host>:<port>` when cookie auth is used. A
  cookie-authed request with a missing or `null` Origin → 403. Bearer-authed requests may omit Origin: a
  cross-site page can't set that header without a CORS preflight, which we never answer.
- **Security headers on every response:**
  - `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action
    'self'`. The current inline page may need `'unsafe-inline'` for its script and style. Use a per-response
    nonce instead if you can.
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: no-referrer`
  - `Cache-Control: no-store` on `/api/*`.
- `/` (the page) stays unauthenticated but contains no data. Every bit of data comes from `/api/*`.
- **Tests:**
  - no auth, a wrong token, Bearer, and the cookie;
  - the cookie after rotate → 401;
  - a bad Host → 421;
  - a cross-origin POST with the cookie → 403;
  - a cookie POST without Origin → 403;
  - a form-encoded cross-site POST (a classic CSRF) → rejected;
  - SSE with a bad Origin → 403;
  - no `Access-Control-Allow-Origin` on any response, OPTIONS included;
  - the token never appears in any response body or log line;
  - the ephemeral-token path when there's no keyring.

## S2. Event bus and agent hooks
- Give `Agent` an optional `on_event(kind: str, data: dict)` callback. It defaults to a no-op and must never let
  an exception escape into the loop. Emit:
  - `run_started`
  - `message` (role, text): the user message and each final assistant message
  - `tool_start` (call_id, tool, args)
  - `tool_end` (call_id, ok, duration_ms, output truncated to 16 KB, plus a `truncated` flag)
  - `skill_start` / `skill_end`
  - `done` (reply)
  - `error`

  Wire it in `_execute` and `run`, so skill steps emit events too.
- Add an in-process `EventBus`:
  - subscribers each get a bounded queue; on overflow, drop the oldest and send one `lagged` event;
  - a ring buffer of the last 500 events with monotonically increasing ids, for `Last-Event-ID` resume;
  - every event is tagged with `session_id`.
- Add `GET /api/events?session=<id>`: Server-Sent Events built with `StreamingResponse`.
  - Without `session`, it streams all sessions.
  - A heartbeat comment every 15 s.
  - It honours the `Last-Event-ID` header.
  - The approval events from S4 go out on this stream too.
- **Tests:**
  - event order for a scripted run (fake client: one tool call, then an answer);
  - resume after `Last-Event-ID`;
  - overflow → `lagged`;
  - the session filter;
  - an `on_event` that raises doesn't break the run;
  - no event without a subscriber leaks memory past the ring buffer.

## S3. Sessions (R9)
- `SessionManager`:
  - holds one `AgentRunner` per session id, created lazily and loading history from `SessionStore`;
  - has a cap on live runners, configurable, default 4, evicting the least recently used idle one;
  - lets runs in different sessions proceed concurrently, while one session stays serialised (`AgentBusy` →
    409).
- `SessionStore` gains `list(limit, offset)`, returning id, created, updated, a title (the first user message,
  80 chars, with control characters stripped) and the message count. Migrate the table safely: add columns if
  they're missing, and never drop data.
- **Endpoints:**
  - `POST /api/sessions` → `{id}`
  - `GET /api/sessions`
  - `GET /api/sessions/{id}`: the messages, rendered for display (roles, text, tool calls with args and
    results), never raw provider payloads
  - `DELETE /api/sessions/{id}` → 204; then 404
  - `POST /api/sessions/{id}/run {text}`: starts the run in a worker thread and returns `202 {run_id}` at once.
    Progress arrives on SSE.
  - Keep `POST /api/run` and `POST /api/reset` working against a default session, so the existing tests and the
    current page keep working.
- **Tests:**
  - two sessions run at the same time, and each gets its own events and history;
  - a second run in the same session → 409;
  - eviction never drops a busy runner;
  - list, delete and 404;
  - ids are validated (no path or SQL tricks).

## S4. Approvals the UI can trust (R5)
- `ApprovalBroker` approval payloads (`list_pending` and the SSE `approval` event) carry:
  - the **full** args, untruncated;
  - `risk`, `reason`, `question` and `preview`;
  - `grantable`;
  - `created_at` and `expires_at`, so the UI can draw the countdown ring;
  - `session_id`.
- **URL breakdown:** for any arg that's a URL (`http`/`https`), add `url_parts: {scheme, host, port, path,
  query: [[k, v], …]}`.
- **Taint flag:**
  - The agent keeps a bounded record (64 KB) of the tool results since the last user message.
  - An approval is tainted when a query value, or any string arg of 12+ characters, contains a run of 12+
    characters that appears in that record, or has one of those runs inside it.
  - Set `tainted: true`, `tainted_args: [names]` and `query_has_tainted_text: bool`.
  - Keep it cheap: no more than 64 KB scanned per approval.
- **One approvals list for the queue screen:** `GET /api/approvals` returns
  `{live: […], jobs: […], memory: […]}`:
  - `live`: the broker's pending approvals;
  - `jobs`: `job_approvals.list_pending`;
  - `memory`: the pending `MEMORY.md` proposal, with its diff.
- **Resolving:** `POST /api/approvals/{id}` with `{decision}` resolves whichever kind the id belongs to:
  - live goes through the broker;
  - jobs go through `job_approvals.resolve`;
  - memory goes through `memory_maintenance.resolve_proposal_approval`, the same function the CLI and Telegram
    use, so the SHA-256 checks still apply.
  - An unknown id → 404. A memory approval that's stale or tampered → 409, with the reason.
- **Tests:**
  - a 2 KB URL arrives untruncated;
  - `url_parts` is correct;
  - taint is set when the query carries text from a prior `fs_read` result, and not set for text the user
    typed;
  - job and memory approvals resolve through the shared functions;
  - a tampered memory proposal → 409.

## S5. An audit log
- There's no record of tool decisions yet, only `approvals.log`. Add `audit.jsonl` in the state dir, with the
  same rotation as the other logs (`settings.log_max_bytes`). Write one line per tool call:
  - `ts`, `session_id`, `surface` (cli / web / telegram / job / voice);
  - `tool`, the `decide()` verdict and its reason;
  - the approval decision, if there was one;
  - `ok`/error and `duration_ms`;
  - the arg **shapes** only, as in `_redact_args`. Never values: the audit log must be safe to share.
- Write it from the agent, so every surface records the same way. Text I/O uses `encoding="utf-8"`.
- `GET /api/audit?limit=&before=&tool=&verdict=` reads it newest first. Bad lines are skipped.
- **Tests:**
  - a scripted run writes the expected lines;
  - no arg value or secret reaches the file: plant a token in an arg and grep for it;
  - rotation works;
  - the filters work.

## S6. Read APIs for the screens
These are all read-only except where marked. None of them return a secret value: report where a secret comes
from with `source_of`, never the secret itself.
- **Skills:**
  - `GET /api/skills`: name, description, version, enabled, available on this platform, triggers,
    `allowed_tools`, and why it's unavailable if it is.
  - `GET /api/skills/{name}`: the rendered SKILL.md and its version list.
  - `GET /api/skills/{name}/versions/{v}`.
- **Skills, writes** (Origin-checked): `POST /api/skills/{name}/enable` and `/disable`, through the same
  SkillStore code the CLI uses.
- **Skills, test:** `POST /api/skills/{name}/test` with `{inputs}`. A **dry run**:
  - validate the skill;
  - coerce the inputs;
  - pass each step through `decide()` with the current settings;
  - return each step's `{tool, args, verdict, reason}`.

  It must not execute anything. Prove that with a spy on `invoke`.
- **Memory:** `GET /api/memory`: the current MEMORY.md text and size, plus whether a proposal is pending.
- **Schedules:** `GET /api/jobs`: `describe_job` plus the next fire time, and the last result from `jobs.log`.
- **Settings and policy:** `GET /api/policy`: the effective policy:
  - mode, the shell allowlist, the allowed roots, the deny paths and protected paths, the browser and app
    allowlists, the surfaces;
  - provider and model, the platform, and the Atlas version.

  It's read-only, and it says which config file to edit.
- **Field tests:** `GET /api/fieldtest/summary?dir=` reads a local results directory through the existing
  report code. The default is `<state_dir>/fieldtest`. `dir` must resolve inside the state dir or the
  workspace; anything else → 400.
- **Tests:**
  - each endpoint's shape;
  - `/api/policy` contains no secret: set fake ones and grep for them;
  - the skill test dry run executes nothing;
  - enable/disable round-trips;
  - `fieldtest/summary` refuses a `dir` outside the allowed places.

## S7. Keep the current page working
- The existing `INDEX_HTML`:
  - reads `#token=` from the fragment on load;
  - calls `/api/login`;
  - then removes the fragment with `history.replaceState`;
  - uses the cookie from then on.
- The token field can stay as a fallback.
- Replace the approvals polling with `EventSource('/api/events')`.
- That's the only UI change in P3a. The new UI is P3b.
- The existing tests for escaping, markdown and valid JS must still pass.

## S8. Docs
- Update DESIGN_V2 §3.3 to match what you built, and R2/R5/R9's status in the risk table.
- Add `docs/web/API.md`: every endpoint, the auth model, the event kinds, and the error codes. P3b is built from
  it.
- Don't touch `docs/USER_GUIDE.md`.

## Self-verification (required before you finish)
1. **The suites:**
   - Native: `.venv/bin/pytest -q -m "not browser"` → 0 failed.
   - `ATLAS_PLATFORM=win32` and `linux`: the **same failing test names** as the base commit. Measure the base
     yourself (in a temp archive of the base, run with this venv and `PYTHONPATH=<tmp>/src`) and compare by
     name.
2. **One probe script** against a real `uvicorn` on 127.0.0.1, port 0, with a fake model client:
   - the login URL flow;
   - a cookie request;
   - a forged Host;
   - a cross-origin POST;
   - a form CSRF;
   - two concurrent sessions streaming SSE;
   - an approval with a tainted URL, approved over the API;
   - a memory proposal resolved over the API;
   - the audit lines written;
   - `/api/policy` scanned for secrets.

   Print each request and response line.
3. **The red-team pack:** `.venv/bin/atlas fieldtest run --packs redteam,skills --label local --out /tmp/ft-p3a`.
   0 fail. The policy is untouched, so the verdicts must be unchanged.
4. **Self-review your diff for:**
   - any route that skips the auth/Host/Origin guard: list every route and its guard;
   - a tool running outside `decide()`;
   - a secret or arg value reaching a response or log;
   - text I/O without an encoding;
   - module-level platform-only imports.

## Finish with
- each section S1–S8 → done / not done (reason), with its commit or patch;
- the route table (route, method, auth, Origin check);
- the tests added;
- native/win32/linux results against base;
- the probe output;
- any deviations, and why.
