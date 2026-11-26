Review only. Do NOT edit, create or commit files in the repo, and don't switch branches. No push, no network. Write
probe scripts to /tmp, and keep "Run Everything" off.

P3b is the Cockpit v2 UI: Preact screens built into `src/atlas/interfaces/web_ui/`. The builder model made it in
eight commits in the worktree `/tmp/atlas-p3b-wt` (branch `feat/p3b-impl`), and the lead agent added one fix:

    git -C /tmp/atlas-p3b-wt log --oneline dc8a41d..HEAD
    git -C /tmp/atlas-p3b-wt diff dc8a41d..HEAD -- src tests web docs ':!src/atlas/interfaces/web_ui/assets'

Read first:
- `docs/handoff/P3B_UI_PROMPT.md`, the brief. Its decisions are settled.
- `/tmp/atlas-p3b-wt/docs/web/API.md`, the API contract.

Rules:
- Use `/tmp/atlas-p3b-wt/.venv/bin/python` / `pytest`, and, from `/tmp/atlas-p3b-wt/web`, `npm test` and
  `npm run build`. No `npm install`, `uv sync` or pip.
- Use temp HOME/XDG_*, an in-memory fake keyring, and 127.0.0.1 only. Never touch the real config, state, keyring,
  ~/.ssh or the Trash.
- A security harness that starts the real server already passes 49/49 against this branch.

## What the lead agent already checked
- **Frontend:** 21 tests pass. The committed build is byte-identical to a fresh `npm run build`.
- **The built `index.html`:** no inline script or style, and no `on*=` attribute.
- **No banned API** (`innerHTML`, `dangerouslySetInnerHTML`, `eval`, `new Function`, `javascript:` …) in `web/src`.
- **No storage:** `localStorage`/`sessionStorage` aren't used.
- **Fetches:** every fetch is same-origin.
- **The token fragment is cleared** before the app code loads (`main.tsx` → `consumeFragment`).
- **The Python suites:**
  - Native: 1839 passed, 0 failed.
  - win32 / linux: 25 / 13 failures, the same names as base.
- **A real browser against a real `atlas web`,** with a local model. Login, a new session, a chat that raised an
  `fs_write` approval card (full args, countdown, buttons), **Allow once**, the reply, and the Audit, Settings and
  Skills screens.

## Findings from that browser run (confirm each, judge severity, suggest the fix)
1. **(Fixed by the lead agent, commit 7cfbe8a; check the fix.)**
   - **What was wrong:** `GET /api/events` returned 403 to the cockpit's own page. A browser's `EventSource` is a
     same-origin GET and sends no `Origin`, and P3a demanded one, so no live events ever reached the UI.
   - **The fix:** accept a cookie request to the stream with our exact Origin, or with no Origin plus
     `Sec-Fetch-Site: same-origin`. Everything else is refused.
   - **Is that safe?** Consider browsers without Fetch Metadata, embedded webviews, and extensions.
2. **The login token shows on screen.**
   - **Repro:** with the cockpit already open, paste the login URL (`/#token=…`) into the same tab.
   - **What happens:** the page doesn't reload (only the fragment changed), so `consumeFragment` never runs. The
     router then renders the unknown hash as the page heading ("Token=…"), and the token stays in the address
     bar and history.
   - Every `hashchange` must consume a `token=` fragment the same way the first load does, and the router must
     never echo the hash text.
3. **Relative file paths resolve against the server's current folder, not the workspace. This predates P3b.**
   - **Repro:** the cockpit, with its server started from `/tmp/atlas-p3b-wt`, wrote `notes/summary.md` into
     that git checkout, not into the configured workspace. `fs_*` tools resolve relative paths against the
     process's current folder, and `policy.include_cwd` makes that folder an allowed root.
   - For `atlas web`, Telegram and jobs, the current folder is wherever the server was started, which is often
     the Atlas repo itself.
   - Judge the fix: resolve relative `fs_*` paths against the workspace, as `shell_run` already runs there, and
     turn `include_cwd` off by default for non-CLI surfaces.
4. **A decided approval card keeps counting down.** It shows "Decision: Allowed once" correctly, but the ring
   still ticks. It should stop and fade once decided.
5. **Polish:**
   - Settings prints raw JSON arrays.
   - The Audit log table is cramped (dates wrap into narrow columns).
   - "Recent sessions" in the sidebar is empty on some screens.
   - Sessions that have messages are still titled "New session".
6. **Maintainability:**
   - `web/src` is 462 lines for eight screens, with 51 lines over 200 characters (dense, almost minified).
   - 21 frontend tests is thin for this surface.

## Also verify each item, by running a test where possible
1. **Escaping:** HTML or script in every untrusted field renders as text. Try messages, Markdown (links:
   `javascript:`, `data:`, `vbscript:`, mixed-case `JaVaScRiPt:`, entity-encoded schemes), tool args and output,
   approval args and preview, skill body, session title, memory, and audit fields.
2. **The Markdown renderer:**
   - catastrophic-backtracking inputs (a long run of `*`, `_` or backticks): does it hang?
   - huge input;
   - nested lists.
3. **The approval card:**
   - the taint warning and highlight appear when tainted, and nothing says "safe" when not;
   - "Allow for this session" appears only when grantable;
   - keyboard: does Esc deny the right card when two are pending?
4. **The event store:**
   - out-of-order or duplicate event ids;
   - `lagged` → reload;
   - reconnect backoff;
   - many sessions' events arriving at once (no cross-session bleed in the UI).
5. **Login:**
   - a 401 mid-session → the login screen, with no stale data left visible;
   - logout clears all in-memory data.
6. **Static serving (S1):**
   - traversal, encoded traversal and symlinks under `/assets`;
   - content types;
   - caching headers;
   - the 503 when the build is missing;
   - the CSP on every response, with no `unsafe-inline`.
7. **Accessibility:**
   - keyboard reachability of every control;
   - focus on a new approval card;
   - `aria-live`;
   - labels;
   - colour plus text for risk and verdict.
8. **Regressions:** the P3a boundary (token, Host, Origin, cookie, no CORS) and the shell-policy red-team pack
   (0 fail, no verdict change).

## Output
- A table: area, status (ok / issue), evidence.
- Findings: severity, file:line, exact repro, suggested fix. Cover findings 1–6 above too.
- An overall verdict: merge into `feat/p3b-cockpit-ui` as-is, or the list of fixes needed first.
