Implement P3b, the Cockpit v2 screens, then verify it yourself.

P3a (merged) built the backend: auth, sessions, live events, approvals, the audit log and the read APIs. P3b
replaces the old single-page cockpit with the real UI. P3c (browser tests) comes after.

## Where to work
- Work in the worktree you're given: `/tmp/atlas-p3b-wt`, branch `feat/p3b-impl`.
  - Python venv: `.venv/`.
  - Frontend: `web/`, with dependencies already installed in `web/node_modules`.
- **Commits:** one per section. Each message ends with a blank line and a `Co-Authored-By:` line naming yourself.
  If git can't write its lock file in your sandbox, leave the changes uncommitted, and save one patch per section
  instead, `/tmp/p3b-S1.patch` … `/tmp/p3b-S8.patch`, each applying on top of the ones before it.
- Don't push.

Read first:
- `docs/DESIGN_V2.md` §3: the layout in §3.1 and the visual language in §3.2.
- `docs/ui-flow/atlas-flow.html`: the clickable prototype of all 8 screens. Match its structure and flows.
- `docs/web/API.md`: **the contract**. Build against it, and don't change an endpoint unless you must. If you do,
  update `API.md` and its tests in the same commit, and say why.
- `web/`: a working skeleton (Vite + Preact + TypeScript; `npm run build`, `npm test`), and
  `src/atlas/interfaces/web.py`, which serves the cockpit today.

## Environment rules (headless: nobody can approve anything)
- **No network.** Never run `npm install`, `npx` (when it would download), `uv sync`, pip or curl. Every package you
  may use is already in `web/node_modules`: `preact`, `vite`, `@preact/preset-vite`, `typescript`, `vitest`,
  `jsdom`, `@testing-library/preact`. If you need anything else, write it yourself or stop and say so.
  - **No web fonts or CDNs:** the CSP allows `'self'` only. Use system font stacks, with Inter and JetBrains Mono
    first, for machines that have them.
- **Tools:**
  - Python: `.venv/bin/pytest`, `.venv/bin/python`.
  - Frontend, from `web/`: `npm run build`, `npm test`. These use only local packages.
- **Isolation:**
  - Use temp HOME/XDG_*/USERPROFILE/APPDATA/LOCALAPPDATA, and an in-memory fake for `atlas.secrets._keyring`, in
    every Python test and probe.
  - Never touch the real config, state, keyring, ~/.ssh or the Trash.
  - Write scratch files to /tmp.

## Decisions already made (don't reopen)
- **Preact + Vite + TypeScript.**
  - Source in `web/`. The build goes to `src/atlas/interfaces/web_ui/`, already set in `web/vite.config.ts`.
  - **The built files are committed**, so `atlas web` needs no Node at runtime.
- **The old page is removed.** `INDEX_HTML` and its inline script and styles go. `/` serves the built
  `index.html`, and `/assets/*` serves the built files.
- **The CSP loses `'unsafe-inline'`:** `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'
  data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`.
  - No inline `<script>`, no inline `<style>`, no `style=` attributes, and no inline event handlers in the built
    HTML.
  - Preact `style` props are fine, because they set CSSOM properties, not attributes. But prefer classes.
- **No HTML injection, anywhere:**
  - Never use `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`,
    `eval`, `new Function`, or `javascript:` URLs.
  - Render every piece of text from the API as text. Skill bodies, memory, messages and tool output are untrusted.
  - Markdown goes through a small renderer you write. It builds Preact elements from a safe subset: paragraphs,
    emphasis, inline code, code blocks, lists, links whose `href` is `http(s)` only with
    `rel="noopener noreferrer"`, and headings. It never parses HTML: any HTML in the text shows as literal
    characters.
- **The taint flag is advisory.**
  - Show `tainted: true` as a clear warning, and highlight the borrowed text in the URL query.
  - **Never** show `tainted: false` as "safe" or "verified". Show nothing.
- **The token:**
  - Read `#token=` from the URL once on load, and remove the fragment with `history.replaceState` **before** any
    other code runs. Then POST it to `/api/login`.
  - Never store it: no localStorage, no sessionStorage, no logs, no state that persists.
  - With no cookie (a 401), show a login screen with a password-type field to paste the token.
- **No new way to run tools.** The UI only calls the existing endpoints. Teaching a skill happens through the chat
  (`skill_propose` and its approval card), never through a direct save.
- **Fetches:** same-origin, `credentials: "same-origin"`, JSON. The browser sends `Origin` itself, which P3a
  requires for cookie requests.

## S1. Serving and CSP (Python)
- `/` serves `web_ui/index.html` with `Cache-Control: no-store`.
- `/assets/<file>` serves the hashed files from `web_ui/assets/`:
  - only files that exist under that folder (no `..`, encoded traversal or symlinks out);
  - the right content type, `nosniff`, and `Cache-Control: public, max-age=31536000, immutable`;
  - anything else → 404.
- Static files still pass the P3a Host check and get the security headers. They need no auth, because they hold
  no data.
- Tighten the CSP as above, for every response.
- If `web_ui/index.html` is missing (a broken install), `/` returns a short plain-text 503 that says how to rebuild.
  It never falls back to inline HTML.
- **Tests:**
  - `/` and an asset get the right headers;
  - the CSP has no `unsafe-inline`;
  - traversal attempts → 404;
  - a symlink out of `assets/` → 404;
  - the Host check applies to `/` and `/assets`;
  - the built `index.html` has no inline script, inline style or `on*=` attribute;
  - every asset the built `index.html` references exists, so the committed build is in sync.

## S2. App shell, login and live data
- **Shell:** the §3.1 layout. Sidebar on the left, conversation in the middle, inspector on the right.
  - **Sidebar:** + New session; the nav (Chat, Approvals with a pending-count badge, History, Skills, Schedules,
    Memory, Audit log, Settings); recent sessions.
  - **Routing:** use the hash with plain names (`#chat`, `#approvals`, …), plus the session id where needed, as
    `#chat/<id>`.
- **API client:**
  - typed functions for every endpoint in `API.md`;
  - one error type that carries the status;
  - a 401 anywhere sends the user to the login screen;
  - 409 and 422 show a clear inline message.
- **Live events:**
  - One `EventSource('/api/events')` for the whole app, reconnecting with backoff.
  - A small store (a reducer) applies events in id order: `message`, `tool_start`, `tool_end`, `skill_start`,
    `skill_end`, `approval`, `approval_resolved`, `done`, `error`.
  - On `lagged`, or after a reconnect, it reloads the affected data through the read APIs.
- **Login screen** as described above. Logout is in the sidebar footer.

## S3. Chat
- **Messages:** the user's, and Atlas's (Markdown through the safe renderer).
- **Tool chips:** tool name, a short form of the args, status, and duration. Expanding one shows the full args and
  the output, with "output truncated" when `truncated` is set. Skill start and end show as labelled markers.
- **Inline approval cards**, built from the `approval` payload:
  - the tool, the risk colour, the reason, and the question;
  - the **full** arguments, in monospace and wrapped, never cut off;
  - the `preview`, e.g. a SKILL.md or a diff, if any;
  - `url_parts` as scheme / host / path / a query table, with tainted values highlighted, and the warning "Part of
    this came from a file or tool result, not from you" when `tainted`;
  - a countdown ring from `created_at` to `expires_at`;
  - **Allow once**, **Allow for this session** (only when `grantable`), and **Deny**. Keyboard: ⌘/Ctrl+Enter
    allows once, Esc denies, and focus starts on the card;
  - after a decision, the card shows what was chosen.
- **Composer:**
  - Enter sends and Shift+Enter adds a new line;
  - it's disabled while that session is running, and a 409 shows "This session is busy";
  - a 🎙 button is shown disabled, with a tooltip "Voice comes later".
- **Inspector:** pending approvals for this session, live activity (the last tool events), and the policy mode,
  model and platform from `/api/health` and `/api/policy`.

## S4. Approvals queue and History
- **Approvals:** tabs for **Live**, **Jobs** and **Memory**, each with a count.
  - Live cards match the chat cards.
  - Jobs and Memory offer only **Allow** and **Deny**. A memory card shows the full diff from `preview`.
  - A 409 (stale or tampered) shows its reason.
- **History:**
  - sessions with their title, last update and message count;
  - opening one goes to `#chat/<id>`;
  - **Delete** with an in-page confirmation; a 409 shows "busy".

## S5. Skills
- **The list:** name, description, version, an enabled toggle, availability (with its reason), triggers, and
  allowed tools. Validation errors are shown, not hidden.
- **The detail view:**
  - the rendered SKILL.md as safe Markdown;
  - a version picker (`/versions/{v}`);
  - enable and disable buttons.
- **Test:** a form for the skill's inputs that calls `/test`. It shows each step's tool, args, verdict badge
  (allow / ask / deny) and reason, under the banner "Dry run: nothing was executed".
- **Teach a skill:** opens a new chat session with the composer prefilled with "Teach me a skill: ". There's no
  direct save.

## S6. Schedules, Memory, Audit log and Settings
- **Schedules:** each job's name, schedule, skill or instruction, next run, and last result.
- **Memory:**
  - MEMORY.md as safe Markdown, with its size;
  - if a proposal is pending, a banner linking to Approvals › Memory.
- **Audit log:**
  - a table of time, session, surface, tool, verdict badge, approval, ok/error and duration;
  - filters for tool and verdict;
  - "Older" paging through `before`;
  - argument shapes only, as the API gives them.
- **Settings / Policy:**
  - the effective policy, read-only: mode, allowlists, roots, deny and protected paths, surfaces;
  - provider, model, platform and version;
  - each secret's **source** (keyring / env / unset), never a value;
  - "Edit `<config_file>` to change these";
  - a field-test summary card from `/api/fieldtest/summary`, or "No field-test results yet".

## S7. Look and feel
- **The §3.2 visual language:**
  - dark first, with a light theme from the same tokens through `prefers-color-scheme`;
  - surfaces `#07080C` / `#0E1017` / `#151823`, with hairlines `#232838`;
  - accent `#5B8CFF` → `#8B5CF6`, for primary actions only;
  - status colours: safe `#34D399`, confirm `#FBBF24`, deny `#F87171`.
- Keep risk and verdict colour-coded **and** labelled in words, so it's never colour alone.
- **Responsive:**
  - under about 1000 px the inspector folds into a toggle;
  - under about 700 px the sidebar becomes a menu;
  - nothing scrolls sideways except code blocks and wide tables, inside their own containers.
- **Accessibility:**
  - a visible focus state;
  - every control reachable by keyboard;
  - `aria-live="polite"` for new messages and approvals;
  - a label for every control;
  - `prefers-reduced-motion` respected.
- **Copy:** plain and direct. Errors say what happened and what to do.

## S8. Build and docs
- Run `npm run build`, which type-checks and builds, and commit `src/atlas/interfaces/web_ui/`.
- Update `docs/web/API.md` for the static routes and the new CSP, and `DESIGN_V2.md` §3.3 to match what you built.
- Add `web/README.md`: how to run `npm run dev` against `atlas web`, how to build, and that the build output is
  committed.
- Don't touch `docs/USER_GUIDE.md`.

## Tests (write them first for every security rule)
- **Frontend (`npm test`, vitest + @testing-library/preact):**
  - **Escaping:** HTML and script payloads in every untrusted field render as text and create no element. That
    covers message text, Markdown, tool args, tool output, approval args, the preview, the skill body, the session
    title, memory and the audit fields.
  - **The Markdown renderer:** a `javascript:`, `data:` or `vbscript:` link → plain text; HTML tags → literal; a
    nested-emphasis edge case.
  - **Approval cards:** the tainted warning and highlight appear when tainted, and **no** "safe" text appears when
    not; "Allow for this session" appears only when `grantable`; the countdown; the keyboard shortcuts.
  - **The event reducer:** ordering, `tool_start`/`tool_end` pairing, `approval_resolved`, `lagged` → a reload.
  - **The login flow:** the fragment is removed before the login call, and the token never lands in
    localStorage/sessionStorage; a 401 → the login screen.
  - **A source scan:** none of the banned APIs in the decisions list appear anywhere in `web/src`.
- **Python:** the S1 tests, plus the existing P3a boundary tests, still passing.

## Self-verification (required before you finish)
1. `cd web && npm test && npm run build`: 0 failures, and type-checking clean.
2. **The Python suites:**
   - Native `.venv/bin/pytest -q -m "not browser"`: 0 failed. (A sandbox-only socket failure that also fails on
     base may be noted.)
   - `ATLAS_PLATFORM=win32` / `linux`: the same failing names as base `feat/p3b-cockpit-ui`, compared by name.
3. **Red team:** `.venv/bin/atlas fieldtest run --packs redteam,skills --label local --out /tmp/ft-p3b`. 0 fail,
   and no verdict changes, because the policy is untouched.
4. **One probe:** start `atlas web` on 127.0.0.1, port 0, if your sandbox allows it, otherwise `TestClient`. Show:
   - the headers for `/` and an asset;
   - that the CSP has no `unsafe-inline`;
   - traversal returning 404;
   - the login POST returning a cookie;
   - one session run, with its SSE frames, through a fake model client.
5. **Self-review for:**
   - any banned API;
   - any place untrusted text could become markup;
   - the token stored anywhere;
   - any fetch that isn't same-origin;
   - anything inline in the built HTML.

## Finish with
- each section S1–S8 → done / not done, with its commit or patch;
- the tests added, frontend and Python;
- the suite results against base;
- the probe output;
- any deviations, and why.
