Implement P3c: end-to-end browser tests for the Cockpit v2. Then verify everything you can.

P3a built the backend, and P3b built the UI. Two serious bugs reached a real browser even though every unit test
passed:
- the live-event stream was refused, because browsers send no `Origin` on a same-origin GET;
- the login token appeared on screen when the login URL was pasted into an open tab.

P3c makes the real flows run in a real browser on every change, so bugs like those can't come back unnoticed.

## Where to work
- Work in `/tmp/atlas-p3c-wt` (branch `feat/p3c-impl`). Its venv is `.venv/`, and `web/node_modules` is installed.
- **Commits:**
  - One per section. Each message ends with a blank line and a `Co-Authored-By:` line naming yourself.
  - If git can't write its lock file, leave the changes uncommitted, and save one patch per section instead, as
    `/tmp/p3c-S1.patch` and so on, each applying on top of the ones before it.
  - Don't push.

Read first:
- `docs/web/API.md`: the API contract.
- `docs/handoff/P3B_UI_PROMPT.md` and `P3B_FIX_PROMPT.md`: what the UI must do.
- `web/src/`: the screens.
- `tests/test_browser_tool.py`: the existing `browser` pytest marker.
- `.github/workflows/test.yml`: CI.

## Environment rules (headless: nobody can approve anything)
- **No network.** Never run `pip`, `uv sync`, `npm install` or `playwright install`.
  - Python Playwright 1.64.1 is already in `.venv`.
  - A Chromium build is already cached for it (`~/Library/Caches/ms-playwright/chromium-1248` and
    `chromium_headless_shell-1248`).
  - Google Chrome is also installed.
- **Your sandbox probably can't open local sockets or launch a browser.** Earlier rounds found that binding
  127.0.0.1 was denied. So:
  - write the tests;
  - run everything that doesn't need a socket or a browser: collection with `pytest --collect-only -m browser`,
    the unit tests, the type check and the frontend tests;
  - say clearly which browser tests you **couldn't run**.

  The lead agent runs them outside your sandbox and sends back any failures. Don't weaken a test so it passes in
  your sandbox.
- Use temp HOME/XDG_*, an in-memory or null keyring (`PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring`), and
  127.0.0.1 only. Never touch the real config, state, keyring, ~/.ssh or the Trash.

## Decisions already made (don't reopen)
- **Python + pytest + Playwright (sync API).** Tests go in `tests/e2e/`, marked `@pytest.mark.browser`, so the
  normal `-m "not browser"` CI run skips them.
- **A real server and a fake model.** Start the real FastAPI app (`atlas.interfaces.web.build_app`) under a real
  `uvicorn.Server`, on 127.0.0.1 port 0, in a background thread. Run it inside a sandboxed `Settings`: temp
  workspace and state, token from `ATLAS_WEB_TOKEN`, null keyring.
- **The model is a scripted fake client**, injected by monkeypatching `atlas.interfaces.web.build_client`. Each
  test scripts the replies and tool calls it needs: for example an `fs_write`, then a final answer. No real model,
  and no product code changes just for testing.
- **The browser:** Playwright's bundled Chromium, headless by default, with `ATLAS_E2E_HEADED=1` to watch.
  - Every test collects console errors and **CSP violation reports**: listen for `securitypolicyviolation` in the
    page, and for console messages containing "Content Security Policy". Any of them fails the test.
  - Every test also fails on an unhandled page error.
- **Wait for state, not for time.** Use `expect(...)` and locators, never fixed `sleep`s.
- **Fixtures in `tests/e2e/conftest.py`:**
  - `cockpit`: the server, plus the URL, token, workspace, state dir and a way to script the fake model;
  - `page`: a fresh browser context, so cookies are never shared between tests.

## S1. The harness
- **The fixtures above.** The server thread stops cleanly after each test, and the temp dirs are removed.
- **A helper** `login(page)` that opens `/#token=…` and waits for the shell.
- **The fake model:** a small class in `tests/e2e/fake_model.py`. It takes a list of turns: tool calls, or final
  text. It can also block on an event, so a test can hold the agent at an approval.
- **`docs/web/E2E.md`:** how to run the tests (`uv run pytest -m browser tests/e2e`), how to run them headed, and
  what each test covers.

## S2. Login and the token
- **The login URL works:** the shell appears, the fragment is gone from `page.url`, and the token is nowhere in
  `page.content()`.
- **The link pasted into an already-open tab** (`page.goto(base + "/#token=…")` after login): the same result. The
  token is never in the URL, the DOM or the heading. Check `history.length` entries too, by evaluating
  `location.href` after `history.back()`.
- **A wrong token** in the fragment or the login form → an error message, with no shell.
- **Storage:** `localStorage` and `sessionStorage` are empty after a login.
- **Logout:** the login screen appears, and no session title or message from before is in the DOM. Then log in
  again, and nothing from before shows while the new data loads. Use `page.route` to delay `/api/sessions`.
- **A 401 mid-session** (rotate the token server-side with `app.state.auth.rotate()`): the next action shows the
  login screen, with no stale data.

## S3. Chat and approvals (the core flow)
- **A new session, then a message.** The fake model calls `fs_write` on `notes/e2e.md`.
  - The approval card appears **through the live event stream**. Assert that the `/api/events` response status is
    200, with `page.on("response")`.
  - The card shows the full args, and the resolved **workspace** path.
  - The countdown is visible.
  - "Allow for this session" is visible for `fs_write`.
  - **Allow once**, then:
    - the reply appears;
    - the card shows "Allowed once" and its countdown stops;
    - the file exists **in the workspace**;
    - the server's process folder (a temp "repo" dir: start the server with `os.chdir` into it inside the
      fixture, or `monkeypatch.chdir`) stays empty.
- **Deny:** the tool doesn't run and no file is created. The reply reflects the denial.
- **Keyboard:** with a card focused, Ctrl/Cmd+Enter allows and Esc denies. With two pending cards, Esc denies the
  focused one only.
- **A `shell_run` approval** never shows "Allow for this session".
- **Taint:** the fake model runs `fs_read`, whose result contains a 20-character marker, then `web_fetch` with that
  marker in the URL query. The card shows the warning text, and the marker is highlighted in the query table.
  Then a `web_fetch` with untainted text shows **no** "safe" / "verified" text anywhere.
- **Session titles:** while the approval is pending, the sidebar already shows the message as the title.
- **Busy:** a second send while running shows "This session is busy". The composer is disabled while running.

## S4. The other screens
- **Approvals:** live, jobs and memory tabs with counts.
  - Create a job approval with `atlas.job_approvals.request`, and a memory proposal with
    `memory_maintenance.propose_unattended`.
  - Approve the memory proposal from the UI: MEMORY.md changes.
  - Tamper with the proposal file first in a second test: the UI shows the 409 reason, and MEMORY.md is unchanged.
- **History:** open a session (`#chat/<id>`), delete one with the in-page confirmation, and check a busy session
  can't be deleted.
- **Skills:** save a skill directly through `SkillStore` in the fixture.
  - The list shows it; the detail shows the SKILL.md text.
  - Enable and disable round-trips.
  - The **dry-run test** shows each step's verdict under "Dry run: nothing was executed", and a spy confirms nothing
    ran.
  - "Teach a skill" opens a chat with the composer prefilled.
- **Memory:** a MEMORY.md of 200,000 `[` characters, then a mix of 200 KB of `[`, `*`, `` ` `` and `_`. The screen
  renders in under 2 s (measure in the page with `performance.now()`), and no CSP or console errors appear.
- **Audit log:** after the S3 flow, the `fs_write` line is listed. The filter by tool works. No argument value (the
  file content) appears anywhere on the page.
- **Settings:**
  - Plant `OPENAI_API_KEY=sk-e2e-planted-…` in the environment: the page shows "env" as its source and never the
    value.
  - The workspace is listed as an allowed root, and the server's process folder is **not**.
  - The config file path is shown.

## S5. Safety nets on every page
- **Visit every screen** (`#chat`, `#approvals`, `#history`, `#skills`, `#schedules`, `#memory`, `#audit`,
  `#settings`) and assert:
  - no CSP violation and no console error;
  - no inline `<script>` or `style` attribute in the live DOM, apart from Preact `style` props if any (list
    them);
  - every `<a>` with an external `href` has `rel="noopener noreferrer"`.
- **An injection sweep:** the fake model replies with, and a tool output contains,
  `<img src=x onerror=window.__pwned=1>`, `<script>window.__pwned=1</script>` and `[x](javascript:window.__pwned=1)`.
  After rendering and clicking the link, `window.__pwned` is undefined.
- **Unknown hashes** (`#<script>…`, `#nonsense`) show a fixed "Screen not found" message. The hash text isn't in the
  DOM.

## S6. CI
- Add a job `e2e` to `.github/workflows/test.yml`, on `ubuntu-latest` only:
  1. `uv sync`;
  2. `uv run playwright install --with-deps chromium`;
  3. `uv run pytest -q -m browser tests/e2e`.
- The existing matrix job stays as it is.
- Upload Playwright traces as an artifact on failure: use `context.tracing` in the fixture, and save it only when
  the test fails.
- Don't run `playwright install` yourself; the CI job will.

## Self-verification (required before you finish)
1. **What runs in your sandbox:**
   - `.venv/bin/pytest -q -m "not browser"` → 0 failed;
   - `.venv/bin/pytest --collect-only -q -m browser tests/e2e`: list the collected tests;
   - `cd web && npm test && npx tsc --noEmit`: 0 failures.
2. **The browser tests:** try `.venv/bin/pytest -q -m browser tests/e2e`. If your sandbox blocks sockets or the
   browser, say so, with the exact error, and stop there. The lead agent runs them.
3. **Self-review:**
   - no `sleep`-based waiting;
   - every test uses a fresh context;
   - no real model or network;
   - no test that would pass on the old, buggy code. For each of the P3b bugs (the live-event 403, the token on a
     hash change, the relative path landing outside the workspace, stale data after logout, the Markdown
     freeze), name the test that would fail on that bug.

## Finish with
- each section → done / not done, with its commit or patch;
- the collected test list;
- what you could and couldn't run, and why;
- for each P3b bug, the test that guards it.
