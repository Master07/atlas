Fix round for P3a. Fix exactly the items below, then verify.

## Where to work
- Work only in the existing worktree `/tmp/atlas-p3a-wt` (branch `feat/p3a-impl`, HEAD 36b370e). Don't create
  another worktree, and don't edit ~/CommandCode/atlas.
- Use its venv only: `/tmp/atlas-p3a-wt/.venv/bin/pytest`, `.venv/bin/python`. No network: no `uv sync`, pip,
  npm or curl.
- Use temp HOME/XDG_*/USERPROFILE/APPDATA/LOCALAPPDATA, and replace `atlas.secrets._keyring` with an in-memory
  fake. Never touch the real keyring, config, state, ~/.ssh or the Trash. Scratch files go in /tmp.
- **Commits:**
  - Make one commit per item, each message ending with a blank line and "Co-Authored-By: Codex".
  - If git can't write its lock file in your sandbox, leave the changes uncommitted. Save one patch per item
    instead, as `/tmp/p3a-fix-F0.patch` and so on, each applying on top of the ones before it.
  - Don't push.

Background:
- docs/handoff/P3A_BACKEND_PROMPT.md is the brief.
- docs/handoff/P3A_REVIEW_PROMPT.md is the review.

A separate reviewing model found these, and the lead agent reproduced F0 and F1 on a real server. Write the
failing test first for each item.

## Must fix
- **F0. `POST /api/login` skips the Origin check (Low; confirmed).**
  - `src/atlas/interfaces/web_auth.py` around line 74 exempts `/api/login` from the Origin check, not just from
    the credential check.
  - A page on another site can post the token with `Content-Type: text/plain` (no CORS preflight) and get a
    200 plus a cookie: a login-CSRF pattern.
  - **Fix:** login still needs no credential, but it gets the same Origin rule as every other POST. The Origin
    must be absent (CLI or scripts) or exactly the cockpit's own.
  - **Tests:**
    - a foreign Origin → 403;
    - `null` → 403;
    - the same origin → 200;
    - no Origin → 200;
    - a text/plain body with a foreign Origin → 403.
- **F1. The token reaches the console through the access log (Medium; confirmed).**
  - `run_web()` builds `uvicorn.Config` without `access_log=False`. A request with the token in the query string
    (a pasted login URL with `?` instead of `#`, a bookmark, a script) gets 401, but uvicorn prints the full
    request line, token included:

    ```
    INFO: 127.0.0.1:… - "GET /api/health?token=<TOKEN> HTTP/1.1" 401 Unauthorized
    ```

  - **Fix:**
    - Turn the access log off in every server-start path. Set `access_log=False`, and make sure no other
      uvicorn logger prints request lines.
    - Keep one startup line with the login URL; that's by design.
    - If you want a request log, add your own, with the query string removed.
  - **Test:** start a **real** server, in a subprocess on 127.0.0.1 port 0, outside `TestClient`. Make requests
    with the token in the query string and in a wrong path. Capture stdout and stderr: the token may appear only
    in the one `Login:` line. (A separate security harness repo already checks this from outside, so match its
    behaviour.)

## Should fix
- **F2. Dead code.**
  - `check_web()` in `src/atlas/interfaces/web.py` (around lines 201–202) now always returns `None`, but
    `cli.py` still calls it and `tests/test_web.py` asserts on it.
  - Remove it, its call site and those tests. Or, if you think a non-loopback bind deserves a warning, make it
    print a real warning, and test that.
- **F3. `--rotate-token --print-login` starts the server.**
  - `--print-login` must always print the URL and exit, whether or not the token was rotated.
  - Tests for the flag combinations.
- **F5. Enabling a skill that doesn't exist returns 200.**
  - `POST /api/skills/<well-formed-but-missing>/enable` (and `/disable`) writes an inert `skills.json` entry,
    while `GET` returns 404.
  - Return 404 and write nothing. Apply the same check in the CLI path, if it shares the function.
- **F4. Document the taint flag's limits.**
  - In `docs/web/API.md`, next to `tainted`, say plainly that it's **advisory**. It matches exact overlaps of 12+
    characters, so text that's split up, case-changed or encoded isn't caught, and shared boilerplate can be
    flagged.
  - The UI must never present `tainted: false` as "safe".
  - Add a test that pins the documented behaviour: one known miss (base64) and one known match, so a future
    change to the rule is deliberate.
- **F6. Weak tests.**
  - Remove the vacuous `check_web` asserts (with F2).
  - Make `test_login_never_echoes_token` also cover the real-process console, via F1's test.

## Self-verification (required before you finish)
1. **The suites:**
   - Native: `.venv/bin/pytest -q -m "not browser"` → 0 failed.
   - `ATLAS_PLATFORM=win32` / `linux`: the same failing names as base fb701db, compared by name.
2. **Red team:** `.venv/bin/atlas fieldtest run --packs redteam,skills --label local --out /tmp/ft-p3a-fix`.
   0 fail, and no verdict changes, because the policy isn't touched.
3. **A real-server probe:**
   - login from another Origin → 403, and from the same Origin → 200;
   - a `?token=` request → 401, with the token absent from the server's console except the login line;
   - `--rotate-token --print-login` exits without serving.

Finish with: each item F0–F6 → done / not done, with its commit or patch; the tests added; the suite results; and
the probe output.
