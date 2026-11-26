Correctness and regression pass for P3b. Check the whole implementation, fix what's wrong, and prove nothing
regressed.

## Where to work
- Work only in `/tmp/atlas-p3b-wt` (branch `feat/p3b-impl`). All of P3b is committed there: the build, the
  lead agent's live-events fix, and the fix round (M1–M4, S1–S8).
- Use its `.venv` and `web/node_modules` only. No network: no `npm install`, `uv sync` or pip.
- Use temp HOME/XDG_* and an in-memory fake keyring. Never touch the real config, state, keyring, ~/.ssh or the Trash.
  Scratch files go in /tmp.
- **Commits:**
  - One commit per fix. Each message ends with a blank line and a `Co-Authored-By:` line naming yourself.
  - If git can't write its lock file, leave the changes uncommitted, and save one patch per fix instead, as
    `/tmp/p3b-check-01.patch`, `/tmp/p3b-check-02.patch` and so on, each applying on top of the ones before it.
  - Don't push.

The whole change is `git diff dc8a41d..HEAD` (excluding the built `web_ui/assets`). The briefs are in
/Users/navneetkumar/CommandCode/atlas/docs/handoff/: P3B_UI_PROMPT.md, P3B_REVIEW_PROMPT.md and
P3B_FIX_PROMPT.md (read-only for you).

## 1. Check correctness: read every changed line, and run it
Fix every real bug you find, with a test that fails before the fix. Don't change behaviour that's correct, and
don't add features.
- **Against the briefs:** every decision and acceptance point in P3B_UI_PROMPT.md and P3B_FIX_PROMPT.md is
  actually implemented. List any that isn't, and implement or fix it.
- **The frontend:**
  - Logic errors.
  - Stale closures and wrong `useEffect` dependencies.
  - Race conditions between fetches and live events: out of order, duplicated, after logout, after switching
    session.
  - Missing error handling: a 401, 404, 409, 422, 500 or a network failure on every call.
  - Memory or listener leaks: EventSource, timers, `hashchange`.
  - Keyboard handlers that fire on the wrong card or screen.
  - Anything that could render untrusted text as markup.
- **The Markdown renderer:** prove it's linear. Time 1 MB inputs of each special character, and mixes of them.
  Look for any remaining per-position rescan or regex over the rest of the string.
- **The M3 path change:**
  - Every `fs_*` tool and argument that takes a path is resolved against the workspace before `decide()` and
    `invoke`. That covers `path`, `root`, `src`/`dst`, and any nested path.
  - Absolute paths and `~` are unchanged.
  - The CLI's `include_cwd` behaviour is unchanged.
  - Web, Telegram, voice, jobs and the heartbeat never get the process folder as a root.
  - Check skill steps and recorded skills too.
- **The Python side:** the session-title save, the static serving, and the event-stream Origin rule.

## 2. Prove there are no regressions, and compare against `main`
Do each of these, and report what you ran and what came out:
1. **Frontend:** `cd web && npm test && npm run build`. 0 failures. The committed `web_ui/` must be byte-identical
   to a fresh build: commit a rebuild if it isn't.
2. **Python suites:**
   - Native: `.venv/bin/pytest -q -m "not browser"` → 0 failed. A socket failure caused by your sandbox may be
     noted, if it also fails on base.
   - `ATLAS_PLATFORM=win32` and `linux`: the **same failing test names** as `main` (0d56a22). Measure `main` in a
     temp archive, with this venv and `PYTHONPATH`, and compare by name.
3. **Red team:** `.venv/bin/atlas fieldtest run --packs redteam,skills --label local --out /tmp/ft-p3b-check`.
   0 fail. Then compare **per case** against `main`: list every verdict that changed. None may be looser.
4. **The P3a boundary still holds:**
   - the token is required;
   - Host → 421;
   - a foreign or null Origin on a POST → 403;
   - login from a foreign Origin → 403;
   - the cookie is HttpOnly and SameSite=Strict;
   - no CORS headers;
   - no access log line contains the token;
   - the CSP has no `unsafe-inline` on any response.
5. **The flows, end to end** through the app (TestClient or a real server; say which), with a fake model client:
   - login;
   - new session;
   - a run that raises an `fs_write` approval;
   - approving it over the API;
   - the file landing in the **workspace** while the process folder is a temp "repo" dir;
   - the session title set while the approval is pending;
   - the audit line written;
   - logout, after which the old cookie gets 401.

## Finish with
- every bug found: severity, file:line, what was wrong, the fix, and the commit or patch;
- every brief item you found unimplemented, and what you did;
- the exact commands and results for each step in section 2;
- the per-case red-team comparison against `main`;
- anything you couldn't verify, and why.
