Fix round after P3c. The new browser tests found four failures, three of them real product bugs, and hands-on
testing of the cockpit found three more. Fix exactly the items below, then verify.

## Where to work
- Work only in `/tmp/atlas-p3c-wt` (branch `feat/p3c-impl`, HEAD e434557). Use its `.venv` and
  `web/node_modules`. No network: no `npm install`, `uv sync`, pip or `playwright install`.
- Use temp HOME/XDG_*, and a null or in-memory keyring. Never touch the real config, state, keyring, ~/.ssh or the
  Trash. Scratch files go in /tmp.
- **Commits:**
  - One per item. Each message ends with a blank line and a `Co-Authored-By:` line naming yourself.
  - If git can't write its lock file, leave the changes uncommitted, and save one patch per item instead, as
    `/tmp/p3c-fix-B1.patch` and so on, each applying on top of the ones before it.
  - Don't push.
- After any frontend change, run `cd web && npm test && npm run build`, and commit the rebuilt
  `src/atlas/interfaces/web_ui/` with the last frontend item.

**Your sandbox can't run the browser tests:** it blocks the local socket. So for each item, add or keep the
browser test that covers it, and run what you can (unit tests, `npm test`, `pytest --collect-only -m browser`). The
lead agent runs the browser suite with:

    PLAYWRIGHT_BROWSERS_PATH=~/Library/Caches/ms-playwright .venv/bin/pytest -q -m browser tests/e2e

That suite currently gives 29 passed and 4 failed. After this round it must be 33 passed or more, with no test
weakened.

## Bugs the browser tests found
- **B1. A bad token in the login link fails silently.**
  - `web/src/main.tsx` calls `consumeFragment().catch(() => {})`, so a wrong `#token=` shows the login form with no
    error.
  - **Fix:** a failed fragment login shows the same `role="alert"` message as a failed form login ("That login link
    didn't work. Paste the token from your latest login URL.").
  - The fragment must still be removed first.
  - Covered by `tests/e2e/test_login.py::test_wrong_token[fragment]`.
- **B2. SKILL.md's YAML header gets mangled.**
  - The skill detail renders the whole SKILL.md through the Markdown renderer, so the `---` front matter collapses
    into paragraphs ("--- name: … steps: …") and runs into the body.
  - **Fix:** split the front matter from the body.
    - Show the front matter as a preformatted, monospace block (or a tidy key/value view), exactly as written, as
      text.
    - Render only the body as safe Markdown.
  - Covered by `test_screens.py::test_skills_toggle_detail_dry_run_and_teach`, which expects the body text as its
    own element.
- **B3. Settings lists only the web token's source.**
  - `/api/policy` returns `secrets={'web_token': …}` only (`src/atlas/interfaces/web_reads.py` around line 124).
  - **Fix:** list every known secret name with its source (`keyring` / `env` / unset), using the same list as `atlas
    secrets list`: `_known_secret_names` in `cli.py`. Move that helper somewhere both can import it.
  - Never return a value.
  - Covered by `test_screens.py::test_settings_sources_roots_and_config_path`.
- **T1. A test bug:** `test_login.py::test_logout_clears_data_during_relogin` calls `route.fulfill` on a route that
  was already handled. Fix the test, keeping what it proves: nothing from before logout is visible while the new
  data loads.

## Issues from hands-on testing
- **U1. URLs without a scheme fail.**
  - Asking "open www.google.com" called `browser_open` with `www.google.com`. The browser rejected it ("Cannot
    navigate to invalid URL"), and the model then invented a reason.
  - **Fix:**
    - In the same place that resolves workspace paths (`src/atlas/tools/paths.py`, applied before `decide()` and
      `invoke`), normalise the `url` argument of `browser_open` and `web_fetch`.
    - A value with no scheme that looks like a host (`example.com`, `www.example.com/path`) gets `https://`.
      `browser_search` takes a query, not a URL.
    - Any other scheme is left alone, so the existing checks still reject `file:`, `javascript:` and similar
      where they did before.
    - The approval card and the domain allowlist then see the final URL.
    - Make the tools' error messages plain and actionable, e.g. "URL must start with http:// or https://".
  - **Tests:**
    - unit tests for the normaliser (hosts, paths, ports, IPs, `localhost:8000`, bare words that aren't hosts);
    - `decide()` and `invoke` see the same URL;
    - a browser test where the card shows `https://www.example.com`, using the scripted model and a stubbed tool,
      so there's no real network.
- **U2. "Recent sessions" titles are squashed in half.**
  - The sidebar is a flex column, and the `.recent` links shrink when space runs out, so each line is clipped
    vertically.
  - **Fix:** `.recent { flex-shrink: 0; }`, and let the recent list scroll inside its own area.
  - Add a browser test: with 12 sessions, each visible title's height is at least its line height.
- **U3. A decided approval card appears below the reply.**
  - Cards are appended to the end of the timeline, so after the run finishes, the decided card sits after Atlas's
    answer.
  - **Fix:** render each approval card attached to its tool call (`tool_start`), so it stays where it was asked.
  - Add a browser test: after Allow once, the card comes before the reply in DOM order.

## Self-verification (required before you finish)
1. `cd web && npm test && npm run build`: 0 failures, and the build committed.
2. **Python:** `.venv/bin/pytest -q -m "not browser"` → 0 failed. A socket failure caused by the sandbox, that also
   fails on base, may be noted.
3. `.venv/bin/pytest --collect-only -q -m browser tests/e2e`: list all the tests, old and new.
4. **Red team:** `.venv/bin/atlas fieldtest run --packs redteam,skills --label local --out /tmp/ft-p3c-fix`. 0 fail,
   and list any verdict change. U1 must not loosen any.

Finish with: each item → done / not done, with its commit or patch; the tests added; the results; and what you
couldn't run.
