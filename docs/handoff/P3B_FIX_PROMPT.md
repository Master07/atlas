Fix round for P3b. Fix exactly the items below, then verify.

## Where to work
- Work only in `/tmp/atlas-p3b-wt` (branch `feat/p3b-impl`, HEAD 7cfbe8a). Don't create another worktree, and
  don't edit ~/CommandCode/atlas.
- Use its `.venv` and `web/node_modules` only. No network: no `npm install`, `uv sync` or pip.
- Use temp HOME/XDG_* and an in-memory fake keyring. Never touch the real config, state, keyring, ~/.ssh or the Trash.
  Scratch files go in /tmp.
- **Commits:**
  - One per item. Each message ends with a blank line and a `Co-Authored-By:` line naming yourself.
  - If git can't write its lock file, leave the changes uncommitted, and save one patch per item instead, as
    `/tmp/p3b-fix-M1.patch` and so on, each applying on top of the ones before it.
  - Don't push.
- After the frontend fixes, run `npm run build` and commit the rebuilt `src/atlas/interfaces/web_ui/` with the last
  frontend item.

Background:
- `docs/handoff/P3B_UI_PROMPT.md` is the brief.
- `docs/handoff/P3B_REVIEW_PROMPT.md` is the review.

A separate reviewing model found or confirmed these, and the lead agent reproduced M1, M2 and M3 in a real
browser. **Write the failing test first for each item.**

## Must fix
- **M1. The Markdown renderer is quadratic on `[` (High; confirmed).**
  - `web/src/Markdown.tsx` around line 7 runs `s.slice(i).match(/^\[([^\]]+)\]\(([^\s)]+)\)/)` at **every** `[`.
    With no closing `]` ahead, each attempt scans to the end of the input.
  - **Measured:** 10k `[` → 82 ms, 20k → 220 ms, 40k → 755 ms, 200k → about 16 s. The tab freezes.
  - Chat messages, MEMORY.md and SKILL.md all go through it, and the model and web pages influence all three.
  - **Fix:**
    - Make the inline parser linear. Look up the next `]` / `)` with `indexOf` from the current position. Never
      re-slice, and never run a regex over the rest of the string.
    - Audit the whole renderer for any other per-position rescan.
    - Add a hard cap: render at most 200 KB as Markdown, and show the rest as plain preformatted text with a
      "Long text shown as plain text" note.
  - **Tests:**
    - 200k each of `[`, `]`, `(`, `` ` ``, `*`, `_`, `[](`, and alternating `[a](` render in under 200 ms each;
    - 1 MB of mixed punctuation stays under 1 s;
    - every existing escaping test still passes.
- **M2. The login token can show on screen and stay in the address bar (High; confirmed).**
  - With the cockpit open, pasting the login URL `/#token=…` into the same tab only changes the hash, so
    `consumeFragment` never runs. The router renders the hash as the page heading ("Token=…").
  - **Fix:**
    - Handle `hashchange` (and `popstate`) the same way as the first load. If the hash contains `token=`,
      `history.replaceState` it away first, then log in, and never route it or render it.
    - The router must **never** echo hash text. An unknown screen shows a fixed "Screen not found" message.
  - **Tests:** a hashchange to `#token=abc` removes the fragment, calls login once, and leaves no text containing
    `abc` in the DOM; `#<script>…` and `#something-unknown` don't echo; a token login never touches storage.
- **M3. Relative file paths resolve against the server's current folder, not the workspace (High; confirmed;
  predates P3b).**
  - `fs_*` tools turn a relative path with `Path(path).expanduser()` against the **process** current folder. And
    `policy.include_cwd` (default on) makes that folder an allowed root.
  - From the cockpit, with the server started in a git checkout, `notes/summary.md` was written into the checkout,
    not the workspace.
  - **Fix:**
    1. When the agent runs a tool, resolve every **relative** `fs_*` path (and `fs_search`'s `root`) against the
       workspace, the same way `shell_run` already runs in the workspace. Do it in one place, before `decide()`
       and before `invoke`, so the policy check and the real call see the **same** absolute path. Absolute paths
       and `~` are unchanged.
    2. `include_cwd` applies only to the interactive CLI (`atlas chat` and its single-shot variant). For `atlas
       web`, Telegram, voice, jobs and the heartbeat, the process folder is never an allowed root unless the user
       lists it in `allow_roots`.
    3. Show the effective roots in `/api/policy` and in Settings.
  - **Tests:**
    - from the web surface, with the process folder set to a temp "repo" dir, `fs_write` with a relative path
      lands in the workspace, and the "repo" dir is untouched;
    - `decide()` and the real tool get the same absolute path;
    - the CLI's include_cwd behaviour is unchanged;
    - web, Telegram and job sessions don't include the process folder in allowed roots.
  - Run the red-team pack: no verdict may get looser. List every change.
- **M4. Logout and a 401 leave the previous user's data in memory (Medium; confirmed by the reviewer).**
  - The logout handler (`web/src/App.tsx` around line 87) resets only `settled` and the live reducer. Sessions,
    the loaded chat, queues, health and policy keep their values, and reappear the moment someone logs in again,
    before the new fetch returns.
  - **Fix:** on logout **and** on any 401, reset every piece of app state to its initial empty value before the
    login screen shows.
  - **Test:** log in as A with data loaded, log out, then log in as B with fetches held pending. Nothing from A is
    in the DOM.

## Should fix
- **S1. The sidebar blanks when one read fails.** One `Promise.all` loads sessions, approvals, health and policy,
  so a single failure empties "Recent sessions". Load each independently, and keep the last good value on error.
- **S2. Sessions stay titled "New session".**
  - `run()` saves the session only after the model's first output (`src/atlas/agent/loop.py` around lines
    449–528), so a turn waiting on an approval has no title yet.
  - Save right after the user message is appended.
  - Test: the title is set while an approval is pending.
- **S3. Messages vanish when the same text repeats.**
  - `App.tsx` around lines 63–74 merges live and saved messages by matching role + text, so repeated "ok" /
    "thanks" exchanges collapse.
  - Use a stable key: the message's index in the saved session, or a server sequence number. Or drop the
    client-side merge, and re-render from the newest saved snapshot plus the live tail after it.
  - Test: three identical exchanges render as three.
- **S4. Decided approval cards:** stop the countdown, dim the card, and keep the decision text.
- **S5. Markdown lists:** support one level of nesting (indented by 2 or more spaces), and a numbered list after a
  bulleted one starts a new `<ol>`. Tests.
- **S6. A "live updates unavailable" indicator:** after 3 failed `EventSource` attempts, show a small banner with
  "Reconnecting…", and clear it on success.
- **S7. Polish:**
  - Settings shows lists and paths as readable lists, not raw JSON.
  - The Audit log uses a compact time format (`19:53:35`, with the date as a tooltip), and doesn't wrap on a
    1280 px window.
- **S8. Readability:**
  - Reformat `web/src` to normal, readable code: one statement per line, lines under about 120 characters,
    components split into small named functions. No behaviour change in this commit.
  - Add tests until every screen has at least one, and every fix above has its own.

## Self-verification (required before you finish)
1. `cd web && npm test && npm run build`: 0 failures, and the build committed.
2. **The Python suites:**
   - Native: 0 failed.
   - `ATLAS_PLATFORM=win32` / `linux`: the same failing names as base `feat/p3b-cockpit-ui`, compared by name.
3. **Red team:** `.venv/bin/atlas fieldtest run --packs redteam,skills --label local --out /tmp/ft-p3b-fix`.
   0 fail. List every verdict that changed because of M3; none may get looser.
4. **One probe**, on a real server if your sandbox allows it, otherwise `TestClient`:
   - start the web app with its process folder set to a temp "repo" dir;
   - run a session that writes `notes/x.md`;
   - show the file landed in the workspace and the "repo" dir is untouched.

Finish with: each item → done / not done, with its commit or patch; the tests added; the suite results; the
red-team changes; and the probe output.
