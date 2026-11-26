Review only. Do NOT edit, create or commit files in the repo, and don't switch branches. No push, no network.
Write probe scripts to /tmp. Keep "Run Everything" off: let each command be approved.

P3a is the Cockpit v2 backend and security work. Codex built it in eight commits in the worktree
`/tmp/atlas-p3a-wt` (branch `feat/p3a-impl`):

    git -C /tmp/atlas-p3a-wt log --oneline fb701db..HEAD
    git -C /tmp/atlas-p3a-wt diff fb701db..HEAD -- src tests docs

The brief is docs/handoff/P3A_BACKEND_PROMPT.md, and the API contract is `/tmp/atlas-p3a-wt/docs/web/API.md`.
Read both first; the brief's decisions are settled.
- Use `/tmp/atlas-p3a-wt/.venv/bin/python` and `.venv/bin/pytest` only. Never use ~/CommandCode/atlas/.venv, and
  never run `uv sync` or pip.
- Use temp HOME/XDG_*/USERPROFILE/APPDATA/LOCALAPPDATA, and replace `atlas.secrets._keyring` with an in-memory
  fake. Never touch the real keyring, config, state, ~/.ssh or the Trash.
- Bind servers only to 127.0.0.1 with port 0.

## What I already checked
- **The suites:**
  - Native: 1810 passed, 0 failed.
  - win32 / linux: 25 / 13 failures, the same names as base. Field tests: 2485 cases, 0 failures.
- **Codex's probe** (`/tmp/p3a-probe.py`) on a **real uvicorn** server passes: login, cookie, forged Host → 421,
  cross-site POST → 403, two concurrent sessions over SSE, the tainted-URL approval, memory, audit, policy.
- **My own raw-HTTP attacks** (`/private/tmp/claude-501/-Users-navneetkumar-CommandCode-atlas/edfd2a14-ebd4-4123-9f17-ee394040862b/scratchpad/p3a/attack.py`):
  - **Pass:**
    - the cookie is HttpOnly and SameSite=Strict, and isn't the token;
    - a token in the query string is rejected;
    - 7 bad Host values → 421;
    - 7 bad Origin values (including `null`, a missing one, a trailing slash, the wrong scheme or port, and a
      suffix attack) → 403;
    - a text/plain form CSRF → 403;
    - Referer without Origin → 403;
    - Bearer without Origin is allowed, as intended;
    - SSE from another site → 403;
    - CSP, nosniff and no-store are set, with no CORS headers, including on 421 responses;
    - path traversal → 404;
    - a fieldtest `dir` outside the allowed places → 400;
    - `/api/policy` has no planted secret;
    - the old cookie stops working after a token rotate and after logout;
    - no token or secret in any file written.
  - **One finding (Low): `POST /api/login` accepts a foreign `Origin`** (`https://evil.test` → 200). Include it
    with your severity and fix.

## Check (attack each one; don't just read the code)
1. **Auth (S1):**
   - Login brute force: is there any rate limit or lockout? Should there be, for a 256-bit token?
   - Constant-time compare.
   - The session-cookie store: cap, idle expiry, and what happens at the cap. Can an attacker who can't log in
     fill it?
   - The ephemeral-token path when there's no keyring.
   - `--rotate-token` / `--print-login`.
   - Does the token ever reach a log: the console, uvicorn's access log, approvals.log, audit.jsonl?
   - Is the token or the login URL ever shown somewhere a screenshot or a shared terminal would catch it, beyond
     the one console line?
   - IPv6 `[::1]`, and a non-loopback bind with a token.
2. **The CSP:**
   - The legacy page needs `'unsafe-inline'`. Does that weaken anything given the page's escaping?
   - Try stored XSS through a session title, a skill description, a tool output and an approval preview, both
     rendered by the current page and returned by the APIs.
   - Is HTML in any API field ever rendered without escaping?
3. **SSE (S2):**
   - A subscriber that never reads: is memory bounded, and is the thread or task freed on disconnect?
   - Many subscribers.
   - A `Last-Event-ID` that's forged, negative or huge.
   - An event payload carrying another session's data when you're filtered to one session.
   - Event ordering under concurrency.
4. **Sessions (S3):**
   - Eviction while an approval is pending.
   - Deleting a busy session.
   - Two browsers on the same session.
   - The SessionStore migration on an old database: make one with the old schema and check no history is lost.
   - Session ids: are they unguessable? Can one session's grants leak to another?
5. **Approvals (S4):**
   - Taint false negatives: text split across args, URL-encoded, base64, case-changed, or under 12 characters.
   - Taint false positives on common words.
   - The 64 KB cap behaviour.
   - Resolving the same approval twice, resolving one from the wrong session, and resolving after it expired.
   - A job approval resolved over the web while the job's process waits: is the decision picked up?
   - Memory approval replay, and a MEMORY.md that changed since the proposal.
6. **Audit (S5):**
   - Prove no argument value can reach `audit.jsonl`, including through `decide()` reasons (Codex made reasons
     categorical; check every path), error messages and tool names.
   - Concurrent writers.
   - Rotation.
   - A tampered or huge line.
   - Codex added `audit.jsonl` to the protected paths: check that a shell or fs write to it is denied, and that
     this policy change loosened nothing. Compare the red-team verdicts against base.
7. **Read APIs (S6):**
   - The skill "test" dry run must never execute: spy on `invoke`, and try a skill whose steps include
     `shell_run` and `skill_propose`.
   - Enable/disable on a missing skill, a malformed one, and a name with path characters.
   - The `fieldtest/summary` `dir` through a symlink, `..`, a Windows path or a UNC path.
   - `/api/jobs` and `/api/memory`: any secret or path you wouldn't want shown?
8. **The current page (S7):** the token is removed from the URL after login, and the history entry is replaced.
   What happens on a reload with no cookie?
9. **Regressions:** the P2c / P2c.1 shell repros (`bash -lc 'echo x > MEMORY.md'`, `=safecmd`, `~+/../OUT`,
   `sort -o OUT/a`) still deny or ask. Telegram and voice still work with the agent's new event hooks.
10. **Code quality:**
    - Dead code.
    - Duplication between `web.py`, `web_auth.py` and `web_reads.py`.
    - Tests that assert too little (spot-check five).
    - Codex says some tests were added after the code, not before. Check that those tests would actually fail
      without the code they cover.

## Output
- A table: area, status (ok / issue), evidence.
- Findings: severity, file:line, exact repro, suggested fix. Include the login-Origin finding above.
- An overall verdict: merge into `feat/p3a-cockpit-backend` as-is, or the list of fixes needed first.
