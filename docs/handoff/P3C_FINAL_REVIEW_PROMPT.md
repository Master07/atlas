Review only, read-only: don't edit or commit anything, and don't start servers. No network.

A separate model fixed four bugs in the worktree `/tmp/atlas-p3c-wt` (branch `feat/p3c-impl`), in four commits:

    git -C /tmp/atlas-p3c-wt log --oneline 379544a..HEAD
    git -C /tmp/atlas-p3c-wt diff 379544a..HEAD -- src tests web/src docs

The brief it followed is `docs/handoff/P3C_FINAL_FIX_PROMPT.md`, which you'll find in that worktree.
- **F1:** a failed model run shows a plain error in the chat. New: `src/atlas/providers/errors.py`, with error
  categories and `sanitize()`.
- **F2:** `temperature` is optional and unsent by default, with one retry if a provider rejects it.
- **F3:** "address already in use" prints one plain line.
- **F4:** the web banner prints only after the bind; the CLI and the cockpit errors match.

Read the code, and the tests that cover it. You may run read-only commands and the tests with
`/tmp/atlas-p3c-wt/.venv/bin/pytest -q -m "not browser" <file>`, using temp HOME/XDG_* and
`PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring`. Never touch the real config, keyring or ~/.ssh.

## Check
1. **Secret leaks (the priority).** Can any API key, bearer token or provider secret reach the chat, an SSE
   event, an HTTP response, the console, `audit.jsonl`, `approvals.log` or an exception message?
   - Try key formats `sanitize()` might miss:
     - `sk-proj-…`, `sk-ant-…`, `xai-…`, `AIza…`;
     - a key split by whitespace or JSON escaping;
     - a key inside a URL query;
     - `Authorization: Bearer …` echoed back in a provider error body;
     - `api_key=` in a form-encoded body;
     - a key longer than the 300-character cap, cut so its first part leaks.
   - Does anything log the raw response *before* sanitizing?
2. **Error categories:**
   - connection refused, DNS, timeout, 400/401/403/404/429/5xx;
   - a non-JSON body, an empty body, a huge body, a body with HTML;
   - Anthropic's error shape versus OpenAI's.

   Is each mapped to the right category and advice? Is the provider's text shown only where the brief allows
   (400)?
3. **The temperature retry:**
   - Does it retry **only** on a temperature-specific 400, and only once?
   - Can the retry loop?
   - Is the "remember for this process" state per provider and model, or global? If two models share it, is that
     wrong?
   - Is it thread-safe, given that several sessions run at once?
   - Does Anthropic behave the same way?
   - Is unset really unsent, end to end, for Telegram, voice, jobs and the web?
4. **The UI:**
   - The error renders as text: no markup, no `innerHTML`.
   - The EventSource `error` collision fix: does a real network failure still reconnect, and does a server
     `error` event never trigger a reconnect loop?
   - The composer re-enables.
5. **F3 and F4:** the port message on every way of starting the server, IPv6 included. The banner order. No
   traceback anywhere.
6. **Regressions:** anything in these four commits that changes tool dispatch, `decide()`, the auth boundary or
   the CSP. List it.
7. **Tests:** spot-check five new tests. Would each fail on the old code? Are any assertions weaker than they
   claim?

## Output
- A table: area, ok / issue, evidence.
- Findings: severity, file:line, exact repro, suggested fix.
- A verdict: merge as-is, or the list of fixes needed first.
