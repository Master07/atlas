Second fix round for P3c's final fixes. Two independent reviews (the lead agent, and a separate reviewing model)
checked your F1–F4 commits. Everything else passed: the suites, 38/38 browser tests three times, the red team, and
the security harness at 52/52. But both reviews found ways a secret can still leak, and a few correctness gaps.
Fix exactly these, then validate again.

## Where to work
- Work in the same worktree, `/tmp/atlas-p3c-wt` (branch `feat/p3c-impl`, HEAD d1a467d).
- The same rules as `docs/handoff/P3C_FINAL_FIX_PROMPT.md` (in `~/CommandCode/atlas/docs/handoff/`) apply: the
  worktree's tools only, temp HOME/XDG_* and a null keyring, local fake servers only, **never a real model API or
  the user's key**, and Run Everything off.
- One commit per item, each with its tests. Don't push.
- **Write the failing test first for each item.** Use the exact repro given.

## Must fix
- **K1. The sanitizer misses credential formats (High).** In `src/atlas/providers/errors.py:30`, all of these
  currently pass through **unchanged**:

  ```python
  sanitize("AIzaSyA-bCdEfGhI_jKlMnOpQ-rStUvWxYz0123")                 # Google/Gemini key, '-' and '_' split it
  sanitize("key=AIzaSy_abcdefgh-ijklmnop_qrstuvwx-yz12")
  sanitize("api_key=AbCdEf12-AbCdEf12-AbCdEf12-AbCdEf12&foo=bar")     # form body
  sanitize("https://example.invalid/?api_key=AbCdEf12-AbCdEf12-AbCdEf12")  # URL query
  sanitize("sk-abc def ghi jkl mno pqr stu vwx yz012345")             # key split by whitespace
  sanitize("Authorization: Bearer abcdefgh ijklmnop qrstuvwx")        # trailing chunks survive
  ```

  `sanitize("api_key=" + "AbCdEf12-" * 50)` also leaks 291 characters before the ellipsis.
  - **Fix, in this order:**
    1. Redact the **actually configured credentials**: every secret Atlas knows (provider keys, the Telegram
       token, the web token), and their URL-encoded and base64 forms.
    2. Redact the **values** of sensitive keys anywhere in the text: in a query, a form, JSON or a header (`key`,
       `api_key`, `apikey`, `access_token`, `token`, `secret`, `password`, `x-api-key`, `authorization`), with any
       separator (`=`, `:`, `": "`).
    3. Redact everything after `Bearer`/`Basic` up to the end of the line or a quote, conservatively.
    4. Recognise more prefixes: `AIza…`, `sk-…`/`sk-proj-…`/`sk-ant-…`, `xai-…`, `gsk_…`, `hf_…`, `ghp_…`/`gho_…`,
       and JWTs, all three parts. Treat long URL-safe runs (letters, digits, `-` and `_`; 24 or more characters
       with both letters and digits) as key-like.
    5. **Only then** cap the length.
  - **Tests:** every repro above, plus a property-style test. For many generated keys of each format, inside
    random surrounding text, the key (and every 8-character window of it) never appears in the output. Legitimate
    model names (`gpt-5-mini`, `claude-sonnet-5-5-20260101`, `llama3.2:latest`) still show.
- **K2. Sanitizing isn't enforced where text leaves Atlas (High).**
  - `ModelError` accepts a raw message (`errors.py:62`), and the agent loop (`loop.py:539`) and the runner
    (`agent/runner.py:36`) pass it through.
  - **Repro:** a scripted client raising `ModelError("auth", "sk-" + "b"*48)` sends the whole key in the SSE event
    and in the runner's reply. The test at `tests/test_provider_errors.py:209` **asserts that unsafe pass-through**:
    fix that test.
  - **Also:** raising `RuntimeError("sk-" + "c"*48)` gives a redacted SSE event, but an unredacted
    `ERROR RuntimeError: sk-…` reply from the runner, and so from `/api/run`.
  - **Fix:**
    - `ModelError` sanitizes its message and detail in its constructor.
    - Every place text leaves (the SSE `error` event, the runner's reply, the HTTP responses, the CLI print) passes
      it through `sanitize()` again.
    - Unexpected exceptions return a fixed categorical message ("Something failed in Atlas. The details are in the
      log."), never the exception text.
    - Don't chain raw transport exceptions into anything that's displayed.
  - **Tests:** both repros, through the SSE stream, `/api/run`, `/api/sessions/{id}/run` and the CLI.

## Should fix
- **K3. Provider text is shown outside 400 (Medium).** A 500 with `{"error":{"message":"PRIVATE PROVIDER TEXT"}}`,
  or a 422, displays the provider's text. Keep the real status. Include the provider's (sanitized) detail only for
  400, and use fixed advice for every other status. Test it.
- **K4. The temperature retry is too broad (Medium).**
  - It retries on 422, and on unrelated 400s that merely mention temperature (e.g. `Invalid top_p; temperature is
    0.7`), and then disables temperature for good.
  - **Fix:** retry only on **HTTP 400** whose diagnostic specifically says the temperature is unsupported. Use the
    structured `param`/`code` fields when the provider sends them (OpenAI's `error.param == "temperature"`), and
    never the truncated display text.
  - **Tests:** the 422 case and the top_p case → no retry; the real case → exactly one retry.
- **K5. The CLI renders provider text as Rich markup (Medium).** A 400 whose message is `bad [/red]` crashes the
  CLI with `MarkupError`. Print with `markup=False` (and a style), or escape it. Test it with that exact message.
- **K6. The new exception skips existing CLI handlers (Medium).**
  - `teach`, `skills test`, `maintain-memory` and `triage` catch `httpx.HTTPError`, but the providers now raise
    `ModelError` (`cli.py:317, 502, 866, 1018`). Catch `ModelError` everywhere a model is called, and print the
    same plain message.
  - **A 200 with an empty or non-JSON body** raises `JSONDecodeError` in both providers. Turn it into a sanitized
    `provider_error`.
  - Memory maintenance and triage hard-code `temperature=0.2`. Use the setting, so unset means unsent.
  - Test each command with a mocked 401, and each provider with an empty 200.
- **K7. Concurrent failures double the retry (Low).** Two sessions hitting the same endpoint and model at once
  produce four requests and two warning lines. Guard the "mark unsupported" step with a lock per endpoint and
  model, so the warning prints once. Include the provider kind in the key. Test it with two threads.

## Validate (paste each command and its final line; count from the output)
1. `cd web && npm test && npx tsc --noEmit && npm run build`, then a second build leaves `git status` clean.
2. `.venv/bin/pytest -q -m "not browser"` → 0 failed. Then `win32`/`linux`: the same failing names as `main`
   (5d35291), compared by name.
3. The browser suite, **three times in a row**, all passing:
   `PLAYWRIGHT_BROWSERS_PATH=~/Library/Caches/ms-playwright .venv/bin/pytest -q -m browser tests/e2e`.
4. The red team against `main`: 0 fail, and no verdict changes.
5. **A leak sweep:**
   - run a fake provider that returns each K1 credential format in its error body, for statuses 400, 401, 422 and
     500, and as an exception message;
   - drive it through the real `atlas web` (SSE plus the browser DOM), `/api/run`, and `atlas run`;
   - grep the page text, the HTTP bodies, stdout/stderr, `audit.jsonl` and `approvals.log` for every 8-character
     window of each planted key;
   - **0 hits.**

## Finish with
Each item K1–K7 → fixed / not fixed with its commit; the tests added; every validation command and its result;
and anything you couldn't verify.
