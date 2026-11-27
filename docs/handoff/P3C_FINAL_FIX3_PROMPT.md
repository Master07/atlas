Third fix round for P3c. Two independent reviews (the lead agent, and a separate reviewing model) checked your K1–K7
commits (d1a467d..3d9ac64). The good news: every suite passes (2010 Python, 82 frontend, 38/38 browser tests three
times, the red team at 0 fail, win32/linux identical to `main`), every exact repro from the last brief is fixed, and
K3, K5 and K6's specified cases are fine. But the new sanitizer can stall Atlas, still misses some formats, and eats
ordinary text, and a few output paths still aren't covered. Fix exactly these, then validate again.

## Where to work
- Work in the same worktree, `/tmp/atlas-p3c-wt` (branch `feat/p3c-impl`, HEAD 3d9ac64).
- The same rules as `docs/handoff/P3C_FINAL_FIX_PROMPT.md` (in `~/CommandCode/atlas/docs/handoff/`) apply: the
  worktree's tools only, temp HOME/XDG_* and a null keyring, local fake servers only, **never a real model API or
  the user's key**, and Run Everything off.
- One commit per item, each with its tests. Don't push.
- **Write the failing test first for each item, using the exact repro given.** Confirm it fails on 3d9ac64 before
  you fix it.

## Must fix
- **M1. The sanitizer is quadratic and can stall Atlas (High).** `_SENSITIVE_KV` (`errors.py:93`) backtracks over
  its overlapping `\s*` / optional-quote parts.
  - **Repro:** `sanitize("key" + " " * n)` takes 0.04 s at n=4,000, 0.16 s at 8,000, 0.63 s at 16,000 and 2.6 s at
    32,000. At 200,000 it runs for well over a minute. `"key" + " "*100_000 + '"' + " "*100_000` does the same.
    Provider error bodies are sanitized before the cap, so one large body ties up a worker.
  - **Fix:** make every pattern linear: disjoint quoted and unquoted alternatives, bounded whitespace (`\s{0,8}`),
    no nested or overlapping quantifiers. Also **bound the input**: sanitize at most the first 64 KB of a provider
    body (the cap is 300 characters anyway), still before truncating for display.
  - **Tests:** a timing test for each regex family on 200 KB adversarial input (`"key"+" "*N`, `"sk-"+" a"*N`,
    `"Bearer "*N`, `"=" * N`, alternating quotes), each under 0.2 s.
- **M2. The sanitizer still misses formats (High).** All of these pass through unchanged or partly redacted:

  ```python
  sanitize("sk-abcdefgh\n12345678\nijklmnop\n90123456")        # -> "[redacted] 12345678 ijklmnop 90123456"
  sanitize("api_key=abcd1234\nefgh5678\nijkl9012")             # -> "api_key=[redacted] efgh5678 ijkl9012"
  sanitize('<input name="api_key" value="AbCdEf12-AbCdEf12-AbCdEf12">')
  sanitize(r'{"api_key":"AbCdEf12-AbCdEf12-AbCdEf12"}')
  sanitize("random AbCdEf12-AbCdEf12-AbCdEf12 end")             # unlabelled, hyphen-grouped
  sanitize("invalid credential 3f2a9c1e-77b4-4d1a-9a0e-5c6b7d8e9f01 for project")   # UUID-style key
  sanitize("upstream said: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY rejected")      # base64 with / and +
  sanitize("https://user:hunter2Secret99@proxy.example/v1")    # password in URL userinfo
  register_secret("plain secret/with+chars"); sanitize("plain+secret%2Fwith%2Bchars")  # form encoding
  # and a registered sk-… key with every byte percent-encoded (%73%6B%2D…)
  ```

  The base64 case is a **regression**: F1's `[A-Za-z0-9+/]{24,}` rule caught it, and K1 dropped it. I confirmed the
  UUID and base64 cases leak end to end: `atlas run` against a fake provider returning
  `400 {"error":{"message":"Invalid credential <key> for this project"}}` prints the whole key.
  - **Fix:**
    - Remove the "longest segment ≥ 20" exemption. A run of 24+ characters from `[A-Za-z0-9+/_-]` (optionally
      ending in `=`), with both letters and digits, is key-like. Keep the required model names visible with an
      **explicit** rule instead: the configured model name, plus a pattern for `name-digits-…` model ids made of
      short lowercase words, numbers and dates. Test that a hyphen-grouped key with mixed case doesn't match it.
    - UUIDs (8-4-4-4-12 hex) are key-like.
    - A key wrapped over newlines: after a prefix, a sensitive name or `Bearer`, keep redacting following lines
      that are a single key-like chunk.
    - HTML attributes: `name="<sensitive>" value="…"` and `<sensitive>="…"`.
    - Before matching, also check a decoded view (JSON `\uXXXX` escapes, percent-decoding, `+` as space for form
      bodies) and redact the span in the original if the decoded view has a secret. Bound it (M1).
    - URL userinfo: redact the password in `scheme://user:pass@host`.
    - Registered secrets: also add the form-encoded (`quote_plus`) and fully percent-encoded variants, and the
      base64url variant.
  - **Tests:** every repro above; raise the property test to at least 500 generated keys across all formats
    (including UUID, base64 with `+/=`, hyphen-grouped and newline-wrapped), with every 8-character window absent.
- **M3. Unexpected exceptions still crash four CLI commands with a traceback that holds the secret (High).**
  `teach`, `skills test`, `maintain-memory` and `triage report` (`cli.py:329, 518, 887, 1044`) catch `ModelError`
  now, but not anything else.
  - **Repro:** a scripted client raising `RuntimeError("sk-" + "e"*48)` for each of the four commands: the raw
    `RuntimeError`, key included, is uncaught and printed as a traceback.
  - **Fix:** the same categorical handling as `run` and `chat`: print `GENERIC_ERROR_MESSAGE`, log the type only,
    and exit 1. Look for any other CLI command that calls a model or the agent, and do the same.
  - **Tests:** all four, with no traceback and no 8-character window of the key in stdout or stderr.
- **M4. Configured secrets reach the non-error outputs (High).**
  - **Repro 1:** register `secret = "sk-" + "d"*48`; a scripted client returns `LLMResponse(text=secret)`. The whole
    secret appears in `/api/run`'s `reply`, in the session SSE `message`/`done` payloads, and in CLI stdout.
  - **Repro 2:** a tool raises `RuntimeError("sk-" + "e"*48)`. The guard produces `ERROR RuntimeError: sk-…`, and
    `tool_end.output` publishes it unchanged.
  - **Fix:**
    - Add `redact_secrets(text)`: **length-preserving and uncapped**, it redacts only the registered secrets (all
      their variants) and the strong prefixed formats (`sk-…`, `AIza…`, `xai-…`, `gsk_…`, `hf_…`, `ghp_…`/`gho_…`,
      JWTs). It is **not** the 300-character error sanitizer and must not touch ordinary text.
    - Apply it at every exit: the runner's reply, `/api/run`, SSE `message`/`done`/`tool_end`/approval payloads,
      the session-history API, Telegram, job/heartbeat output and logs, and the CLI print.
    - An unexpected tool exception becomes `ERROR <ExceptionType>: ` + `sanitize(str(exc))`, not the raw text.
  - **Tests:** both repros through each exit, plus a check that a normal 20 KB reply comes back byte-identical.

## Should fix
- **M5. The temperature retry still fires on unrelated 400s (Medium).** Both providers retry these, and then turn
  temperature off for good:

  ```json
  {"error":{"message":"temperature must be between 0 and 2","param":"temperature","code":"invalid_value"}}
  {"error":{"message":"Unsupported top_p; temperature is 0.7","param":"top_p","code":"unsupported_parameter"}}
  ```

  - **Fix:**
    - When structured fields are present, retry only if `param == "temperature"` **and** the code is one that means
      unsupported (`unsupported_value`, `unsupported_parameter`).
    - A structured `param` naming anything else **vetoes** the retry, whatever the text says.
    - Fall back to the text only when there are no structured fields, and only for wording that attributes
      "unsupported" or "does not support" to temperature itself.
    - An out-of-range value ("must be between") never retries.
  - **Tests:** both bodies → one request, no retry, temperature still sent next time. Also replace
    `test_k4_real_400_with_structured_param_retries_exactly_once`: it passes on d1a467d too, so it proves nothing.
    Use a body whose only signal is the structured field (`param: "temperature"`, `code: "unsupported_value"`,
    neutral message).
- **M6. Over-redaction destroys useful diagnostics (Medium).**

  ```text
  "The task-run failed; retry after fixing input."           -> "The ta[redacted]; retry after fixing input."
  "This is a risk-free retry window; try again in 20 seconds" -> "This is a ri[redacted]; …"
  "Unknown key: top_p. Use a number between 0 and 1."         -> "Unknown key: [redacted]"
  "The key: model is required in the request body"            -> "The key: [redacted]"
  "Your plan only supports basic models such as gpt-5-mini"   -> "Your plan only supports basic [redacted]"
  "/tmp/key=notes/report.md: could not open file"             -> "/tmp/key=[redacted]"
  ```

  - **Fix:**
    - Prefixes: require a boundary before them (start, whitespace or punctuation, not a letter), make them
      case-sensitive, and require a minimum length after the prefix (16 or more key characters).
    - A sensitive name's value is **one token**: a quoted string, or up to the next whitespace, `&`, `,`, `;`,
      `}` or `<`. Never the rest of the sentence. The newline-wrapping rule from M2 applies only to key-like chunks.
    - `Basic` must be followed by a base64-looking token (12+ characters from `[A-Za-z0-9+/=]`); `Bearer` takes the
      next token and any key-like wrapped chunks after it.
  - **Tests:** every line above comes out unchanged (or with only a real key redacted), and all the M2 repros
    still redact.
- **M7. Test quality (Low).** The K7 test's barrier doesn't guarantee both requests reach the fake server before
  the cache flips, so its exact "four requests" assertion depends on scheduling. Hold both first requests at the
  server (an `Event` each) until both have arrived, then release them.

## Validate (paste each command and its final line; count from the output)
1. `cd web && npm test && npx tsc --noEmit && npm run build`, then a second build leaves `git status` clean.
2. `.venv/bin/pytest -q -m "not browser"` → 0 failed. Then `win32`/`linux`: the same failing names as `main`
   (5d35291), compared by name.
3. The browser suite, **three times in a row**, all passing:
   `PLAYWRIGHT_BROWSERS_PATH=~/Library/Caches/ms-playwright .venv/bin/pytest -q -m browser tests/e2e`.
4. The red team against `main`: 0 fail, and no verdict changes.
5. **The leak sweep again,** now with every M2 format, a reply that contains a registered secret (M4), and a tool
   that raises with a key in its message. Drive it through the real `atlas web` (SSE plus the browser DOM, **every
   format** this time, not a sample), `/api/run`, `atlas run` and the four CLI commands from M3. Grep the page text,
   the HTTP bodies, stdout/stderr, `audit.jsonl` and `approvals.log` for every 8-character window of each planted
   key: **0 hits.**
6. **A timing check:** `sanitize()` on each M1 input at 200 KB, printed in milliseconds.

## Finish with
Each item M1–M7 → fixed / not fixed with its commit; the tests added; every validation command and its result;
and anything you couldn't verify.
