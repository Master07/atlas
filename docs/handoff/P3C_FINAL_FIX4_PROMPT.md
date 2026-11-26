Fourth fix round for P3c. Two independent reviews (the lead agent, and a separate reviewing model) checked the M1–M7
commits (3d9ac64..6454375). M3, M5 and M7 hold up, and every suite passes: 2572 Python tests, 39/39 browser tests
three times (including the real-process leak sweep, `tests/e2e/test_leak_process.py`), the red team at 0 fail with no
change from `main`, and win32/linux identical to `main`. These gaps remain; the lead agent reproduced every one. Fix
exactly these, then validate again.

## Where to work
- The same worktree, `/tmp/atlas-p3c-wt` (branch `feat/p3c-impl`, HEAD 6454375), and the same rules as
  `docs/handoff/P3C_FINAL_FIX_PROMPT.md`: the worktree's tools only, a temp HOME/XDG_* and a null keyring, local
  fake servers only, **never a real model API or the user's key**, and no network.
- One commit per item (or one patch per item if you can't commit), each with its tests. Don't push.
- **Write the failing test first for each item, using the exact repro, and confirm that it fails on 6454375.**

## Must fix
- **N1. Two matchers are still quadratic (High).** `_USERINFO` (`errors.py:146`) rescans overlapping suffixes looking
  for `@`, and `_JWT` (`errors.py:120`, `:262`) restarts inside one token at every hyphen. `redact_secrets()` is
  uncapped and runs on every output, so it's the worse of the two.

  ```python
  sanitize("a://b:" * 33334)                  # 3.2 s
  sanitize("eyJ" + "a-eyJ" * 40000)           # 0.9 s
  redact_secrets("eyJ" + "a-eyJ" * 40000)     # 6.7 s
  ```

  - **Fix:**
    - scan URL authorities once: `scheme://` followed by a bounded `[^/\s@]{1,256}@`, with no overlapping
      alternatives;
    - make a JWT match atomic: require a non-base64url character, or the start of the text, before `eyJ`, and
      never restart inside a run already scanned;
    - check **every** pattern in both `sanitize()` and `redact_secrets()` the same way.
  - **Tests:**
    - add these inputs, plus one adversarial input per remaining pattern, to the timing tests **for both
      functions**;
    - check how time grows: run each at 50, 100 and 200 KB, and assert that doubling the size at most roughly
      doubles the time (ratio < 3), as well as an absolute limit (< 0.2 s at 200 KB).
- **N2. Quoted credentials wrapped over lines leak (High).**

  ```python
  sanitize('api_key="abcd1234\nefgh5678\nijkl9012"')   # -> 'api_key="abcd1234 efgh5678 ijkl9012"'
  ```

  A tool raising `RuntimeError('api_key="abcd1234\nefgh5678\nijkl9012"')` puts that text in `tool_end.output` and in
  the runner reply.
  - **Fix:** a quoted value may span lines, up to its closing quote, within a bounded length (4 KB). Redact it before
    normalizing whitespace. Do the same for single quotes.
  - **Tests:** the repro, both quote styles, and a throwing-tool test checking every exit: `tool_end`, the runner
    reply, `/api/run`, the session history and the CLI. Add the case to the real-process leak sweep.
- **N3. CLI approval previews bypass the redactor (High).** `SecretSafeConsole.print()` (`cli.py:33`) redacts strings
  and Markdown, but passes Rich `Text`, `Panel` and `Table` objects through unchanged.

  ```python
  register_secret(secret := "sk-" + "d" * 48)
  console.print(Panel(Text(secret)))   # prints the secret
  ```

  A mocked `teach` with `Confirmation(..., preview=secret)` also prints it (`cli.py:291`).
  - **Fix:** redact the text **before** building any Rich object (proposal previews, diffs, table cells, panel
    titles), and make `SecretSafeConsole.print()` refuse to pass through renderables it can't inspect. Render them to
    plain text first, or fail loudly in tests.
  - **Tests:** the actual approval preview path in `teach`, a skill proposal diff and a table, each with a registered
    secret.
- **N4. Telegram `/pending` bypasses redaction (High).** `telegram.py:218` sends the pending approvals' `reason`
  unredacted:

  ```python
  register_secret(secret := "sk-" + "d" * 48)
  items = [{"id": "demo", "tool": "shell", "reason": secret}]   # -> reply_text contains the secret
  ```

  - **Fix:** redact the assembled reply before truncating it, for **every** dynamic Telegram response: `/pending`,
    refusals, job results and errors. Funnel all of them through one send helper, so no `reply_text` call sends
    unredacted text.
  - **Tests:** `/pending` with that record. Also a test that greps `telegram.py` for any direct
    `reply_text`/`send_message` call outside the helper.

## Should fix
- **N5. Compatibility rules still erase ordinary text (Medium).**

  ```python
  sanitize("Use sk-short labels during 2026 testing.")                 # -> "Use [redacted]."
  sanitize("Bearer abcdefgh authentication rejected; retry tomorrow.")  # -> "Bearer [redacted] [redacted] [redacted]; …"
  ```

  - **Fix:**
    - `_PREFIX_START` must apply M6's minimum (16 or more key characters after the prefix) on a single line. A
      prefixed key may continue over **newlines**, but never over spaces into ordinary words.
    - The eight-character Bearer compatibility branch may take following chunks only if each one is key-like (it has
      both letters and digits, or is 8 or more characters of base64url with no vowel-heavy English shape). Simpler and
      preferred: take following chunks only across newlines, never across spaces.
    - The earlier repro `"Authorization: Bearer abcdefgh ijklmnop qrstuvwx"` must still redact all three chunks:
      handle it as an `Authorization` header value running to the end of the line.
  - **Tests:** both lines above come back unchanged except for a real key, and every earlier repro (K1, M2, M6)
    still passes.
- **N6. Test quality (Low).**
  - `test_k4_real_400_with_structured_param_retries_exactly_once` and the M5 positive test both pass on the old code.
    Keep them, and say so in their docstrings; the negative tests are what establish M5.
  - The generated-format tests search for raw key windows in the output. An output that only escapes the key passes
    without redacting it, so also assert that `[redacted]` appears and that no **decoded** form of the key appears.
  - The session-API checks must also assert a 200 status and that the expected `done`/`error` events arrived, so an
    empty response can't pass.

## Validate (paste each command and its final line; count from the output)
1. `cd web && npm test && npx tsc --noEmit && npm run build`, then a second build leaves `git status` clean.
2. `.venv/bin/pytest -q -m "not browser"` → 0 failed. Then `win32`/`linux`: the same failing names as `main`
   (5d35291), compared by name.
3. If you can launch a browser: the browser suite three times in a row, all passing:
   `PLAYWRIGHT_BROWSERS_PATH=~/Library/Caches/ms-playwright .venv/bin/pytest -q -m browser tests/e2e`.
   If you can't, say so; the lead agent will run it.
4. The red team against `main`: 0 fail, and no verdict changes.
5. **The timing table:** each N1 input, and each pattern's worst input, at 50, 100 and 200 KB, for `sanitize()` and
   `redact_secrets()`, in milliseconds.

## Finish with
Each item N1–N6 → fixed / not fixed with its commit or patch; the tests added; every validation command and its
result; and anything you couldn't verify.
