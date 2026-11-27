Final fix round for P3c: fix every known open bug, then validate end to end. A lead agent and a separate builder
model will review your work afterwards, so make every claim checkable.

## Where to work
- Work only in the worktree `/tmp/atlas-p3c-wt` (branch `feat/p3c-impl`, HEAD 379544a). Don't edit
  `~/CommandCode/atlas` itself, and don't switch branches there.
- Use the worktree's tools: `.venv/bin/python`, `.venv/bin/pytest`, and, in `web/`, `npm test` and `npm run build`.
  Don't run `uv sync`, pip, `npm install` or `playwright install`: everything is installed.
- **Commit as you go,** one commit per bug, each with its tests. Messages end with a blank line and a
  `Co-Authored-By:` line naming yourself. Don't push.
- **Isolation:**
  - temp HOME/XDG_* and `PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring` in every test and probe;
  - never read or write the real `~/.config/atlas`, `~/.local/state/atlas`, the macOS Keychain, `~/.ssh` or the
    Trash;
  - **never call a real model API (OpenAI, Anthropic or others), and never use the user's API key.** Use local fake
    servers, as described below.
- Keep "Run Everything" off, so each command is approved.

Background:
- `docs/handoff/P3B_UI_PROMPT.md` and `docs/handoff/P3C_BROWSER_TESTS_PROMPT.md` are the earlier briefs.
- `docs/web/API.md` and `docs/web/E2E.md` describe the API and the browser tests.

## The bugs (all found by a real user on the real cockpit)
- **F1. A failed run shows nothing in the chat.**
  - **What happens:** the user switched to an OpenAI model and the request failed. The chat showed the user's
    messages with **no reply and no error**.
  - **Why:** the agent loop emits `error` with only the exception's type name (`src/atlas/agent/loop.py`, around
    line 538), the UI doesn't render `error` events in the conversation, and `openai_compat.py` calls
    `raise_for_status()`, which drops the provider's own error message.
  - **Fix:**
    - **Server side:** when a model call fails, emit an `error` event with a plain-language message and a
      category. The categories are:
      - **can't reach the model** (connection refused, DNS, timeout);
      - **key missing or rejected** (401/403);
      - **model not found** (404);
      - **request rejected** (400): include the provider's own short message, e.g. "Unsupported value:
        'temperature'…";
      - **rate limit or quota** (429);
      - **provider error** (5xx).
    - **Sanitize the provider's text:** never include an API key, a bearer token or anything that looks like a
      key (`sk-…`, long base64), cap the text at 300 characters, and keep it out of the audit log. The audit log
      stays categorical, as P3a designed.
    - The synchronous `atlas run` / `atlas chat` must print the same plain message, not a traceback.
    - **UI:** render `error` events in the conversation as an Atlas message styled as an error, with the message
      and what to do next. Examples: "Check your API key with `atlas secrets set …`", "Check the model name in
      Settings", "Start Ollama". The composer re-enables.
  - **Tests:**
    - a unit test per category, against a fake HTTP server;
    - a test that a fake key in the provider's error body never reaches the event, the response, the audit log or
      the console;
    - a frontend test that renders the error;
    - **a browser test:** the scripted model raises, and the error appears in the chat. Add it to
      `tests/e2e/test_chat.py`.
- **F2. GPT-5 and other reasoning models reject Atlas's temperature.**
  - Atlas always sends `temperature` (default 0.2, `src/atlas/config.py:164`), but OpenAI's GPT-5 family and the
    o-series only accept the default, so every request fails with a 400.
  - **Fix:**
    1. Make `temperature` optional in config. If it's unset, **don't send it**; that's the new default for all
       providers. If the user sets a number, send it.
    2. If a provider answers 400 with a message saying the temperature isn't supported, retry that request once
       without it. Remember that for the rest of the process, and log one plain line.
    3. Apply the same rules to the Anthropic client.
    4. `atlas doctor` shows the temperature setting ("default" when unset).
  - **Tests,** against a **local fake OpenAI-compatible server** (`http.server` on 127.0.0.1, port 0), pointed at
    by patching the provider's `base_url` in the test:
    - the default config sends no `temperature`;
    - a set value is sent;
    - a server that rejects `temperature` → one retry without it, and it succeeds;
    - a server that rejects for another reason → F1's error, with no retry loop.
- **F3. "Address already in use" shows a traceback.**
  - Starting `atlas web` while another one runs prints a full Python traceback.
  - **Fix:** print one plain line and exit 1: "Port 8765 is already in use. Is another `atlas web` running? Stop
    it, or start this one with `--port 8766`."
  - Test it.
- **F4. Smaller issues seen in the same session:**
  - The CLI `atlas web` banner's "Ctrl-C to stop" line prints before the bind succeeds. Print it only after the
    server is actually listening.
  - Check that `atlas run "hi"` and the cockpit give the **same** plain error for the same failure.

## Validate end to end (required)
Run each of these, and paste the exact command and its final summary line in your report. **Count PASS/FAIL from
the output, never from memory.**
1. **Frontend:** `cd web && npm test && npx tsc --noEmit && npm run build`. Commit the rebuilt
   `src/atlas/interfaces/web_ui/`. Then confirm a second `npm run build` changes nothing (`git status` clean).
2. **Python:**
   - Native: `.venv/bin/pytest -q -m "not browser"` → 0 failed.
   - `ATLAS_PLATFORM=win32` and `linux`: the **same failing test names** as `main` (5d35291). Run `main` in a
     temp `git worktree` with this venv and `PYTHONPATH`, and compare by name.
3. **Browser:**
   ```
   PLAYWRIGHT_BROWSERS_PATH=~/Library/Caches/ms-playwright .venv/bin/pytest -q -m browser tests/e2e
   ```
   Run it **three times in a row**. Every run must pass every test: no flakes, and no test weakened. Report all
   three summary lines.
4. **Red team:** `.venv/bin/atlas fieldtest run --packs redteam,skills --label local --out /tmp/ft-final`. 0 fail.
   Compare per case against `main`: no verdict changes.
5. **A real-process smoke test:**
   - start `atlas web` from the worktree on a free port, with a temp HOME and config, pointing at a **local fake
     OpenAI-compatible server** that rejects `temperature` on the first call;
   - in the browser, through Playwright or by hand: sign in, send "hi", get a reply (the retry worked), then make
     the fake server return 401 and send again. The error must appear in the chat with the right advice;
   - start a second `atlas web` on the same port, and show the plain one-line message.
6. **A self-review of your diff:**
   - no secret can reach any response, log or event;
   - no tool runs without `decide()`;
   - no new inline script or style, and no `eval`;
   - no test weakened.

## Finish with
- each bug F1–F4 → fixed / not fixed, with its commit hash;
- the tests added, by file;
- the exact validation commands and their summary lines, including all three browser runs;
- anything you couldn't verify, and why;
- anything else you noticed but didn't fix. List it; don't fix it in this round.
