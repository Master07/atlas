Review P4b, live command output and Stop, for security and correctness. **Read-only: don't edit, commit or push
anything.** You're in a throwaway copy, and anything you write there is discarded.

## What to review
- The range `271cd7f..HEAD`:
  - L1: a per-call output stream for `shell_run`, stderr streamed too, the command in its own process group,
    killed as a whole on timeout, stop and Ctrl-C;
  - L2: `tool_output` events from the agent, redacted (`StreamRedactor` per stream, then `_emit`) and throttled;
  - L3: live-only events in `EventBus` (`replay=False`) and the lag check;
  - L4: `POST /api/sessions/{sid}/stop`;
  - L5: the cockpit's live pane and Stop buttons;
  - L6: docs.
  - Also in range: skill steps stop at a `STOPPED` step (`skills/runtime.py`), and the live pane's place and
    wording fixes found in the demo.
  - Also: running commands are stopped when Atlas exits (`atexit` in `tools/shell.py`), and a hangup acts like
    Ctrl-C unless hangups are ignored (`cli._hangup_acts_like_ctrl_c`). Check both for races and for a way a
    command still outlives Atlas.
- The spec: `docs/handoff/P4B_PROMPT.md`.

## Already verified by the lead agent
- The lead agent built this round itself; the reviewer is the only independent check.
- Each L1 test was run against `271cd7f` first: 8 of 11 failed there, each for the reason it should (the timeout
  left a background child alive and took 6 s; nothing streamed; no stderr; Python output arrived at exit).
- Tests: `tests/test_p4b_shell.py`, `test_p4b_output.py`, `test_p4b_events.py`, `test_p4b_stop.py`,
  `web/src/live-output.test.tsx`, and the browser tests in `tests/e2e/test_live_output.py`.
- A real demo: the real cockpit and real commands with a scripted model. Output arrived line by line; Stop ended
  a `sleep 300 &` job and its background child (both gone afterwards).
- Probes behind the design: `killpg` on macOS raises `PermissionError` when the group's only member is an
  exited, unreaped leader; once reaped, the group's live members can still be signalled.

## What to look for, most important first
1. **A secret reaching a `tool_output` event, the browser, or the server's terminal:**
   - a registered secret, or a known key shape, split across lines, across stdout and stderr, across the 250 ms
     ticks, or across the 4 KB cut (the newest 4 KB is kept: can a cut land inside a secret and leave a
     recognisable piece?);
   - a line held by the redactor when the call ends, is stopped, or times out: is it released masked, or lost,
     or released unmasked?
   - any path that publishes output without going through the redactor and `_emit`.
2. **Output from one session showing up in another**, or in the CLI, or after the call ended (a late flusher
   tick after `tool_end`).
3. **Stop:**
   - can anything outlive Stop: grandchildren, a process that ignores `SIGTERM`, a process that starts its own
     session (`setsid`), a learned tool's child?
   - can Stop leave the history invalid (an assistant tool call with no result), leave the session busy forever,
     or race with a new run so that the new run is stopped instead?
   - does Stop deny only that session's approvals?
   - can a page on another site, or a request without the token, stop a run (Origin, `Sec-Fetch-Site`, CSRF)?
4. **Resource use:** a command printing endlessly, very long lines with no newline, or thousands of tiny lines:
   memory, CPU, event rate, the subscriber queue and `lagged` reloads, the frontend's 16 KB cap.
5. **The replay and lag logic** in `EventBus`: false lag, missed lag, ids out of order across threads.
6. **Plain English and verbatim output** in the cockpit: Atlas's own words plain; the command and its output exactly
   as printed (`my_file.txt`, JSON, stack traces).
7. **Windows:** the tree kill and `CREATE_NEW_PROCESS_GROUP` can't run here. Read them for mistakes.

## Rules
- **Reproduce every finding**: a test, or a script run against a temp workspace, with its exact output.
- Use a temp HOME, temp `XDG_*` folders and `PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring`. No network and
  no real model. Never touch `~/.config/atlas`, `~/.local/state/atlas` or `~/.ssh`.
- **Severity by what the finding adds** (lessons file §2.1c):
  - **P1:** a secret reaches the browser or a terminal, output crosses sessions, or a stopped command keeps running;
  - **P2:** the same, but only with an unusual setup; or a run left stuck or a history left broken;
  - **P3:** hardening and polish.

  The stop rule: P1 and P2 get fixed; P3 is recorded.
- Name roles only, never model or product names.

## Finish with
- the findings, each with its severity, repro, output and suggested fix;
- what you found sound;
- your verdict: whether P4b can merge.
