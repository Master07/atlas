Implement P4b: live command output in the cockpit, and a Stop button that really stops the command. Then verify
everything you can.

Read first:
- the P4b outline in `docs/handoff/P4_PLAN.md`;
- `Build_Learnings.md` sections 1.12 (a wording rule never rewrites data), 1.13 (test the happy path through the
  real path), 2.2 (mask at the boundary the output really crosses), 2.3 (a failing test first), 2.4 (speed on
  adversarial input), 2.5 (global state), 3.4 (Windows checklist) and 3.6 (timing tests on a busy machine).

## What exists today (read it before changing it)
- `src/atlas/tools/shell.py`: `shell_run` uses `subprocess.Popen` with two reader threads. Each **stdout** line goes
  to `_stream_sink`, a **process-wide** global set by `set_stream_sink()`. stderr is never streamed.
- `src/atlas/cli.py` `main()` installs that global for **every** command, `atlas web` included:
  `set_stream_sink(StreamRedactor(...console.print...))`. So today the cockpit's command output is printed on the
  server's terminal, and concurrent cockpit sessions share one `StreamRedactor` hold buffer.
- `StreamRedactor` (`cli.py`) holds lines while the text at the end could still be the start of a secret, and
  releases them masked once it can't. `MAX_HOLD = 16`, `flush()` at the end. Tests use it as `cli.StreamRedactor`.
- `Agent._execute` (`src/atlas/agent/loop.py`) emits `tool_start` and `tool_end` through `self._emit`, which runs
  `redact_payload`. Tools run in the session's own thread (`invoke(tool_obj, args)`, no executor).
- `SessionManager` (`src/atlas/agent/sessions.py`) runs each web run on its own `threading.Thread`, with a busy flag
  per session. The web's `on_event` is `bus.publish(kind, data, sid)`.
- `EventBus` (`src/atlas/interfaces/events.py`): one ring of 500 events for replay, per-subscriber queues of 64,
  and a `lagged` marker on overflow. The frontend reloads the session on `lagged`.
- `WebGuard` (`src/atlas/interfaces/web.py`) already checks the token, the Host and the Origin for every `POST`
  under `/api/`, so a new route is covered by adding it there.
- The approval broker (`src/atlas/approvals.py`): a pending approval blocks the run in `approval.event.wait()`.
- The learned-tool runner (`src/atlas/skills/runner.py`) polls its child every 0.1 s and kills its process group
  in its cleanup.
- Frontend: `web/src/store.ts` (`reduce`, and the `kinds` list in `connect()`: an event kind missing from that
  list is silently ignored), `web/src/Chat.tsx` (`ToolChip`), `web/src/App.tsx` (composer, `Send`).

## What the lead agent found by probing on this machine (so you don't start from zero)
1. **Killing only the shell leaves its children running.** For `echo a; sleep 30 & sleep 30; wait`, `proc.kill()`
   left both `sleep`s alive holding the pipe; the reader thread was still blocked after the 5 s join, so the
   call took 6 s and the children outlived it. Starting the child with `start_new_session=True` and killing the
   group with `os.killpg` returned in 1.0 s with nothing left. **Today's timeout path has this bug.**
2. **On macOS, `os.killpg` raises `PermissionError` once the group's leader has exited** (it is a zombie), not
   `ProcessLookupError`. Treat both as "already gone".
3. **Python programs buffer their output when it goes to a pipe.** A child printing a line every 0.4 s delivered
   all three lines at 1.24 s, at exit. With `PYTHONUNBUFFERED=1` they arrived at 0.02, 0.42 and 0.83 s. Shell
   `echo` lines arrived live without help. (`uv run pytest` is a Python program.)
4. `sudo` is already refused by the shell policy, so detaching commands from the terminal loses nothing.

## Where to work
- `/tmp/atlas-p4b-wt`, branch `feat/p4b-live-output`, at `271cd7f`. The venv is `.venv/`; `web/node_modules` is
  installed.
- **Commits:** one per item (L1–L6). Roles only in messages, comments and docs: no product or model names for the
  agents that build or review. If git can't write its lock file, save `/tmp/p4b-L1.patch` … `/tmp/p4b-L6.patch`
  instead, each applying on top of the one before, as you finish each item (not all at the end). Include new
  files.
- Don't push.

## Environment rules
- No network, no new dependencies, a temp HOME (and temp `XDG_*` folders) and
  `PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring`, no real model: use the existing fake clients in the tests.
- Never read or write the real `~/.config/atlas`, `~/.local/state/atlas` or `~/.ssh`.
- **A failing test first** for each bug fix (the timeout leaving children, the shared global sink), run against
  `271cd7f`, and record that it failed (§2.3).
- `encoding="utf-8"` for all text I/O, tests included. Gate POSIX-only tests (signals, process groups) on the
  platform and say why (§3.4).
- **Timing tests (§3.6):** wait on events with generous deadlines (seconds), never on fixed sleeps followed by an
  assertion. This machine is often under heavy load from other work.
- **Your sandbox may refuse sockets.** Tests that need a real listener are marked `runner_os` or `browser`; the
  lead agent runs them. FastAPI's `TestClient` needs no socket, so use it for the API tests.

## L1. Each call gets its own output stream, and a command can be stopped as a whole
- Remove the process-wide `_stream_sink` and `set_stream_sink`. Add `src/atlas/tools/streaming.py` with a per-call
  context held in a `contextvars.ContextVar`: an `on_line(stream, line)` callback (`stream` is `"stdout"` or
  `"stderr"`) and a `threading.Event` for stop. `shell_run` reads it **in the calling thread, at entry**, and hands
  it to its reader threads (a new thread does not see the caller's context variables).
- Stream **stderr** as well as stdout. The returned result is unchanged: same format, same `MAX_OUTPUT`, same
  `[stderr]` section.
- Start the child in its own process group: `start_new_session=True` on POSIX; on Windows
  `CREATE_NEW_PROCESS_GROUP`. On timeout, on stop, and on `KeyboardInterrupt` or any other exception while
  waiting, kill the **whole group**: `SIGTERM`, then `SIGKILL` after a 2 s grace if anything is left. Treat
  `PermissionError` and `ProcessLookupError` from `killpg` as "already gone" (probe 2), and fall back to
  `proc.kill()`. On Windows, kill the tree with `taskkill /T /F /PID <pid>` (no shell, list arguments), falling
  back to `proc.kill()`. A `KeyboardInterrupt` is re-raised after the kill: with its own process group the child no
  longer receives the terminal's Ctrl-C, so Atlas must stop it.
- Wait for stop in small steps (`proc.wait(timeout=0.1)` in a loop until the deadline), so a stop request takes
  effect within about 0.2 s. On stop, return
  `STOPPED by you after <N> s.` followed by the output so far, in the same format as a normal result.
- Set `PYTHONUNBUFFERED=1` in the child's environment **only if it isn't already set** (probe 3). Nothing else
  about `_child_env()` changes.
- **Tests:**
  - (fails on `271cd7f`) a timed-out command that started a background child returns within 3 s of the timeout,
    and the background child is gone afterwards (check its pid with `os.kill(pid, 0)`);
  - setting the stop event mid-command returns `STOPPED…` quickly, with the output so far, and kills the group;
  - stdout and stderr lines both reach `on_line`, labelled correctly;
  - (fails on `271cd7f`) two `shell_run` calls in two threads at once, each with its own context: each callback
    sees only its own lines;
  - no context set: `shell_run` works as before and streams nothing;
  - setting the context is a context manager that resets its token on exit, so no test (or call) leaves a
    context behind for the next one (§2.5);
  - `PYTHONUNBUFFERED`: a user's own value is kept.

## L2. The agent streams `tool_output` events, redacted and throttled
- Move `StreamRedactor` to `src/atlas/tools/streaming.py`, unchanged in behaviour; keep `atlas.cli.StreamRedactor`
  importable (a re-export), because existing tests use it.
- In `Agent._execute`, for every tool call, install a per-call context whose `on_line` feeds **one
  `StreamRedactor` per stream** (a secret split across stdout lines must be held as a whole; mixing the two
  streams in one redactor would break that).
- Released lines go into a per-call buffer. A small flusher thread, started only when the first line arrives and
  stopped when the call ends, emits `tool_output` through `self._emit` at most every 250 ms, plus a final flush
  after the redactors' `flush()` **and before `tool_end`**. Event data:
  `{"call_id", "stream", "text", "seq", "skipped_bytes"}`. `seq` counts up per call. `text` is at most 4 KB of
  newline-joined lines; if more arrived since the last event, keep the **newest** 4 KB (cut at a line boundary
  where possible) and put the number of bytes left out in `skipped_bytes`. One event per stream per tick at most.
  So one command can't send more than about 32 KB a second, whatever it prints.
- `_emit` already runs `redact_payload`; keep it that way. Nothing reaches the event without passing through the
  `StreamRedactor` and `_emit`.
- The model's view is unchanged: streaming is for the person watching. The tool result the model sees, the audit
  record and `tool_end` stay exactly as today.
- **The CLI keeps showing live output** the way it does now, through the same per-call mechanism instead of the
  global: an `Agent` created by the interactive CLI commands prints each released line (stdout and stderr) to the
  console as it arrives, with the existing `StreamRedactor` hold. **The web server, the Telegram bot and the
  scheduler no longer print command output to the server's terminal** (the cockpit shows it).
- **Tests:**
  - a fake model calls `shell_run` with a command that prints lines with pauses between them: `tool_output`
    events arrive **before** `tool_end`, in order, with increasing `seq`;
  - **a registered secret printed in two halves on two lines, with a 0.5 s pause between them: no event, and no
    concatenation of all events' text, contains any 8-character window of the secret** (§2.3's sweep);
  - a known key shape (`sk-…`) split the same way: masked;
  - a command printing 2 MB fast: the number of events stays bounded (about 4 per second per stream), each text is
    at most 4 KB, and `skipped_bytes` adds up;
  - two concurrent sessions (two `Agent`s on two threads with two `on_event`s): each sees only its own
    `tool_output`;
  - values verbatim (§1.12): a line such as `my_file.txt {"a_b": 1}` arrives exactly as printed;
  - speed (§2.4): `StreamRedactor` fed 200 KB as one line, and as 20,000 short lines, with ten registered secrets:
    doubling the input at most about doubles the CPU time; generous absolute limits.

## L3. Live output doesn't push other events out of the replay buffer
- `EventBus.publish(..., replay=True)`: with `replay=False`, the event gets an id and goes to live subscribers,
  but is **not** kept in the replay ring. The agent publishes `tool_output` with `replay=False` (pass it through
  the web's `on_event` wiring; other surfaces ignore it).
- The `lagged` check in `subscribe()` today compares with `ring[0]['id'] - 1`. With ids that were never in the
  ring, that would report false lag. Track the highest id actually **evicted** from the ring and compare with
  that instead.
- A subscriber queue that overflows still gets its `lagged` marker, as now.
- **Tests:** 1,000 `tool_output` events don't evict an earlier `message` from replay; a client reconnecting with
  the last `tool_output` id as `Last-Event-ID` gets no `lagged`; a client that really missed evicted events still
  does.

## L4. Stop: `POST /api/sessions/{sid}/stop`
- `SessionManager` creates a fresh stop `threading.Event` for each run **before** its thread starts, stores it with
  the session's entry, and hands it to the agent. `manager.stop(sid)` sets it under the lock and returns whether a
  run was going. The route returns `{"stopped": true|false}` (200). Unknown session: 404 as elsewhere.
- What stopping does, at whichever point the run is:
  - **a command running:** the per-call stop event is the run's stop event, so `shell_run` kills the group (L1);
  - **a learned tool running:** `run_tool`'s wait loop in `runner.py` checks the same event and returns
    `STOPPED by you.`; its existing cleanup kills the child's group;
  - **an approval waiting:** the broker denies every pending approval for that session (add a method for it; emit
    `approval_resolved` as usual), so the run doesn't wait for the approval timeout;
  - **a model call in progress:** it can't be interrupted. When it returns, its reply is discarded (not added to
    the history, no tools run);
  - **between tool calls:** the loop checks the event before each tool call and before each model call.
- **Keep the history valid.** If an assistant message with tool calls is already in the history, every one of
  those calls must get a tool result, or the next model call fails. Calls that didn't run get
  `STOPPED by you before this ran.`
- Then the run ends: append an assistant message `Stopped at your request.`, emit `message` and `done`, save, and
  release the session. A `STOPPED` result counts as not ok, like `ERROR` and `DENIED`.
- The CLI's Ctrl-C keeps working as today (L1 makes sure the command dies with it).
- **Tests (through `TestClient` and the real `SessionManager`):** stop during a running command (the child's pid is
  gone afterwards, the run ends with `done`, the session is no longer busy and accepts a new run); stop while an
  approval is pending (the approval resolves as denied at once); stop between two tool calls (the second never
  runs, the history has a result for every call, and a following run with the fake model succeeds); stop with
  nothing running (`{"stopped": false}`); stop without the token or with a foreign Origin is refused (401/403).

## L5. The cockpit: a live output pane and Stop
Follow the plain-English rule (`docs/USER_GUIDE.md` and §1.12): **Atlas's own words** are plain English; **the
command, its output and any value are the user's data, shown exactly as they are.**
- Add `'tool_output'` to the `kinds` list in `connect()`. In the store, keep per session, per `call_id`, the live
  text, keeping the **last 16 KB**; drop duplicates by `seq`; drop the live text when that call's `tool_end`
  arrives (the final output then shows as today).
- While a `shell_run` call is running, `ToolChip` shows an **open** live pane:
  - a header: `Running · 0:42 · <the command, verbatim>`; the time counts from when this page saw `tool_start`, and
    updates every second;
  - the text as it arrives, scrolled to the bottom unless the reader has scrolled up;
  - stderr text in the existing warning colour, with one line under the pane, shown only once some arrived:
    "Lines in red came from the command's error output.";
  - when `skipped_bytes` is above zero: "Some output went by too fast to show here.";
  - the note: "Arrives as it runs. Keeps the last 16 KB, with secrets hidden as usual.";
  - buttons **Hide output** / **Show output** and **Stop**.
- After a reload mid-command, earlier live output is gone (L3): show "Earlier output isn't shown after a reload.
  New output appears here." and no timer.
- **Stop** in the composer: while the session runs, a **Stop** button next to Send (Send stays disabled as now).
  Pressing either Stop sends the request and shows **Stopping…** until `done` arrives. Errors use the existing
  plain messages.
- **Tests (vitest):** events build the live pane; `seq` duplicates are dropped; the 16 KB cap keeps the newest text;
  `tool_end` replaces the pane with the final output; output such as `my_file.txt {"a_b": 1}` and a raw stack
  trace show verbatim; Hide/Show; Stop calls the endpoint once and shows Stopping…; after `done`, Stop is gone.
- **Browser test** (mark it `browser`): a real cockpit with the fake model running a command that prints a line a
  second for five seconds; the page shows the first line **before** the command finishes, then the final output;
  a second run is stopped with Stop and the page shows the stopped reply.

## L6. Docs
- `docs/USER_GUIDE.md`: a short section on watching a command run and stopping it.
- `docs/KNOWN_LIMITS.md`, plain English: programs that hold their output until they finish when it isn't going to
  a screen (Python is handled; others may show output in bursts); progress bars that redraw one line (`\r`) show
  only when the line ends; after a reload, earlier live output isn't shown; a model's answer already being
  written can't be interrupted, only discarded; stopping a whole command tree on Windows is written but not yet
  run on Windows.
- `docs/handoff/P4_PLAN.md`: P4b status.

## Self-verification
1. `.venv/bin/pytest -q -m "not browser and not runner_os"`: the counts, with every failure named.
2. `cd web && npm test` and `npm run build`.
3. For each failing-first test: its name, and its result on `271cd7f` (failed) and now (passed).
4. If you can, `.venv/bin/pytest -q -m browser -k live` (it needs a local listener).

## What the lead agent does after you
It re-runs everything, including the browser and Linux checks (`scripts/local_ci.sh`), re-runs each failing-first
test on `271cd7f`, runs a real cockpit with a long command and stops it, checks for leftover processes, and sends
the change to a reviewer from a different model family.

## Finish with
- L1–L6 → done or not, with commits or patches;
- the counts;
- anything you couldn't run, and why.
