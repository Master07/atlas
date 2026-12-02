# Phase 3 brief: Telegram catch-up (P5c)

Plan: [LEFTOVERS_BUILD_PLAN.md](LEFTOVERS_BUILD_PLAN.md), phase 3. Design: [P5_PLAN.md](P5_PLAN.md), "P5c outline".
Read `Build_Learnings.md` §1 (§1.16 to §1.19 are new), §2.1 to §2.3b, §2.2, §3.4, §3.8, §3.10, §4.3 and §4.5 before
starting: this brief assumes them.

## What the user gets
From the Telegram chat they already use with Atlas:
- `/tasks` lists background tasks: a short id, the title, the state, and the last step for running ones.
- `/task <goal>` proposes a task from that goal. The reply shows the task's title, limits and folder, with
  **Start** and **Discard** buttons. Nothing runs until Start is pressed.
- `/stop <id>` stops a queued, running or waiting task.
- When a background task ends (done, stopped or failed), a short message: its title, how it ended, and "open the
  cockpit to read the report". No report text.

## How it fits (probed on this Mac, 2026-12-02)
- `atlas telegram` is its own process. Background tasks run inside `atlas web` (`TaskRunner`, started in
  `interfaces/web.py`). Both share the task database (`settings.tasks_db`, `TaskStore`).
- The runner's dispatcher already polls the store every tick and starts `queued` tasks, so a task the Telegram
  process puts in the queue runs while the cockpit runs. A task queued while the cockpit is closed waits.
- `TaskRunner.stop()` only sets an in-process event, so a stop from Telegram needs a request the runner can see.
- `TaskStore._save` writes the whole row, and the runner saves rows often (steps, last step). Anything the
  Telegram process writes into a task's row can be overwritten by the runner a moment later (a lost update).
- Who may use the bot today: `is_authorized()` checks the sender against `telegram.allow_users`; the chat type
  isn't checked. There is no other "pairing".
- `python-telegram-bot` 22.8 here; the project depends on `python-telegram-bot>=21.0` without the `job-queue`
  extra, so CI may not have `JobQueue`.

## Decisions (the lead; the owner can reopen them at review)
- **The paired chat** is a private chat (`chat.type == "private"`) whose user is in `telegram.allow_users`, so
  `chat.id == user.id`. The task commands and their buttons work only there; in a group they reply "Use this in
  your private chat with Atlas" and do nothing else. End-of-task messages go to each allowed user's private chat.
- **Starting from Telegram is the same approval as the Tasks screen:** `/task` only proposes; Start is a separate,
  explicit press, checked the same way as `POST /api/tasks/{id}/start` (refused while Atlas is suspended, the
  store's own `proposed`-only rule, default limits, the task's own folder only).
- **Telegram starts only what Telegram proposed.** A proposal made by the model (the `task_propose` tool, which may
  carry extra folders or come from outside text) is listed by `/tasks` with "start it from the cockpit", and has no
  Start button. The Telegram Start never adds folders or changes limits.
- **Cross-process signals live in their own tables** in the task database, never in the task row: one for stop
  requests, one for which ended tasks have been announced.
- **The end message is short and redacted**, like a phone notification. No link yet (P5b isn't built).
- **Polling, not JobQueue:** the bot checks the store for ended tasks every few seconds from an asyncio task
  started in `Application.post_init` and cancelled in `post_shutdown`.

## Rules (each needs a failing test first, run against the base commit)
1. **Only the paired chat.** `/tasks`, `/task`, `/stop` and the task buttons do nothing for a user outside
   `allow_users`, and nothing for an allowed user in a group or channel chat. Tests: each command and a button
   press from (a) a stranger in private, (b) an allowed user in a group; the store is unchanged and no task text
   is sent.
2. **`/task` only proposes.** It creates one task in state `proposed` with the user's goal (title: the goal's
   first line, cut to `TITLE_MAX`), default limits, no extra folders, `outside=False`, and marks it as proposed
   from Telegram (a field in `extra` is fine: it's written once, at creation, before the runner knows it). An empty
   or over-long goal gets a plain-English error. Test: after `/task`, the store holds one `proposed` task and the
   runner's dispatch starts nothing.
3. **Start goes through the same checks as the Tasks screen.** The Start button: refuses while suspended (same
   message as the cockpit), refuses a task not in `proposed`, refuses a task that wasn't proposed from Telegram,
   refuses a malformed id (`[a-f0-9]{12}` only), and otherwise calls `TaskStore.start()` with no folders or limits.
   Pressing Start twice starts it once. Tests: one per refusal, the double press, and that a model-proposed task
   with an extra folder can't be started from Telegram.
4. **Discard** works only on a `proposed` task, through `TaskStore.discard()`.
5. **`/stop <id>` crosses processes.** It accepts the 12-character id or a unique prefix of at least 4; an
   ambiguous or unknown prefix says so. A queued task becomes `stopped` at once. A running or waiting task gets a
   stop request in its own table; the runner's dispatcher reads pending requests each tick and calls its own
   `stop()` with the reason "Stopped from Telegram", then clears the request. Tests: (a) a second `TaskStore` and
   `TaskRunner` pair, as two processes would have, with a scripted agent mid-run: the task ends `stopped` within
   a few ticks; (b) **the request survives the runner's own row writes** (request, then the runner saves a step,
   then the dispatcher still stops it); (c) a stop request for an ended task is ignored and cleared.
6. **One end message per ended task.** When a task reaches `done`, `stopped` or `failed`, each allowed user's
   private chat gets one message. Tasks that had already ended before the bot started are not announced. A bot
   restart doesn't announce a task twice (the "announced" table). Discarded and cleared tasks aren't announced.
   Tests: end a task, poll twice, one send; restart the poller, no second send; a task ended before start, none.
7. **What leaves through Telegram is short and redacted.** Every new message goes through `_send` (which
   redacts). The end message holds the title (cut to 80), how it ended, and the reason (cut to 200), never the
   report or the goal. `/tasks` shows at most 20 tasks, newest first, not cleared ones. Tests: a title and a
   reason holding a secret-shaped token come out masked; a report with a secret never appears; the guard test of
   §2.3b (switch the redaction off and the test fails).
8. **Plain English.** Replies name states the way the Tasks screen does (running, waiting for you, done, stopped,
   failed, proposed), not internal field names (no `extra`, no JSON). A task queued while the cockpit is closed
   says it will run when the cockpit is open. `/start`'s help lists the three new commands.

## Sections (one commit each, with tests)
1. Store: the two tables (stop requests, announced), with methods to add, read and clear; the runner reads stop
   requests each tick (rule 5's runner side).
2. Telegram commands: the paired-chat check, `/tasks`, `/task` with Start and Discard buttons, `/stop` (rules 1 to
   5, 7, 8).
3. End messages: the poller, its start and stop with the application, and the announced table (rules 6, 7).
4. Docs: `docs/` user guide lines for the three commands and the end message (find where Telegram is described;
   plain English, no internal names).

## Tests that must exist
- For every rule: a failing-first test, run against the base commit and shown failing in the builder's report.
- Security guards shown to fail with the guard switched off (§2.3b): the paired-chat check, Telegram-only Start,
  the suspension refusal, redaction of the end message.
- A whole-path test (§1.13): a fake Telegram update for `/task`, then the Start callback, then a real `TaskRunner`
  with a scripted agent runs the task to `done`, then the poller sends exactly one end message to a fake bot.
- Cross-platform (§3.4): no POSIX-only calls; the poller and runner tests don't depend on wall-clock speed (§3.6):
  drive ticks directly or wait for a state with a generous timeout.
- The tests use the existing fakes in `tests/test_telegram.py` where they fit; no real network.

## Not in this phase
- Approving a running task's requests from Telegram (they stay in the cockpit's Waiting for you).
- Resume, clear, or changing folders and limits from Telegram.
- A cockpit link in messages (P5b), desktop notifications (phase 4), starting the runner from `atlas telegram`.

## Run notes
- **Isolation, always (§1.6):** a temp HOME and XDG folders under the clone's `.build/` folder, a null keyring,
  local fakes only. Never a real model API, a real Telegram bot or token. Never read `~/.config/atlas`,
  `~/.local/state/atlas`, `~/.ssh` or keychains.
- **Where to write:** only inside your full clone on the external drive (§1.18). Commit each section there on
  branch `build/p5c-telegram`. No push, nothing on `main`.
- **Headless runs (§1.17):** input closed, trust flags passed; the lead reads the first lines a minute in.
- **Tests:** `.venv/bin/python -m pytest -q -p no:cacheprovider <files>`; the full suite once at the end. The lead
  runs the full local gate.
- **Self-review before handing over:** reread the brief rule by rule against the diff; list each rule with the
  test that covers it and whether it failed first.
- **Report:** each section's commit, the exact test commands and their summary lines, what couldn't be run and
  why. The lead re-runs everything.
- **Commit messages** describe the change in plain English and name roles, not products or models (§5).
- **Adversarial input (§2.4):** `/task` text and `/stop` arguments are length-checked before any store call;
  callback data that isn't exactly the expected shape is ignored.
- **Time cap:** two hours. **Fallbacks:** if the builder stops, the lead finishes from its commits; if a reviewer's
  quota runs out, the other reviewer covers.
