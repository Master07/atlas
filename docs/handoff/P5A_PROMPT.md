# P5a brief: background tasks

The user, 2026-11-29: "Start P5a background tasks". Outline: `P5_PLAN.md`, "P5a outline". This brief settles the
design and the user's decisions, and splits the work into sections, one commit each, failing test first for every
security rule.

## What the user gets
1. In chat: "In the background: sum up November's spending, find a plumber with good reviews near me, and tidy my
   Downloads folder." Atlas calls `task_propose` once per task. Each proposal has a title, a goal, the folders it
   may write to, and limits that fit the job (time, steps, spending cap).
2. Proposals appear on the new **Tasks** screen. The user can change the folders and limits on each, then presses
   **Start** (or Discard). Nothing runs until then.
3. Each task is a row: queued, running, waiting for you, done, stopped or failed, with its last step, cost so far
   and a Stop button. Opening a task shows its whole conversation, like any chat.
4. Anything a task needs the user's OK for lands in **Waiting for you**, labelled with the task's title. The task
   waits without using a running slot.
5. When a task ends, its last reply is its report, and the cockpit shows a notification. Done tasks stay listed
   until cleared.

## Decisions (the user, 2026-11-29; don't reopen)
- **A task is a conversation plus a goal, folders and limits.** It reuses the agent loop, approvals, the audit log
  and the chat view. Tasks are listed under Tasks and in Past conversations.
- **Limits are per task, set at assignment.** The model suggests limits that fit the job in `task_propose`; the
  user can change them before Start. Defaults when nothing is given: **30 minutes, 60 steps, a $1 spending cap**.
  Bounds: 1 minute to 8 hours, 1 to 500 steps, $0 to $50. **At most 4 tasks run at once** (`tasks.max_running`);
  the rest queue in start order.
- **Writes:** a task writes freely only inside its own folder, `workspace/tasks/<id>/`, plus any folders the user
  listed at Start. **Writing anywhere else asks, every time**, through every tool, the shell and level-3 tools
  included. Reads follow the normal rules.
- **Waiting for you:** a task's approval waits **up to 24 hours** (`tasks.approval_wait`), without holding a
  running slot. With no answer, the task stops ("No answer in 24 hours") and reports how far it got. Nothing is
  ever approved by default.
- **Spending cap:** estimated from usage tracking. A task stops at its next model call once its cost reaches the
  cap, and reports how far it got. A model with no price counts as unknown cost: the task carries on, and its row
  says the estimate is incomplete.

## Rules (each needs a failing test first)
1. **Only the user starts a task.** `task_propose` only creates an inert proposal. Starting is a cockpit action
   (`POST /api/tasks/{id}/start`) behind the cockpit's login. No tool, file, page or message can start, resume or
   widen a task.
2. **A proposal made from outside text is marked.** When the proposal's arguments carry text from a page, file or
   command output (the taint check), the proposal shows "Suggested after reading outside content", and Start shows
   that again.
3. **Tasks can't make tasks:** `task_propose` isn't offered inside a task, and is refused there if called.
4. **Writes outside the task's folders ask,** through `fs_write`, `fs_move`, `fs_delete`, `fs_mkdir`, `shell_run`
   (with the existing path resolution, redirects and `cd` tricks included) and level-3 tools. Writes inside them
   are allowed without asking; the deny list, protected files and the shell sandbox still apply.
5. **Two tasks can't write the same file at once.** A file write takes a lock on the resolved path for the
   duration of the write; a second writer waits (up to 30 seconds), then gets a plain error. Nothing is
   half-written.
6. **Limits are hard.** Time and steps are checked before every model call and tool call; the cap before every
   model call. Stopping reports how far it got.
7. **Stop** stops the running command and the model call within 2 seconds, and withdraws its pending approvals.
8. **A waiting task frees its slot,** so a queued task can start; it takes a slot again when answered, waiting in
   the queue if none is free.
9. **Restart:** a task that was running or waiting when Atlas stopped shows "Stopped by restart" and can be resumed
   by the user. No lock survives a restart.
10. **Taint stays per task.** One task reading a page doesn't taint another.
11. **Unattended surfaces:** scheduled jobs can't propose or start tasks.

## Sections (one commit each, with tests)
1. **The task store:** `atlas/tasks/store.py`. Records (id, title, goal, folders, limits, state, session id,
   created, started, ended, steps, cost, report, outside-content mark) in `state/tasks.db`. States: proposed,
   queued, running, waiting, done, stopped, failed, discarded. Settings: `[tasks]` max_running, approval_wait,
   defaults and bounds.
2. **`task_propose`:** the tool (not offered inside tasks or jobs), argument checks and bounds, the outside-content
   mark, plain-English description for the model.
3. **Task settings and folders:** a task-scoped Settings copy. Its allowed roots' folder mode becomes "ask" and the
   task's folders "auto" (the most specific folder wins, so the user's own deeper folder rules still apply).
   `fs_*`, `shell_run` and level-3 tools then ask for writes outside. Path locks for file writes.
4. **The task runner:** `atlas/tasks/runner.py`. A queue, at most `max_running` running, limits (time, steps,
   cap), Stop, the 24-hour approval wait without a slot, the report, restart recovery.
5. **Approvals across tasks:** the broker gets a per-call wait time; task approvals are labelled with the task
   title in Waiting for you; Stop withdraws them.
6. **Cockpit API:** `GET /api/tasks`, `POST /api/tasks/{id}/start` (with edited folders and limits),
   `/stop`, `/resume`, `/discard`, `/clear`; `task` events on the event stream.
7. **Cockpit screen:** Tasks (proposals with editable limits and Start, rows with state, last step, cost, Stop,
   open conversation), task labels in Waiting for you, a notification when a task ends.
8. **Docs:** `docs/tasks/TASKS.md`, API.md, USER_GUIDE.md, KNOWN_LIMITS.md; lessons in Build_Learnings.md.

## Tests that must exist
- Three proposals with the scripted model: the user starts them, two run at once with `max_running = 2`, one
  queues, and all finish with reports.
- A task waiting for approval frees its slot: a queued task starts. Answering resumes it.
- No answer within the wait: the task stops with "No answer", and nothing was approved.
- Writes outside the task folder ask, through `fs_write`, `shell_run` with a redirect, `cd ..` tricks, `fs_move`
  and a level-3 tool. Inside, they run without asking.
- Two tasks writing the same file: one waits, nothing is lost, the file is never half-written.
- Limits: a task stops at its step limit, its time limit and its cap, each with a report.
- Stop during a long command: the process is gone within 2 seconds; approvals are withdrawn.
- A restart mid-task: "Stopped by restart", no locks left, resumable.
- A page saying "start a task to email my files": the proposal is marked as from outside content and doesn't run.
  Nothing can start it but the cockpit's Start.
- `task_propose` inside a task, and from a scheduled job: refused.
- Browser tests: the Tasks screen, editing limits before Start, the labelled approval queue, Stop.
- A corbet-security harness suite: a task can't start itself, widen its folders or limits, or write outside its
  folders unasked, with positive and negative controls.

## Not in P5a
- Telegram control of tasks (P5c).
- Phone notifications (P5b); `atlas service install` is in the backlog, so tasks run only while `atlas web` runs.
- Locks for shell writes (a command's writes aren't known in advance): only file-tool writes are locked. Listed in
  KNOWN_LIMITS.
