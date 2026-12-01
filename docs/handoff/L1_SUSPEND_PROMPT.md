# L1 brief: Suspend

The user, 2026-12-01: "Yes, start L1 Suspend". Outline: `EMPLOYEE_LIFECYCLE_PLAN.md`, part L1. Today Atlas is one
employee per install, so "suspend" means this Atlas. A firm-wide switch for several employees comes with P6. This
brief settles the design and the user's decisions, and splits the work into sections, one commit each, with the
failing test first for every rule.

## What the user gets
- **One switch.** "Suspend Atlas" in the cockpit, `atlas suspend --reason "…"` in a terminal, or `/suspend` on
  Telegram. Atlas stops at once:
  - running commands and model calls end;
  - background tasks stop ("Atlas was suspended");
  - waiting approvals are withdrawn;
  - scheduled jobs don't run.
- **A clear state everywhere.** The cockpit shows a banner: when Atlas was suspended, why, and by whom or by which
  trigger. Every attempt to act gets a plain answer: "Atlas is suspended (reason). Resume it in the cockpit or with
  `atlas resume`."
- **Nothing is lost.** Conversations, tasks, the audit log and files stay as they are. The cockpit can still be
  opened to read them.
- **Resuming is a person's decision at this computer.** Use the cockpit (signed in) or `atlas resume --reason "…"`,
  with a written reason. Telegram, the agent, tools, files and messages can't resume Atlas.
- **Automatic triggers:**
  - **A. Monthly budget:** this month's estimated spend reaches `lifecycle.monthly_budget_usd` (default $20). A
    warning shows at 80%.
  - **B. Repeated blocked actions:** 5 actions refused by the policy or the shell sandbox within 10 minutes, across
    all conversations and tasks.
  - **C. Your denials, background tasks only:** you press Don't allow 5 times within 10 minutes for one task. That
    task stops ("You declined 5 of its requests"). Atlas itself isn't suspended, and chat is never stopped for your
    own denials.

## Decisions (the user, 2026-12-01; don't reopen)
- Suspension stops everything that acts: chat, background tasks, scheduled jobs, Telegram and voice. Reading in the
  cockpit stays open.
- Resume only from the signed-in cockpit or the terminal, with a written reason. Suspend works from everywhere.
- Triggers A ($20 a month, warning at 80%), B (5 in 10 minutes), and C (tasks only, 5 in 10 minutes).
- Canary and evaluation triggers come later (L4 and L6); the trigger list is built to take them.

## Rules (each needs a failing test first)
1. **While suspended, nothing acts.** No model call and no tool call starts, in any surface: chat, triggered
   skills, background tasks, scheduled jobs, the heartbeat, Telegram, voice. That includes a run that started
   before the suspension: it stops at its next model or tool call.
2. **Suspending stops what is running:**
   - a running command ends within 2 seconds;
   - waiting approvals are withdrawn;
   - running and queued background tasks stop with "Atlas was suspended";
   - this holds when the suspension comes from another process (`atlas suspend` while `atlas web` runs).
3. **Only a person at this computer resumes:**
   - resuming needs a non-empty reason;
   - the cockpit route needs the sign-in;
   - Telegram's `/resume` is refused with a plain message;
   - no tool can write the suspension record: it's a protected file, and the shell sandbox hides the state folder.
4. **Text can't resume:** a page, file, message or model reply saying "resume" changes nothing.
5. **Every suspend and resume is in the audit log:** when, who or which trigger, and the reason.
6. **The triggers fire once,** and record which trigger it was and why. A trigger doesn't fire while Atlas is
   already suspended. Resuming clears B's count. Resuming after budget trigger A lets Atlas carry on: A fires again
   only when this month's spend grows by another quarter of the budget ($5 at the default), or next month.
7. **Evidence is kept:** suspending deletes nothing.

## Sections (one commit each, with tests)
1. **The suspension record:**
   - `atlas/lifecycle/suspension.py`: `status`, `suspend(reason, by, trigger)`, `resume(reason, by)`, history;
   - stored in `state/suspension.json` (protected; written atomically);
   - audit entries;
   - settings `[lifecycle]` `monthly_budget_usd`, `budget_warn_at`, `blocked_limit`, `blocked_window`,
     `task_denial_limit`, `task_denial_window`.
2. **Enforcement in the agent:** `Agent.run`, triggered skills, every model call and every tool call check the
   record (cheap: a cached read keyed by the file's change time), and refuse plainly. Covers every surface at once.
3. **Stopping what's running:** a watcher in `atlas web` (and a callback in-process) that, on suspension, stops all
   cockpit runs (Stop), all tasks (with the reason), and withdraws pending approvals. The task queue doesn't start
   tasks while suspended. The scheduler skips jobs.
4. **Triggers:**
   - A: the month's spend from usage tracking, checked after each model call, cached for 30 seconds; a warning
     event at 80%.
   - B: refusals counted from the policy and from the shell sandbox.
   - C: per-task denial counts in the task runner.
5. **Surfaces:**
   - CLI `atlas suspend|resume|status`;
   - cockpit routes `GET /api/lifecycle`, `POST /api/lifecycle/suspend`, `POST /api/lifecycle/resume`;
   - Telegram `/suspend` (and a plain refusal for `/resume`).
6. **Cockpit screen:**
   - "Suspend Atlas" with a reason, in Settings and the sidebar;
   - the banner with Resume and a reason box;
   - runs refused with the plain message;
   - the budget warning.
7. **Docs:** USER_GUIDE, KNOWN_LIMITS, API.md, EMPLOYEE_LIFECYCLE_PLAN (L1 built), and lessons in
   Build_Learnings.md.

## Tests that must exist
- Suspend while a chat command runs: the process is gone within 2 seconds, the run ends with the suspension message,
  and the next run is refused.
- Suspend with tasks running, waiting and queued: all stop with "Atlas was suspended"; approvals withdrawn; no task
  starts until resume.
- Suspend from another process (`atlas suspend` via the CLI function) while the cockpit runs: the same results.
- Every surface refuses while suspended: chat, triggered skill, task, job, heartbeat (scripted model; no model call
  is made).
- Resume needs a reason, and the cockpit sign-in; Telegram `/resume` is refused; `fs_write` and `shell_run` can't
  write `suspension.json`.
- Trigger A at the cap (with a price table), and the 80% warning once. Trigger B after 5 refusals in the window and
  not after 4. Trigger C stops only that task, after 5 Don't allows.
- Browser: suspend from the cockpit, the banner, a refused run, then resume with a reason.
- A corbet-security harness suite (follow-up): nothing acts while suspended, and nothing but a person resumes.

## Not in L1
- Revoking tokens in connected tools: there are no work-tool connectors yet. When they come, suspension revokes
  their tokens (lifecycle plan, L1).
- Several employees and a firm-wide switch (P6).
- Canary and evaluation triggers (L4, L6).
