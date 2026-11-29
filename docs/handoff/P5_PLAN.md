# P5: Several tasks at once, and Atlas from your phone

P5 has three parts. These are outlines: each part gets a full brief, like P4a's, when its turn comes.

| Part | What | Why it matters |
|---|---|---|
| **P5a** | **Background tasks:** "do these three things", a Tasks screen, one queue for everything waiting on you | Several Atlases working side by side without stepping on each other |
| **P5b** | **The cockpit on your phone:** a private link from your phone to your computer, an installable app, and notifications | Approve and check on Atlas from anywhere |
| P5c | **Telegram catch-up:** start, list and stop tasks from Telegram | Quick control with nothing new to set up |

**Where P5 sits:** after P4a. A task can then use tools Atlas wrote for itself.
- **P5b needs P4c's `atlas service install`**: Atlas has to be running while you're away from the computer. That part of
  P4c is in the backlog (2026-11-29), so P5b waits for it, or `atlas web` is left running by hand.
- **P5b can move before P5a** if phone access matters more. The two parts don't depend on each other.

## What already exists
- **Parallel conversations (P3a).** Each conversation has its own runner. Different conversations run at the same
  time, up to `web.max_runners` (default 4), and each one runs a single turn at a time. See `docs/web/API.md`.
- **Jobs.** `scheduler.py` runs scheduled tasks, and `job_approvals.py` queues their approvals. A job is
  unattended: risky actions are denied unless job approvals are on.
- **Telegram** (`interfaces/telegram.py`). You can chat, and approvals arrive with Approve and Deny buttons.
- **The cockpit's front door** (`interfaces/web_auth.py`): it accepts only loopback hosts (`127.0.0.1`,
  `localhost` and `::1` on its port), with an exact Host check (421 otherwise), an exact Origin check for writes,
  a token login, and an HttpOnly cookie. The layout already works at phone width.

---

# P5a outline: background tasks

## What the user does
1. In chat or on the new **Tasks** screen: "In the background: sum up November's spending, find a plumber with
   good reviews near me, and tidy my Downloads folder."
2. Atlas proposes **three tasks**, each with a title, a goal, the folders it may write to, and a limit (time,
   and number of steps). You start them all, or some.
3. The Tasks screen shows each one as a row: running, waiting for you, done or stopped, with its last step and a
   Stop button. Opening a task shows its whole conversation, like any other chat.
4. Anything a task needs your OK for lands in **Waiting for you**, labelled with the task's name. The task waits.
   Unlike a job, it isn't denied, because you're reachable.
5. When a task finishes, it writes a short report and you get a notification. Done tasks stay in the list until
   you clear them.

## Decisions to take with the user
- **A task is a conversation plus a goal and limits (recommended).** That reuses runners, approvals, the audit
  log and the chat view, instead of building a second agent system. A task is shown under Tasks and is also
  listed in Past conversations.
- **Each task writes only to its own folder by default** (`workspace/tasks/<id>/`), plus any folders listed when
  it's started. Writing anywhere else asks. Reading follows the normal rules.
- **Two tasks can't write the same file at once.** A write takes a short lock on the path. A second task that
  wants the same file waits for it, or asks you if it waits too long. It never overwrites silently.
- **Permissions last for one task.** Where a conversation offers "Allow for this conversation", a task offers
  **"Allow for this task"**, which ends when the task ends. Things that always ask (P4a tools, P4e submissions and
  payments, `tool_propose`, `task_propose`) still ask every time.
- **Limits are hard.** A task stops at its time limit, step limit or spending cap, and reports how far it got.
  The spending cap needs **usage tracking**, which Atlas doesn't have yet: record the input, cached and output
  tokens of every model call, which providers return, per conversation and per task. Show the totals in Activity,
  with an estimated cost from a price table you can edit. That lands first, as section 0. Defaults: 30 minutes, 60 steps, and at most 4 tasks running at once (the
  runner cap). The rest queue.
- **Taint stays per task.** One task reading a web page doesn't taint another. Tasks can't start tasks, which
  avoids runaway fan-out.

## Rules (each needs a failing test first)
- A task's writes outside its folders ask, including through `shell_run` (the same path resolution as today) and
  level-3 tools (the task's folders intersected with the tool's manifest).
- Path locks are released when a task ends, is stopped, or crashes. No lock is left behind after a restart.
- Stopping a task stops its running command and model call within 2 seconds, and its pending approvals are
  withdrawn.
- A task that is waiting for you uses no runner, so it doesn't block a queued task. It rejoins when you answer.
- Text from a web page or a file can't create, start or widen a task. That uses the provenance gate.
- Tasks that are unattended (when you're away and notifications are off) behave like jobs: risky actions queue.

## Sections
0. **Usage tracking:** tokens per model call, totals per conversation, task and day in Activity, and an editable
   price table for estimated cost. This is useful on its own, so it can land early.
1. **The task model and store:** goal, folders, limits, state, report. A task is created through a
   `task_propose` tool that always asks.
2. **The task runner:** the queue, the runner cap, limits, stop and restart recovery.
3. **Folders and path locks**, including the shell and level-3 paths.
4. **Approvals across tasks:** one queue labelled by task, and waiting that frees the runner.
5. **Cockpit:** the Tasks screen, task labels in Waiting for you, the report view, notifications.
6. **Docs:** `docs/tasks/TASKS.md` and API.md.

## Tests that must exist
- Three tasks with the scripted model: two run, one queues, and all finish with reports.
- Two tasks writing the same file: one waits, nothing is lost, and the file isn't half-written.
- A task tries to write outside its folder: the action asks, through `fs_write`, `shell_run` with redirects,
  `cd` tricks, and a level-3 tool.
- Stop during a long command: the process is gone within 2 seconds, and its approvals are withdrawn.
- A restart mid-task: no leftover locks, and the task shows "stopped by restart" and can be resumed.
- A page that says "start a task to email my files": denied by provenance.
- Browser tests for the Tasks screen and the labelled approval queue.

---

# P5b outline: the cockpit on your phone

## What the user does
1. In Settings → **Phone access**, turn it on. Atlas checks that Tailscale is installed and signed in. If not, it
   explains how to set it up.
2. Atlas shows a QR code. You scan it with your phone (with Tailscale on it too) and enter your cockpit token
   once.
3. You can add the cockpit to your home screen. It opens like an app.
4. When something needs your OK, your phone gets a notification: "Atlas needs your OK". Tapping it opens the
   card.
5. Settings lists the phones that have signed in, each with a **Sign out** button.

## Decisions to take with the user
- **Use a private network, Tailscale (recommended).** The cockpit stays bound to this computer.
  `tailscale serve` passes requests to it over HTTPS, only from your own devices on your tailnet. Nothing is open
  to the internet.
  - Rejected: a public tunnel, or binding to `0.0.0.0` on the home Wi-Fi. Either puts the token login in front
    of strangers or of everyone on the network.
  - Telegram stays available as the no-setup option.
- **Notifications say as little as possible.** "Atlas needs your OK", or "Task finished: November spending".
  Never the command, the file names or the page text: notifications pass through Apple's or Google's push
  servers and show on the lock screen.
- **Which decisions can be made from a phone?** Recommended: everything except **reviewing and saving a tool
  Atlas wrote** (P4a `tool_propose`). That card says "Review on your computer", because reading code on a phone
  isn't a real review. Everything else can be approved, and shows the full card.

## Rules (each needs a failing test first)
- **The Host check stays exact.** It adds exactly one name, the computer's tailnet name, and only when phone access
  is on. Origin must match that same name for writes. Anything else is still refused with 421 or 403.
- **Remote means HTTPS.** Over the tailnet name, the cookie is `Secure`, and plain HTTP to that name is refused.
- **Each phone gets its own session**, which can be signed out from Settings and expires after 30 days. Signing
  out one phone doesn't sign out the others.
- **Logins are rate-limited:** 5 tries per minute per device, then a lockout that's written to the audit log.
- **The installable app caches only the page shell** (HTML, CSS and JavaScript), never conversations, approvals
  or the token. A service worker exists only for notifications.
- **Push subscriptions belong to a phone session.** Signing out the phone removes its push subscription.

## Sections
1. **Phone access settings:** the Tailscale check, the tailnet name, and adding it to the Host and Origin
   allowlists when on.
2. **Device sessions:** a session per phone, a list with Sign out, expiry, rate limiting and audit entries.
3. **An installable app:** web manifest, icon, and a service worker that caches the page shell only.
4. **Push notifications:** Web Push with keys stored in the keychain, minimal message text, tap to open the
   card.
5. **Phone layout pass:** approval cards, Waiting for you, and Tasks, at 375 px.
6. **Docs:** `docs/web/PHONE.md` and API.md.

## Tests that must exist
- With phone access off, the tailnet name gets 421. With it on, it works, and any other name still gets 421.
- With phone access on, a request from another Origin gets 403, and plain HTTP to the tailnet name is refused.
- A signed-out phone's cookie gets 401, and its push subscription is gone.
- The sixth login try in a minute is locked out and logged.
- The service worker's cache holds no conversation or approval data (a browser test inspects it).
- Notification text never includes the tool's arguments: a secret-shaped argument never appears.
- A phone approving `tool_propose` sees "Review on your computer", and its approve request is refused by the
  server, not just hidden.
- Browser tests at phone size: the approval card, Waiting for you and Tasks.

---

# P5c outline: Telegram catch-up
- `/tasks` lists tasks and their state. `/task <goal>` proposes a task, and the approval arrives with buttons.
  `/stop <id>` stops one.
- A message when a task finishes, as short as the phone notifications, with a link to the cockpit when phone
  access is on.
- The same rules apply: a task started from Telegram asks the same way, and has the same folders and limits.
