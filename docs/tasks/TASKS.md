# Background tasks (P5a)

Atlas can work on things in the background while you chat, each within limits you set.

## How it works
1. **Ask in chat:** "In the background: sum up November's spending, and tidy my Downloads folder." Atlas proposes
   one task for each, with a title, a goal and limits that fit the job. You can also add a task yourself on the
   **Background tasks** screen.
2. **Check and start.** Each proposal waits under **To start**. Change its time limit, most steps, spending cap and
   the extra folders it may write to, then press **Start**. Nothing runs until you do. A proposal made after Atlas
   read a page, file or command output says so ("Suggested after reading outside content"), so check its goal.
3. **It works.** Running tasks show under **At work**: their state, steps so far, estimated cost and last step,
   with **Stop** and **Open conversation**.
4. **It asks when it needs you.** Anything a task needs your OK for appears in **Waiting for you**, labelled "From
   background task: …". While it waits, it doesn't hold a running place, so other tasks carry on. With no answer in
   24 hours, it stops. Nothing is ever approved for you, and a task's request can't be allowed for the rest of the
   conversation: it asks every time.
5. **It reports.** When a task ends, a notice appears, and its last reply is its report under **Finished**. A
   stopped task can be resumed, with new limits if you like. Its conversation is read-only while the task can still
   be resumed; clear the task to chat there or delete it.

## Limits
| Limit | Default | Range |
|---|---|---|
| Time | 30 minutes | 1 minute to 8 hours |
| Steps (tool calls) | 60 | 1 to 500 |
| Spending cap (estimated from usage) | $1 | $0 to $50 |
| Tasks running at once | 4 | `tasks.max_running` |

A task stops when it reaches a limit, and its report says how far it got. Steps and cost add up across resumes;
the time limit counts working time from each start or resume, and pauses while the task waits for your answer. After its last step, a task gets one more model reply to write
its report, but no more tools. A model with no price counts as unknown
cost: the task carries on, and its row says the estimate is incomplete. Local models cost nothing.

## Where a task can write
- **Freely:** its own folder, `workspace/tasks/<id>/`, and any extra folders you listed at Start.
- **Anywhere else, it asks you, every time:** through file tools, shell commands and Atlas's own tools.
- The deny list, protected files (memory, skills, persona, logs) and the shell sandbox apply as always. Reads
  follow the normal rules.
- Two writers never write the same file at once: the second waits (up to 30 seconds), and a file is never
  half-written.

## What tasks can't do
- **Start themselves, or anything else.** Only your Start (on this screen, signed in) runs a task. No page, file,
  message or tool can start, resume or widen one.
- **Make more tasks.** A task can't propose tasks, and scheduled jobs can't either.
- **Teach or run routines.** Saving, removing and running routines (and Atlas's own tools) happen in a
  conversation with you, or as scheduled jobs. A task is offered none of them.
- **Run while the cockpit is closed.** Tasks run inside `atlas web`. Starting Atlas at login is in the backlog, so
  leave `atlas web` running. After a restart, tasks that were working show "Stopped by restart" and can be resumed; tasks you started that
  were still queued start by themselves.

## From Telegram
In your private chat with the bot, `/tasks` lists tasks, `/task <goal>` suggests one with **Start** and
**Discard** buttons, and `/stop <id>` stops one (the full id, or the first few characters if they match only
one task). Only a task you suggested there can be started there; others start here. A task you start from
Telegram waits in line and runs while the cockpit is open. When a task ends, a short message says its title
and how it ended; open the cockpit to read the report.

## When Atlas is suspended
Suspending Atlas stops every running, waiting and queued task ("Atlas was suspended"), and nothing starts until you
resume Atlas. Then resume each task yourself.

## Settings (`config.toml`)
```toml
[tasks]
max_running = 4          # tasks working at once; the rest queue
approval_wait = 86400    # seconds a task waits for your OK before it stops

[tasks.defaults]
minutes = 30
steps = 60
spend_usd = 1.0
```
