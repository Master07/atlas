# P6: An Atlas team, one employee per device

The idea (the user, 2026-11-28): Atlas runs on each of the user's devices, and each install is a different
"employee", with its own role, permissions and tasks. The user manages the team from one board, and from the
phone.

This is an outline. Each part gets a full brief when its turn comes.

**Where P6 sits:** after P5. It needs:
- P4c's `atlas service install` (each employee always running; P4c is in the backlog since 2026-11-29);
- P5a's tasks, which become the unit of work;
- P5b's private link (Tailscale), which joins the devices;
- the usage tracking that's already merged, for cost per employee;
- the employee lifecycle ([EMPLOYEE_LIFECYCLE_PLAN.md](EMPLOYEE_LIFECYCLE_PLAN.md)): hire, suspend and offboard
  with zero trust. Its part L3 takes over P6a below.

## What already exists
Each Atlas is already a separate install, and each device already has:
- **a role and a personality:** `IDENTITY.md`, `SOUL.md` and `USER.md` in its workspace;
- **its own desk:** its own workspace and allowed folders;
- **its own permissions:** policy mode, allowed folders, programs and hosts, and which tools are on;
- **standing duties:** scheduled jobs and routines;
- **its own model:** a provider and model per install.

So a "researcher", a "bookkeeper" and a "security analyst" are possible today, as separately configured installs.

| Part | What | Why it matters |
|---|---|---|
| **P6a** | **Roles and setup:** a role template per employee, applied at install | Least privilege per job, set up in minutes |
| **P6b** | **The team board:** every employee's tasks and state, and one combined Waiting-for-you queue | Manage the team from one place, phone included |
| **P6c** | **Hand-offs between employees**, as proposed tasks that the user approves | Work can move to the right employee without one employee steering another |
| P6d | **Shared folders, locks and budgets:** one owner per kind of work, and a monthly budget per employee | No duplicate or conflicting work, and predictable cost |

## P6a. Roles and setup
*Now part L3 of the employee lifecycle plan; kept here for the outline.*
- A **role template** sets the identity text, the policy (mode, allowed folders, programs and hosts, and which
  tools are on), the model, the scheduled jobs, the budget and the board name. Examples:
  - *Researcher:* web tools, a stronger model, no shell;
  - *Bookkeeper:* files in `finance/` only, a cheap or local model, no web;
  - *Security analyst:* the security tools, a `scope.txt`, and approvals in the terminal only.
- `atlas role apply <template>` writes the config and the workspace files, then shows a diff before saving.
  Nothing is changed silently.
- **No role can widen another device's permissions.** Each device's config stays local, and is edited only on
  that device or by the user.

## P6b. The team board
- Each employee keeps serving its own cockpit. The board is a read-mostly view in one cockpit, which the user picks
  as the "manager" device. It **reads** each employee's tasks, state, approvals and usage over the tailnet, with a
  per-device token that the user pairs once.
- **Approvals stay with the device that asked.** The board shows the card and passes the user's decision to that
  device's own approval API. It holds no power of its own. If the board's device is compromised, it can only see
  state and relay decisions, and every decision still needs the user's tap.
- The phone sees the same board (P5b), with one notification stream for the whole team.

## P6c. Hand-offs between employees (the hard part)
- **Another employee's message is untrusted, like an email or a web page.** One employee that read a malicious page
  must not be able to tell another to "scan this" or "send this file".
- So a hand-off is a **proposed task**. Employee A suggests "this is a job for the Bookkeeper", and the
  user approves it on the board. Only then does the Bookkeeper create the task, under its own permissions.
- A hand-off can't carry permissions, tool grants or routine changes, and an employee can't propose tasks for
  itself through a colleague.
- Data moves only through shared folders that both roles are allowed to use (P6d). It never moves inside the
  message.

## P6d. Shared folders, locks and budgets
- Shared folders, for example a synced `team/` folder, with **one owner role per subfolder**, which is the only
  role that writes there. Others read.
- P5a's path locks extend to shared folders, so two employees never write the same file at once.
- **A monthly budget per employee**, built on usage tracking. It warns at 80%, and pauses new tasks at 100% until
  the user raises the budget.

## Tests that must exist (outline)
- **A hand-off is never executed without the user's approval,** including when the message is crafted to look like
  an approval, a system message or the user's own words.
- **Role templates can't widen permissions** beyond what the user approved in the diff.
- **The board can't act without a decision from the user,** and a stolen board token can only read.
- **Budget pauses happen,** and nothing runs past 100%.

## Open questions for the user
- Which devices, and which role for each?
- Which device is the manager, the one that hosts the board?
- What's shared between employees: nothing, one `team/` folder, or memory?
- What's each employee's monthly budget?
