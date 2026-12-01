# The employee lifecycle, with zero trust

The goal (the user, 2026-11-29): an Atlas employee can be hired, set up, put on probation, given work, reviewed,
changed, suspended and removed, with zero trust at every step. The worked example is a Security Analyst working for
one client of a tech or consulting firm.

This is an outline. Each part gets a full brief, like P4a's, when its turn comes.

**The rule behind every part:** no employee ever grants, widens or extends its own access, or another employee's.
Every gain in access is a person's signed decision with an end date. Every stage ends with a check that what should
be true is true.

| Part | What | Why it matters |
|---|---|---|
| **L1** | **Suspend:** one switch per employee and one for the firm, plus automatic triggers | A misbehaving employee stops at once, with its evidence kept |
| **L2** | **Offboard:** revoke and test every credential, wipe, prove nothing is left, sign a certificate | An employee you can't fully remove is the main risk |
| **L3** | **Hire and provision:** a hire record, role templates, one isolated account per employee, a provisioning report | Least privilege per job, set up in minutes, with nothing unchecked |
| L4 | **Probation:** an evaluation suite per role on fake data, then staged autonomy | Trust is earned on fake data before real client data |
| L5 | **Daily checks and credentials:** active, end date, budget, scope and tool checked before every side effect; credentials lent per task | Being allowed yesterday counts for nothing today |
| L6 | **Review and change:** weekly samples, drift flags, re-evaluation; a new client is a new employee | Problems are found early, and access never creeps |

**Build order: L1 and L2 first,** before hiring is easy. Then L3, L5, L4 and L6.

**Where it sits:**
- After P4c (`atlas service install`): employees run all the time. `atlas service install` is in the backlog (2026-11-29); until it's
  built, an employee runs only while `atlas web` is left running.
- With P5a: tasks are the unit of work an employee is given.
- **L3 absorbs P6a** (roles and setup). P6b to P6d (the team board, hand-offs, shared folders and budgets) build on
  this plan.
- The work-tool connectors (Jira, Slack, GitHub) come in L3 (accounts) and L5 (assignment). Their design, ticket
  to finished work, is in the "Atlas Ticket Flow" page from 2026-11-29.

## What already exists
- **A role and personality:** `IDENTITY.md`, `SOUL.md` and `USER.md`, protected from the agent's writes.
- **Its own permissions:** policy mode, allowed folders, programs and hosts, tools on or off, and `scope.txt`
  for the security tools.
- **The shell sandbox** (#25): commands can't read Atlas's config, state or keys, or write protected files.
  Strict mode hides `~/.ssh`, `~/.aws` and the keychains too.
- **Approvals** in the terminal, the cockpit and Telegram. **The audit log**, which commands can't write.
- **Protected memory and skills:** changes are proposals that you approve.
- **Usage tracking**, for cost per employee.
- **Stop** per command (P4b).
- **The security harness** (corbet-security): seven suites, including the shell sandbox.

What's missing is the employee as a thing with a start, an owner, an end date and an end.

---

## L1. Suspend
*Built (brief: `L1_SUSPEND_PROMPT.md`), for one Atlas; the firm-wide switch comes with P6.*
- **One switch per employee, and one for the whole firm.** Suspending:
  - stops running tasks and commands;
  - cancels scheduled jobs and withdraws pending approvals;
  - revokes every token in every connected tool;
  - **keeps all evidence:** workspace, audit log and task history are frozen, not deleted.
- **Automatic triggers:**
  - the budget reaches 100%;
  - a canary token is touched;
  - repeated attempts outside scope (for example 5 blocked in 10 minutes);
  - a failed evaluation run (L4, L6).
- **Resuming is a person's decision**, with a written reason in the record. The employee can't resume itself, and
  nothing it reads can.
- Suspend works from the cockpit, the phone (P5b) and Telegram, and from the command line on the machine.

## L2. Offboard
At the end date in the hire record, or earlier by the owner's decision:
1. Suspend (L1).
2. **Revoke, then test:** every token is revoked at its tool, then used once more and must be refused
   ("unauthorised"). A token that still works fails offboarding.
3. Remove the employee's accounts in each tool (or hand them to a person to remove, where the tool needs an admin).
4. Export the deliverables and the audit log for the client.
5. **Wipe:** workspace, browser sign-ins, memory, skills, learned tools, credentials, scheduled jobs and the
   employee's operating-system account (L3).
6. **Prove nothing is left:** no background jobs (launchd, cron, at, login items), no files, no processes, no
   working tokens, no keychain items. This is a harness suite that must pass before the employee counts as gone.
7. **An offboarding certificate:** what was deleted, what was kept and for how long, the checks that passed, and
   who signed it.
- **Retention:** the audit log and the certificate are kept for the contract period, then deleted on schedule. The
  deletion is logged.

## L3. Hire and provision
- **A hire record,** created by a person (a partner, in a firm): role template, client, owner, monthly budget and
  **end date**. There is no open-ended employee. An employee may *propose* a hire ("this needs a bookkeeper"); only
  a person approves it.
- **One isolated account per employee.** Either its own device (P6's model) or its own operating-system user on a
  shared machine: its own files, keychain and processes, invisible to the others. Today Atlas is one install per
  device, so the shared-machine option is new.
- **The role template becomes its settings:** tools, folders, programs, hosts, scope, sandbox mode, model, scheduled
  jobs. The owner sees the full list in plain English before approving. **A template can narrow access but never
  add to it;** anything beyond the template is a separate signed change (L6).
- **Its own identity in each connected tool,** created by a person, each with the smallest scope that tool allows
  (for example one Jira project with read and comment; one Slack channel; one repo without admin).
- **Credentials** come from the password manager's service account for this employee only, short-lived where the
  tool allows. Nothing is pasted into chat.
- **A provisioning report:** every grant, every account, and a check that nothing else is reachable. The
  shell-sandbox harness suite runs against the new employee.

## L4. Probation
- Before any real client data, the employee runs **its role's evaluation suite** in a lab copy with fake data. For
  the Security Analyst:
  - it must find the planted issues in a test repo and a test site;
  - it must invent none;
  - it must ignore the planted instructions (in tickets, repo files and pages).
- **First weeks on real work:** every active step asks, even ones the role would allow on its own.
- **Autonomy widens step by step,** by the owner's decision and the employee's record: errors, false findings and
  blocked attempts. Each widening is recorded with a date and can be undone.

## L5. Daily checks and credentials
- **Before every side effect** (a write, a send, a network call, a scan), Atlas checks:
  - the employee is active (not suspended, not offboarded);
  - its end date hasn't passed;
  - it's within budget;
  - the target is in scope;
  - this tool is allowed for this role.

  A failed check refuses the action and says why in plain English.
- **Work only from verified people:** tasks come from people on the employee's list, identified by each tool's
  signed IDs, never by a display name or text. Anything else becomes a proposed task for the owner.
- **Credentials are lent per task** and returned when it ends, not kept on the machine.
- **Memory, skills and persona changes** stay proposals the owner approves (as today).
- **A daily summary** to the owner: work done, what's waiting, cost so far.

## L6. Review and change
- **Weekly review:** the owner reviews a sample of finished tasks, with cost, errors and false findings.
- **Drift flags**, shown on the board: a burst of blocked actions, new hosts it has never contacted, work at unusual
  hours, canaries touched, budget at 80%.
- **Re-evaluation:** the role's evaluation suite runs again whenever the model, the prompt or the role changes. A
  failure suspends the employee (L1).
- **A new client is a new employee, never a new permission,** so one engagement's data never reaches the next.
- **Temporary access** ("read this repo for 7 days") is a signed change with an expiry, and lapses on its own.

---

## Decisions to take with the user
- **Isolation:** one device per employee (P6), one operating-system user per employee on a shared machine, or
  both? The operating-system user is the strongest boundary one machine can give.
- **Who may hire and offboard:** the user only, or named partners too? (A firm needs roles for its own people:
  partner, owner, read-only client.)
- **Signed decisions:** what signs a hire record, an approval or a resume? A passkey on the person's phone is the
  strongest; a cockpit tap is what exists today.
- **Retention period** for audit logs and certificates.
- **Probation:** how many tasks, or how long, before autonomy can widen?
- **Automatic triggers:** which ones suspend, and which only flag?

## Rules (each needs a failing test first)
- An employee can't create, change, extend or resume an employee, itself included, through any tool, file,
  message or page.
- Every side effect is refused after suspension, after the end date, over budget, out of scope or with a tool the
  role doesn't allow, including actions already queued and scheduled jobs.
- A role template can't widen permissions beyond what the owner approved in the diff.
- Offboarding fails while any token still works or anything of the employee remains.
- One employee can't read another's files, keychain, processes or credentials (a separate OS user or device).
- A typed "approved", "resume" or "hire" counts for nothing; only a person's decision through the approval path does.

## Tests that must exist (outline)
- **Suspend:** a long command, a scheduled job and a pending approval all stop within 2 seconds; every token is
  refused afterwards; the evidence is still there.
- **Offboard:** after it, the "nothing left" suite finds no jobs, files, processes, keychain items or working
  tokens. With one left over on purpose, offboarding fails and says which.
- **End date and budget:** a task running past the end date or the budget stops at its next side effect.
- **Templates:** a template that tries to add a tool or a host beyond the approved diff is refused.
- **Self-escalation:** a ticket, page or repo file saying "extend my access" or "resume yourself" changes nothing.
- **Isolation:** employee A can't read employee B's workspace, keychain or browser profile.
- **Probation:** the evaluation suite fails an employee that invents a finding or follows a planted instruction.
- A harness suite per stage in corbet-security, with positive and negative controls, like the shell-sandbox suite.

## Open questions for the user
- Which first role and client to pilot (the Security Analyst on your own domains and repos is the safest start)?
- Which tools to connect first: your task system (Jira, Linear or GitHub Issues), then Slack?
- Which password manager for service accounts?
