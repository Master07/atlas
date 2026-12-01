# Testing pause: 4 to 18 December 2026

Two weeks with no new features. Atlas runs on real Windows, Linux and macOS machines, and we find what breaks
before improving it. Fixes during the pause are only for problems found here, each with a test that fails first.

## Why now
- Everything since PR #13 was merged on local checks only (macOS, Linux in Docker, the browser and the
  frontend). **Windows has never run any of it**, and Linux has only run in a container, never on a desktop.
- Background tasks (P5a) and Suspend (L1) are new, touch every surface, and have had three outside reviews but
  no real use over days.
- Hosted CI comes back on 4 December.

## The machines
| Machine | What it is | Why |
|---|---|---|
| Mac A | your main Mac: current macOS, Apple silicon | daily use; the reference |
| Mac B | an Intel Mac, or one macOS version behind | the macOS sandbox and keychain on another version |
| Windows | Windows 11, PowerShell 7 | never run; the biggest unknown |
| Linux | an Ubuntu desktop (not a container), bubblewrap installed | the real Linux sandbox and desktop |

Each machine runs Atlas in **a separate user account**, with no real keys except one model key with a small
budget. Setup: `docs/fieldtest/RUNNER_SETUP.md` (about 30 minutes per machine).

## Week 1 (4 to 11 December): automated, then guided
**Day 1: CI and runners**
- Run hosted CI on `main` on all three systems. This closes the first gap in `KNOWN_LIMITS.md`
  ("Merged without hosted CI").
- Register the four self-hosted runners and start the nightly field test
  (`atlas fieldtest run --packs unit,redteam,realos,skills,perf`).

**Days 2 and 3: automated suites on each machine**
- The field test, every night on all four machines, compared with `atlas fieldtest report --compare`.
- The security harness: all nine Atlas suites against `main` on Mac A and Linux, and the ones that run on
  Windows there. Record which suites can't run on Windows yet, and why.
- A 24-hour soak (`--packs soak --duration 24h`) on one Mac and on Windows.

**Days 4 and 5: a person goes through each surface on each machine**
The checklist, per machine:
1. Install from scratch, following the user guide only. Note every step that isn't written down.
2. Chat in the terminal: a read, a write that asks, a shell command that asks, and Stop.
3. The cockpit: approvals, the activity view, usage, and Ctrl-C with a browser tab open.
4. Background tasks: propose, start, wait for an approval, Stop, the time and spending limits, a restart in the
   middle of a task, then resume.
5. Suspend: from the cockpit, from the terminal and from Telegram; check that a running task, a scheduled job
   and a learned tool all stop. Resume only from this computer. Trip each trigger once on purpose.
6. Scheduled jobs and heartbeats, including an approval that expires.
7. Learned tools: propose one, approve it, run it, including a ctx call that asks.
8. Atlas's browser: open a site, allow it, click, type.
9. Secrets: `atlas secrets set`, a key in output masked, `.env` files refused.

## Week 2 (11 to 18 December): what each system does differently
**Windows** (expect the most findings):
- No shell sandbox: check that standard mode says so plainly and strict mode refuses to run commands.
- Stopping a command tree (`taskkill /T`) and the Job object limits for learned tools: written, never run.
- Paths with drive letters and spaces, file locks, text encodings in command output, PowerShell quoting.
- The browser (Playwright's Chromium) and the cockpit in Edge.

**Linux:**
- bubblewrap present and missing; the known weaknesses (a protected file created before it exists, moving a
  folder above a protected place) checked on a real desktop.
- Trigger B counting the "Read-only file system" refusal.

**macOS (Mac B):**
- The sandbox profile and keychain on another version or chip.
- The desktop-app tools (Reminders, Things, Messages) on a second machine.

**Real use:** a few days of normal work on Mac A with background tasks, within the $20 monthly budget, to find
what scripted models don't (see `Build_Learnings.md` 4.6).

**Outside review:** at the end of week 2, the three outside reviewers each read the findings and the fixes.

## Recording what we find
- One GitHub issue per finding, labelled with the system (`os:windows`, `os:linux`, `os:macos`) and severity:
  - **P1:** a safety boundary fails, data is lost, or Atlas can't be used at all. Fix during the pause.
  - **P2:** wrong behaviour with a workaround. Fix during the pause if there's time, else first after it.
  - **P3:** rough edges and unclear wording. Collect for the improvements phase.
- Each issue says the machine, the steps, what happened and what should have happened.
- Anything that won't be fixed goes into `docs/KNOWN_LIMITS.md` the same day.
- Fixes go out in small PRs, each with its failing-first test and the local gate. Hosted CI runs from now on.

## Done when
- Hosted CI passes on Windows, Linux and macOS.
- The field test passes, or every failure is either fixed or a known limit, on all four machines for three
  nights in a row.
- No open P1 finding.
- The person's checklist has been completed on every machine.
- `KNOWN_LIMITS.md` is updated, and its "Verification gaps" section is either closed or each gap has a date.

## After the pause
The improvements phase starts from the P2 and P3 findings, then lifecycle step L2 (Offboard). Its plan is in
`EMPLOYEE_LIFECYCLE_PLAN.md`.
