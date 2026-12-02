# Leftovers from P1 to P6

Everything planned for Atlas itself that isn't built yet, in one place. Written 2 December 2026, after the cockpit
redesign merged (#41). Each item links to the document with the detail; this list only says what is left, whether
it stands in the way of the first employee, and when it is due.

The employee work has its own plan ([EMPLOYEE_IMPLEMENTATION_PLAN.md](EMPLOYEE_IMPLEMENTATION_PLAN.md)) and isn't
repeated here.

## Before the first employee

Only two leftovers stand in the way, and both already have a place in the employee plan.

| Leftover | Where it comes from | Where it's handled |
|---|---|---|
| **Starting Atlas at login** (`atlas service install`, kept running in the background) | P4c | Employee plan E2a: one Atlas process run as a background service |
| **Validation on real machines** (macOS, Windows, Linux) | Roadmap (`docs/DESIGN_V2.md` §4) | The testing pause, 4 to 18 December ([TESTING_PAUSE_PLAN.md](TESTING_PAUSE_PLAN.md)); needs the test machines |

## Checks still owed on work already merged

| Check | What's missing | Closes when |
|---|---|---|
| **Hosted CI on Windows and GitHub's macOS** | The Windows fixes and the macOS tool-sandbox fix (#42) have only been checked locally. CI now runs only when started by hand. | One hand-started run: `gh workflow run tests -r main -f systems=all` (about 125 billed minutes) |
| **The security harness on recent work** | The `corbet-security` Atlas suites haven't been run against the changes since #13, including the redesigned cockpit (#41). | Its Atlas suites pass against `main` |
| **Codex's review of the old prototype** (`codex_review.md`, not committed) | Written 27 November about the earlier cockpit prototype; the redesign has replaced most of what it covers. | Checked against the new cockpit, then kept as a review record or deleted |

## Parts of P4, P5 and P6 not built

| Part | What it is | Status | Waits on |
|---|---|---|---|
| **P4c** voice, audio and notifications | Atlas speaking and listening on each system, notifications, local speech-to-text, push-to-talk in the cockpit | Planned | Nothing (start-at-login moves to E2a) |
| **P4d** Windows reach | Microsoft To Do, and a WSL shell under the same rules | Backlog | Windows validation |
| **P4f** your installed apps | Atlas finds the real button in an app, shows it, presses it after you allow | Parked until after P6 (owner, 29 Nov) | Overlaps the employee plan's desktop control (phase D); decide then whether they merge |
| **P5b** Atlas on your phone | A private link to your computer, an installable app, notifications | Planned | Start-at-login (E2a) |
| **P5c** Telegram catch-up | `/tasks`, `/task <goal>`, `/stop <id>`, and a message when a task ends | Planned | Nothing |
| **P6** a team of employees | Team board, hand-offs between employees, shared folders and budgets | After the employee pilot | `P6_PLAN.md` needs rewriting so the board goes through the owner's control process (employee plan A2) |

Detail: [P4_PLAN.md](P4_PLAN.md), [P5_PLAN.md](P5_PLAN.md), [P6_PLAN.md](P6_PLAN.md).

## Later rounds from the roadmap

| Round | What's in it | When |
|---|---|---|
| **Enhancements, queued** | Custom model providers (OpenRouter, Groq, Mistral and other compatible services; Azure separately); a model per task, with a fallback when a provider is down | After Validation ([ENHANCEMENTS.md](../ENHANCEMENTS.md)) |
| **Enhancements, proposed (not agreed)** | A research skill; PDF reading for web pages; citation checks; Atlas's own mailbox | For the owner to decide |
| **P2d installers** | Signed packages for macOS, Windows and Linux, tested in fresh virtual machines | After Validation |
| **Saving tokens** | The tool list sent twice; all 40 tools on every call; old tool output re-sent; no prompt caching for Claude; reasoning effort never set; memory and persona files up to about 34,000 characters per call | Not scheduled ([KNOWN_LIMITS.md](../KNOWN_LIMITS.md), "Cost and tokens") |

## The cockpit

Everything the redesign showed as planned, took out, or left for later is in
[atlas-cockpit-redesign-backlog.md](../ui-flow/atlas-cockpit-redesign-backlog.md). The larger items:
- voice inside the cockpit, and speaking in your own voice on this Mac;
- editing scheduled jobs and settings from the cockpit, each change approved and logged;
- two small server additions the redesign needs: which folder is the workspace, and which sandbox mode programs
  run in;
- smaller ideas: attaching files, search, notifications, exporting the activity log, "never remember this".

The personal-data remover these ideas mention is part of the employee kit, so it is built there.

## Keeping this list current

When an item is built, decided against, or moved into another plan, change its line here in the same pull request.
