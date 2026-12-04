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
| **Starting Atlas at login** (`atlas service install`, kept running in the background) | P4c | Built (leftovers phase 4): `atlas service install\|uninstall\|status` and one process, `atlas service run` (cockpit, scheduler, Telegram, notifications). Still owed for E2a: one approval store |
| **Validation on real machines** (macOS, Windows, Linux) | Roadmap (`docs/DESIGN_V2.md` §4) | The testing pause, 4 to 18 December ([TESTING_PAUSE_PLAN.md](TESTING_PAUSE_PLAN.md)); needs the test machines |

## Checks still owed on work already merged

| Check | What's missing | Closes when |
|---|---|---|
| **Hosted CI on Windows and GitHub's macOS** | The Windows fixes and the macOS tool-sandbox fix (#42) have only been checked locally. CI now runs only when started by hand. | One hand-started run: `gh workflow run tests -r main -f systems=all` (about 125 billed minutes) |
| **The security harness on recent work** | Ran 2 December against `main` at a4af9e1 (the redesigned cockpit included): all ten Atlas suites passed, 1,489 checks, none failed (cockpit 52, shell policy 1,110, secret leak 136, tool runner 15, live output 15, browser 39, shell sandbox 30, tasks 24, suspend 26, container attacks 42). | Done |
| **The outside review of the old prototype** (`codex_review.md`, not committed) | Triaged 2 December against the merged cockpit: sign-in and sign-out, deleting conversations, the real routine approval (never allowed for a whole conversation), routine versions, the dry-run caveat, the outside-text web-address warning, key status without values, runtime values from the server and no inline styles are all in. The settings feed now names the workspace (phase 6). Still open: model failures appear only in their conversation, not in Activity (left as is). | Done; the file can be deleted |

## Parts of P4, P5 and P6 not built

| Part | What it is | Status | Waits on |
|---|---|---|---|
| **P4c** voice, audio and notifications | Atlas speaking and listening on each system, local speech-to-text, push-to-talk in the cockpit. Desktop notifications and start-at-login are built (leftovers phase 4); push-to-talk in the cockpit is built (leftovers phase 8, [P8_VOICE_PROMPT.md](P8_VOICE_PROMPT.md)) but ships switched off until a more accurate local speech engine is chosen, not yet tried on a real phone; speaking in your own voice is still planned | Partly built | Real-phone check (voice) |
| **P4d** Windows reach | Microsoft To Do, and a WSL shell under the same rules | Backlog | Windows validation |
| **P4f** your installed apps | Atlas finds the real button in an app, shows it, presses it after you allow | Parked until after P6 (owner, 29 Nov) | Overlaps the employee plan's desktop control (phase D); decide then whether they merge |
| **P5b** Atlas on your phone | A private link to your computer, an installable app, notifications | Built (leftovers phase 5, not yet tried on a real private network) | Start-at-login (E2a) |
| **P5c** Telegram catch-up | `/tasks`, `/task <goal>`, `/stop <id>`, and a message when a task ends | Built (leftovers phase 3) | Nothing |
| **P6** a team of employees | Team board, hand-offs between employees, shared folders and budgets | After the employee pilot | `P6_PLAN.md` needs rewriting so the board goes through the owner's control process (employee plan A2) |

Detail: [P4_PLAN.md](P4_PLAN.md), [P5_PLAN.md](P5_PLAN.md), [P6_PLAN.md](P6_PLAN.md).

## Later rounds from the roadmap

| Round | What's in it | When |
|---|---|---|
| **Enhancements, queued** | Custom model providers (OpenRouter, Groq, Mistral and other compatible services; Azure separately); a model per task, with a fallback when a provider is down | After Validation ([ENHANCEMENTS.md](../ENHANCEMENTS.md)) |
| **Enhancements, proposed (not agreed)** | A research skill; PDF reading for web pages; citation checks; Atlas's own mailbox | For the owner to decide |
| **P2d installers** | Signed packages for macOS, Windows and Linux, tested in fresh virtual machines | After Validation |
| **Saving tokens** | Built in phase 2 of the leftovers plan: tool list sent once, on-demand groups via `tools_more`, old output shortened in the request only, Claude prompt caching with cache-write pricing, `[model] reasoning_effort`, and memory/persona limits shown by `atlas doctor` | Phase 2; see [KNOWN_LIMITS.md](../KNOWN_LIMITS.md), "Cost and tokens" |

## The cockpit

Everything the redesign showed as planned, took out, or left for later is in
[atlas-cockpit-redesign-backlog.md](../ui-flow/atlas-cockpit-redesign-backlog.md). The larger items:
- voice inside the cockpit (built, switched off by default until speech is accurate enough; leftovers phase 8: the microphone button turns a recording into text in the
  message box, unsent), and speaking in your own voice on this Mac;
- editing scheduled jobs and settings from the cockpit, each change approved and logged;
- which folder is the workspace, and which sandbox mode programs run in (built, leftovers phase 6);
- exporting the activity log, filtering it by kind, and "never suggest this" on a memory line (built, leftovers phase 6);
- naming the job on its approval, "Waiting for you" on that job's line, and allowing a website for reading only
  (built, leftovers phase 6);
- still open: attaching files, search, and notifications.

The personal-data remover these ideas mention is part of the employee kit, so it is built there.

## Keeping this list current

When an item is built, decided against, or moved into another plan, change its line here in the same pull request.
