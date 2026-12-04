# Building the leftovers: plan

The owner, 2 December 2026: plan and build the items in [LEFTOVERS.md](LEFTOVERS.md) on a new branch, apply
`Build_Learnings.md` so they're built right, and get each phase reviewed at its end. The owner chose the order
("cheap wins first") and chose to keep building through the testing pause (4 to 18 December): each phase merges
when it has passed its review and the owner says yes.

## Who does what

Roles, as in `Build_Learnings.md` (named roles, not products, in committed docs):
- **The lead** writes each brief, checks it against `Build_Learnings.md` section by section (§1.7), probes the
  design on this Mac before writing a rule (§1.8), re-runs everything itself on the final commit (§1.1, §1.1a),
  commits, and asks the owner before every push and merge.
- **The builder** implements a brief in its own working copy on the external drive, one section at a time, and
  reviews its own diff against the brief before handing it over. A builder's report is a claim, not evidence.
- **The reviewer** reviews read-only, from a different model family from the builder (§1.2), with the brief, the
  exact commit range and what the lead has already verified, and reports reproduced findings only.
- **A second reviewer** (a third model family) joins for security-sensitive phases (§1.2, §2.3c).
- **The owner** decides, and approves anything outward-facing.

Each role has a named fallback in the brief's run notes, in case a quota or credit runs out (§1.9, §1.11).

## The loop for every phase

1. **Brief:** what the user gets, the decisions, rules each paired with a test that fails first, sections (one
   commit each), tests that must exist, what's not in this phase, and run notes. The lead probes anything the
   brief states as a fact about the platform or a provider.
2. **Build:** the builder works section by section in a worktree under `/Volumes/External_SSD/atlas-work/worktrees`,
   saves a patch after each section (§1.3), runs each new rule's test against the base commit first (§2.3), and
   reviews its own diff against the brief before reporting.
2a. **The builder's review round** (the owner, 2026-12-03): a separate run, after the build, in which the builder
   reviews its own work for correctness and regressions as a reviewer would, fixes what it finds (failing-first
   tests as usual), and posts its review with each finding paired with its fix. It checks at least: every way each
   part can end or fail, not just by raising an error; locks and checks held for as long as they're relied on;
   values written into files another program reads (quoting, newlines); records that could be tampered with; global
   state its tests change; the whole suite in default and fixed order, compared with the base by test name. Only
   then does the work go to the lead and the outside reviewers. (Phase 4's first build reached three reviewers
   with about 14 findings, several of this kind.) The same round checks the maintenance rules below.

## Built to be maintained (the owner, 2026-12-03)
Every component this plan builds is a part someone else will fix later, so every brief asks for, and the builder's
review round and the lead check:
- **One job per module:** for example one module per operating system, not three in one; a module past about 300
  lines needs a reason.
- **A small, stated interface:** what the package offers is named in its `__init__`, and each public function's
  docstring says what it does, what it refuses and what it must never do.
- **One seam for every outside effect:** processes, service managers, the network, the clock and notifications go
  through one injectable function, so tests never touch the real thing.
- **Its own tests,** in files named after it, with the security guards marked.
- **A short README in the package:** what it's for, how to run its tests, the rules it keeps, its known limits and
  where it's used.
- **No reaching into another module's private names;** plain names and plain-English messages.
3. **The lead verifies:** applies each section as its own commit, checks the tree matches the builder's, runs the
   full local gate (`scripts/local_ci.sh`: macOS, Linux in Docker laid out like GitHub, browser and frontend
   tests), and demos the change for real at a small window size where there is a screen (§1.13, §1.15).
4. **Review:** the reviewer, then the second reviewer for security work. Findings come back paired with what was
   done about each.
5. **Fix round, if needed,** with the same rules. Then a stop point: the owner decides whether another round is
   worth it (§5).
6. **Harness:** the security harness's Atlas suites still pass; security-sensitive phases add a suite.
7. **Learnings:** what the phase taught goes into `Build_Learnings.md`; new limits go into `KNOWN_LIMITS.md`;
   `LEFTOVERS.md` changes the phase's line.
8. **The owner's yes** before the PR is pushed, and again before it's merged.

## Phases, in order

| # | Phase | What it delivers | Security-sensitive |
|---|---|---|---|
| 1 | **Checks owed** | The security harness's Atlas suites run against `main`; the old cockpit review triaged against the new cockpit | Yes (it is the check) |
| 2 | **Token saving** | Each model call carries less: no duplicate tool list, rarely used tools offered on request, old tool output shortened, prompt caching for Claude, a reasoning-effort setting, memory and persona sizes shown and configurable | Yes: tool lists, outside text and caching touch what the model sees |
| 3 | **P5c Telegram catch-up** | `/tasks`, `/task <goal>`, `/stop <id>`, and a short message when a task ends | Yes: a new way to start work |
| 4 | **Start at login and notifications** (part of P4c) | `atlas service install|uninstall|status` (launchd first, then systemd and Task Scheduler), and desktop notifications for a finished task, a waiting request, a budget warning and a suspension | Yes: an always-on process |
| 5 | **P5b Atlas on your phone** | A private link to this computer, the cockpit installable on a phone, notifications there | Yes: the cockpit leaves loopback |
| 6 | **Small cockpit items** | The settings feed names the workspace and the sandbox mode; a plain-English Settings that fits iPad and phone; the budget's warning level; plain approval questions; "never suggest this" for memory; activity filter and export; the job named on its approval; "allow reading only" for a website | Yes, four items: approval wording, site levels, the export, the job's name |
| 7 | **Custom providers and a model per task** | OpenAI-compatible services by base URL with a keyring key; a model per skill or job, with a fallback | Yes: keys and endpoints |
| 8 | **Voice in the cockpit** | The microphone button works, through the existing speech-to-text step | Yes: microphone permission |

Phase 5 builds the owner's own phone link only (the owner, 2026-12-03: now, not after the employee pilot), in a
package the employee plan's owner control process takes over later; brief: [P5B_PHONE_PROMPT.md](P5B_PHONE_PROMPT.md).
Phase 6's items were chosen by the owner on 2026-12-04, from the cockpit backlog: the Settings rework ("the
Settings view on the iPad is very bad; it needs to change and show plain English"), the budget's warning level,
plain-English approval questions, "never suggest this" on memory suggestions, the activity export, the job named on
its approval card, the activity filter by kind, and "allow reading only" for a website. Four of them are
security-relevant, so the phase gets a second reviewer and harness cases; brief:
[P6_COCKPIT_ITEMS_PROMPT.md](P6_COCKPIT_ITEMS_PROMPT.md).

**Order change (the owner, 2026-12-04):** phase 8 runs now, alongside the planning of phase 6, before phase 7.
Phase 8 keeps its frontend in its own files and rebases on `main` before its PR. Its team differs from the usual:
the builder is the command-line coding agent with its fastest low-cost model (safety switched off only in a
throwaway clone on the external drive, §1.20), the reviewer is the third-family agent, read-only and only through
its cage (`scripts/agy-contained.sh`), and the second model family is the second reviewer. Brief:
[P8_VOICE_PROMPT.md](P8_VOICE_PROMPT.md).

**Phase 8 ships switched off (the owner, 2026-12-04):** built, reviewed by both reviewers (two rounds, every finding fixed) and
through the local gate, but the owner's real check found the transcription not accurate enough with the local
Whisper `base` model ("Hey Atlas" heard as "Hey Bless"). The owner will research the speech engine first, with
the planned Raspberry Pi device in mind. Until then voice in the cockpit ships switched off behind a setting
(`voice.cockpit`, default off: the button only says so, and the route refuses before reading anything); the
recording, upload, sandbox and cockpit parts don't depend on the engine, so a better one slots in behind them.

Phases 4 and 5 overlap the employee plan's E2a (one Atlas process run as a service). Phase 4's brief is written
against E2a's design, so the service isn't built twice.

## Not in this plan
- **P4d** (Windows reach) and **P2d** (installers) wait for Validation on real machines.
- **P4f** (installed apps) and **P6** (a team) wait for the employee pilot.
- The Enhancements marked "proposed, not agreed" in `ENHANCEMENTS.md` need the owner's decision first.
