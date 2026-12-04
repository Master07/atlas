# Phase 6 brief: small cockpit items

Plan: [LEFTOVERS_BUILD_PLAN.md](LEFTOVERS_BUILD_PLAN.md), phase 6. Backlog: [LEFTOVERS.md](LEFTOVERS.md), "The
cockpit", and [atlas-cockpit-redesign-backlog.md](../ui-flow/atlas-cockpit-redesign-backlog.md). Read
`Build_Learnings.md` §1 (§1.12, §1.13, §1.15, §1.22 to §1.24 especially), §2.1 to §2.3b, §2.4, §2.6 to §2.8,
§3.1, §3.4, §3.6 and §4.3 before starting: this brief assumes them.

Security: the plan rated this phase low. With the owner's choices it now includes four security-relevant items
(marked **[S]** below): what an approval card says, which level a website gets, what leaves the computer in an
exported file, and which scheduled job a card names. So the phase has two outside reviewers, and the harness's
cockpit suite gains cases.

## The owner's decisions (2026-12-04)
- **Always in:** the settings feed names the workspace folder and the sandbox mode programs run in.
- **Chosen from the backlog**, all in this phase:
  1. **Settings rework (the owner: "Settings view on the iPad is very bad, it needs to change and show plain
     English").** The direction the owner agreed: open with a few plain sentences, group long lists into plain
     categories with "Show all" opening the exact list, shorten paths, one column on iPad and phone, raw names only
     under Technical details.
  2. The budget's **"warn at" level** shown in Settings.
  3. **[S] Plain-English approval questions** for every built-in tool that has no card of its own.
  4. **"Never suggest this"** on memory suggestions.
  5. **[S] Export of the activity log**, content-free.
  6. **[S] The scheduled job named on its approval card**, and "waiting for you" on the job's line.
  7. **Filter activity by kind of action** (for example "anything with files").
  8. **[S] Allow a lower level for a website** than Atlas asked for ("Read" when it asked for "Read and act").

## What the user gets
- **Settings that read like a page, not a config dump.** At the top, three or four sentences: where Atlas works
  ("Atlas works in `~/Atlas/workspace`"), how it asks, and what the sandbox does on this computer. Below, cards in
  one column on iPad and phone. Long lists become short plain lines with a count ("Your keys and sign-ins: 11
  places · Show all"), and "Show all" opens the exact list. Paths under your home folder are shown as `~/…`.
  Technical names (policy mode, provider, platform, settings file) only under Technical details.
- **The sandbox, as it really is here:** "Programs run in a sandbox (Standard): they can't read Atlas's own settings
  or change its protected files", or, when the system has none, "Standard is set, but this computer has no sandbox
  Atlas can use, so programs run without one". Never just "Standard" when nothing is sandboxing.
- **The budget's warning level:** "$50.00 a month · warns you at 80% ($40.00)".
- **Home names the workspace** (it already tries to; today it falls back to "your workspace folder").
- **Every approval card asks in plain English.** "Take a screenshot of your screen and save it to
  `shots/today.png`?" instead of "Allow screen_capture(path=…)? (requires confirmation)". The exact values stay
  visible under the question, verbatim.
- **"Never suggest this"** on a memory suggestion: tick the lines you never want suggested, turn the suggestion
  down, and Atlas won't offer those lines again. Memory lists them, with **Remove** on each.
- **Activity:** a filter by kind ("Files", "Programs", "Websites and browser", "Memory", "Skills and tools", …) and
  an **Export** button that downloads the log as a spreadsheet file (CSV): when, what kind of action, which tool, how
  it was decided, where from, how long. Never what was in the action.
- **Scheduled jobs:** a job's approval card says which job asked ("Morning summary wants to…"), and the job's line
  in Scheduled jobs shows "Waiting for you" with a link to the card.
- **Websites:** when Atlas asks to "Read and act" on a site, the card also offers **Allow reading only**.

## How it fits today (probed on this Mac, 2026-12-04, at `1de1c9e`)
- **The settings feed** is `GET /api/policy` in `interfaces/web_reads.py` (177 lines). It returns `mode`,
  `shell_allowlist`, `allowed_roots`, `deny_paths`, `protected_paths`, browser and app lists, `surfaces`,
  `provider`, `model`, `platform`, `version`, `config_file` and key sources. It has **no `workspace` and no sandbox
  field**. `web/src/Home.tsx:75` already reads `policy.workspace` and falls back to "your workspace folder".
- **The sandbox** is `policy.shell_sandbox`, one of `standard`, `strict`, `off` (`config.py:97`, default
  `standard`). `tools/shell_sandbox.py:sandboxed()` decides per command: `off` → none; macOS with
  `/usr/bin/sandbox-exec` → the macOS sandbox; Linux with bubblewrap → bubblewrap; Linux without it → "unavailable:
  bubblewrap isn't installed"; anything else (Windows) → "unavailable: no sandbox for this system". Under `strict`,
  an unavailable sandbox refuses the command (`refuses_without_sandbox`); under `standard` the command **runs
  without a sandbox**. A sandbox that fails to start (Atlas inside another sandbox) is only seen when a command runs.
- **Settings on screen** (`SettingsBody` in `web/src/ReadScreens.tsx`, 813–960), seen at 375, 768 and desktop
  width in a throwaway cockpit with a temp home: "Folders it may work in", "Never touches" (about 30 entries) and
  "Atlas's protected files" (about 12) are bullet lists of **full absolute paths** in code font, breaking mid-word
  ("IDENTITY.md" split as "ID / ENTITY.md") in a squeezed two-column layout; the settings file's full path is in the
  first sentence. At 768 px the sidebar takes a third of the width; in one probe after scrolling, the sidebar was
  drawn over the content. The builder reproduces that and fixes it or reports why not.
- **Budget:** `lifecycle.budget_warn_at` (a share, default 0.8, `config.py:240`); `lifecycle/triggers.py:64`
  computes `warn` from it, but the payload the cockpit gets has `warn`, not the level. Settings says only "it warns
  you as spending gets close".
- **Approval cards:** built-in tools without their own card show the raw request; this is a known limit in
  `docs/KNOWN_LIMITS.md`, "Cockpit". The frontend's tool wording lives in `web/src/ToolLanguage.tsx` and
  `ToolReview.tsx`.
- **Memory suggestions** are a whole new `MEMORY.md` written by the model from recent notes
  (`memory_maintenance.distill`), queued as a job approval of kind `memory_proposal` and shown as a diff; saving
  or turning it down goes through `POST /api/approvals/{id}`. There's no per-line choice and no list of things not
  to suggest.
- **The activity log** is `state/audit.jsonl` (plus `.1`), written by `audit.write`: arguments are reduced to
  shapes (`<str:12>`) and the reason to a fixed category, but the shapes' **keys are the tool call's own argument
  names**. `GET /api/audit` filters by one exact `tool` and one `verdict`. `tools/groups.py:group_for_tool` already
  puts every tool in a group. There's no export.
- **Job approvals** (`job_approvals.request`) record `tool`, `surface: "schedule"`, `reason`, argument shapes and a
  preview, **not the job**. `scheduler._job_agent(settings)` builds one confirm function for every job, so it
  doesn't know which job is running; `ScheduledJob` has the job's name. The jobs list knows only each job's last
  finished run.
- **Website levels** are `read` and `act` (`browser/sites.py`). `browser_allow_site(site, level)` asks through an
  approval card of kind `browser_site`. Decisions are `allow`, `session` and `deny`; anything else becomes `deny`
  in the broker. **A phone may only deny** a `browser_site` or `memory_proposal` card (phase 5, rule 9); every other
  phone write that isn't listed is allowed.
- **Phone-forbidden paths** are a prefix list in `interfaces/web_auth.py` (`_PHONE_FORBIDDEN_PREFIXES`), checked
  **only for writes** (POST, PUT, PATCH, DELETE, line 191). A new computer-only write must be added there, or a phone
  can call it; a computer-only **read** (the export is a GET) needs a check of its own, since today every GET is
  open to a phone session.

## Decisions (the lead; the owner can reopen them at review)
- **The sandbox status is computed by the same code that wraps commands.** `shell_sandbox` gains one public
  `status(settings)` that returns the mode, whether commands are wrapped on this computer, by what, and one plain
  sentence; `sandboxed()` uses the same decision, so the two can't drift. A start failure can't be known in
  advance: Settings says so in one line under Technical details, and it stays a known limit.
- **Plain categories are decided on the server**, where the lists come from. A new module describes the policy for
  people: each built-in deny entry belongs to a named group in code ("Your keys and sign-ins", "Browser data",
  "Mail, Messages, Calendar and Contacts", "Atlas's own settings and records"); entries you added yourself go under
  "Places you added"; each protected file gets a short label ("`MEMORY.md`, what Atlas remembers"). The feed sends
  the groups **and** the exact lists; the page shows groups and opens the exact list on "Show all". Paths under the
  home folder are shown as `~/…` (the same place, written shorter); everywhere else the path is shown exactly.
- **Approval wording is per tool, in one place**, written in Atlas's own words. A tool that can ask and has no
  wording fails a test; a new tool added later fails the same test until it gets one.
- **"Never suggest this" is checked in code, not asked of the model.** The list lives in the state folder (which
  tools can't write and programs can't read). After the model writes a suggestion, any **added** line that matches
  an entry exactly (after trimming bullets and spaces, ignoring case) is removed before it's offered. A line that is
  already in `MEMORY.md` is never removed by this. The list is also given to the model as "don't include these", to
  save a wasted suggestion, but the code check is what counts.
- **The export is built from a fixed list of fields**, never by copying records: time, kind of action, tool name,
  decision, how it was decided, where from, duration. No argument names or shapes, no reason text beyond its fixed
  category, no session or approval ids. A tool name that isn't one of Atlas's tools is written as "an unknown
  tool". Cells that start with `=`, `+`, `-` or `@` are written so a spreadsheet won't run them. The export is
  itself recorded in the activity log. Computer only.
- **The job's name comes from the scheduler**, closed over when the job's agent is made, never from the tool's
  arguments or the model's text. The heartbeat's card says "Atlas's regular check-in".
- **"Allow reading only" is a new decision, `allow_read`,** valid only on a `browser_site` card that asks for
  `act`. The server changes the grant to `read` before the tool runs; it can never raise a level. Computer only,
  like every allow on that card today.

## Routes this phase adds or changes, and who may call them (§2.7)
| Route | Change | Computer | Phone |
|---|---|---|---|
| `GET /api/policy` | adds `workspace`, `sandbox`, the plain groups | yes | yes |
| `GET /api/lifecycle` | budget gains `warn_at` | yes | yes |
| `GET /api/audit` | adds `kind=` | yes | yes |
| `GET /api/audit/export` | new: the CSV download | yes | **403** |
| `GET /api/jobs` | each job gains `waiting` (ids of its pending approvals) | yes | yes |
| `POST /api/approvals/{id}` | new decisions `never` (memory) and `allow_read` (site) | yes | **403** (only `deny` from a phone, as today) |
| `GET /api/memory/never` | new: the list | yes | yes |
| `DELETE /api/memory/never/{id}` | new: remove one entry | yes | **403** |

The builder checks this table against the code at the end and lists every route the phone door reaches that this
phase touched; anything missing from the table is a finding.

## Rules (each needs a failing test first, run against the base commit)
1. **The feed names the workspace.** `GET /api/policy` includes `workspace`, the resolved workspace folder, and Home
   shows it. Tests: the route with a temp workspace; Home renders the path.
2. **[S] The sandbox line never claims more than is true.** For `off`, for a system with no sandbox (Linux without
   bubblewrap, Windows), and for macOS and Linux with one, `status()` says whether commands are wrapped, and Settings
   says "programs run without a sandbox" whenever they are not, whatever the mode is set to. `status()` and
   `sandboxed()` agree in every case. Tests: each platform faked through one seam (not by changing `sys.platform`
   globally, §2.5); a test that takes every combination and checks `status().wrapped == (sandboxed(argv) != argv)`;
   the §2.3b guard (make `status()` report the mode alone and the test fails).
3. **Grouping never hides an entry.** Every path in `allowed_roots`, `deny_paths` and `protected_paths` appears in
   exactly one group, each group's count equals its entries, an entry you added yourself is never put in a built-in
   group, and "Show all" shows each path exactly as the server sent it (shortened only by `~/`). Tests: the feed
   with the real deny pack for each platform; a user deny path that looks like a built-in one ("`~/.ssh2`"); a path
   holding a `_` and a `.` survives unchanged (§1.12).
4. **Settings fits iPad and phone.** At 375, 768 and 1024 px wide: one column below 900 px, no word broken inside a
   path or file name (paths wrap only at `/`), no horizontal scroll, nothing drawn over the content, and the first
   screen shows the plain sentences, not a list. Tests: browser tests at each width measuring the page's scroll
   width, the cards' columns and that the sidebar doesn't overlap the main area; screenshots before and after in
   the report.
5. **The warning level is shown.** The lifecycle payload carries `warn_at`, and Settings shows the share and the
   amount. Tests: the route; the screen with a budget and with none.
6. **[S] Every tool that can ask has a plain question, and the values stay.** For every tool in the registry that
   can ask, the card's question is in plain English (no tool name with `_`, no `(`, no "requires confirmation");
   every argument's value is shown under it exactly as sent; masked secrets stay masked; the outside-text marks
   still show. Tests: one test walks the whole tool registry and fails for a tool with no wording; a value holding
   `_`, quotes and a newline survives verbatim; a secret-shaped value is still masked; the §2.3b guard (drop one
   argument from the card and a test fails).
7. **[S] "Never suggest this" works in code and can't remove what you already keep.** An added line that matches a
   listed entry never reaches the suggestion card, even when the model includes it; a listed line that is already
   in `MEMORY.md` stays in the suggestion; matching is exact after trimming (a listed "likes tea" doesn't remove
   "likes tea and coffee"); the list is in the state folder, is a protected path, and a tool can't write it. Tests:
   a scripted model that ignores the instruction; each matching case; a `file_write` to the list is refused; the
   §2.3b guard (switch the code filter off and the first test fails).
8. **[S] The list is changed only from the computer, and stays small.** Adding (through the `never` decision) and
   removing entries get 403 from a phone session and nothing changes; an entry longer than 500 characters or a
   201st entry is refused with a plain message; the list's entries are shown masked like the suggestion card.
   Tests: each route with a phone session and with a computer session; the limits; a secret-shaped entry.
9. **[S] The export is content-free.** With records holding secret-shaped argument names, a tool name that isn't
   Atlas's, a reason holding a path and a value starting with `=`: the file holds no argument name or shape, no path,
   no id, "an unknown tool" for the made-up name, and no cell a spreadsheet would run. The export appears in the
   activity log. Tests: those records written through `audit.write`, the file parsed back; the §2.3b guard (export
   the record as it is and the test fails).
10. **[S] The export is computer only.** A phone session gets 403 and no file. Tests: both doors through the ASGI
    app; the door's refusal is a named list of computer-only reads next to `_PHONE_FORBIDDEN_PREFIXES` (a test
    that fails if the route is removed from it), not a check inside the route alone.
11. **The kind filter is exact.** `kind=` takes only the listed kinds (anything else is 400 with a plain message),
    each kind returns only records whose tool is in that group, and paging with `before` still works with it. Tests:
    each kind against a mixed log; an unknown kind; paging.
12. **[S] The job's name can't be supplied by the model.** A job approval records the name of the job that is
    running, from the scheduler; a tool call whose arguments include `job`, `job_name` or a name in its text doesn't
    change it; two jobs running one after the other each get their own name. The job's line shows "Waiting for you"
    while its approval is pending and not after it's decided or expired. Tests: a scripted model passing
    `job: "Payroll"`; two jobs in turn; the jobs route before and after deciding; the §2.3b guard (take the name from
    the arguments and the test fails).
13. **[S] "Allow reading only" only ever lowers.** `allow_read` on a `browser_site` card asking for `act` grants
    `read`, and an act-level action on that site still asks for a new grant; on a card asking for `read`, on any
    other card, or from a phone, it's refused (400, or 403 from a phone) and nothing is granted; the model is told
    "allowed for reading only"; the activity log records the decision. Tests: each case through the ASGI app and the
    agent loop with a scripted model; the §2.3b guard (pass the asked level through and the test fails).
14. **Plain English in everything a user sees, values verbatim.** Every new label, message, column heading and
    error in the cockpit and the CSV header is plain English with no internal names; data (paths, tool values, file
    names) is shown exactly. Tests: a scan of the new screens' text for `_`-joined words outside code and values;
    the CSV header row.

## Sections (one commit each, with tests)
1. **The settings feed:** `shell_sandbox.status()`, a new module that describes the policy in plain groups
   (`atlas/policy_view.py` or similar), `workspace`, `sandbox` and the groups in `/api/policy`, `warn_at` in the
   lifecycle payload. `docs/web/API.md` updated. (Rules 1, 2, 3, 5.)
2. **Settings and Home on screen:** the rework of `SettingsBody` (plain opening, cards, groups with "Show all",
   `~/` paths, Technical details), the one-column layout and the sidebar at iPad width, the workspace on Home, the
   warning level. Built assets committed as today. Screenshots at 375, 768, 1024 and desktop, before and after.
   (Rules 3, 4, 5, 14.)
3. **Plain approval questions:** wording for every tool that can ask, in one place, and the registry-wide test.
   `KNOWN_LIMITS.md`'s "Generic approval cards" line removed. (Rules 6, 14.)
4. **Activity:** the `kind=` filter on the server and the page, and the export in its own module
   (`atlas/audit_export.py`), the route, the button, and the phone refusal. (Rules 9, 10, 11, 14.)
5. **Never suggest this:** a small module for the list (`atlas/memory_never.py`), the code filter in
   `memory_maintenance`, the `never` decision, the list and Remove on the Memory screen, the phone refusals.
   (Rules 7, 8, 14.)
6. **Jobs:** the job's name threaded from the scheduler into its approvals, the card's wording, `waiting` on the
   jobs route and "Waiting for you" on the job's line. (Rule 12.)
7. **Websites:** the `allow_read` decision through the broker and the agent loop, and the button on the card.
   (Rule 13.)
8. **Docs:** `docs/KNOWN_LIMITS.md` (below), `LEFTOVERS.md`'s lines, the cockpit backlog file (each item built here
   marked built), the user guide's Settings, Activity and Memory parts.

## Built to be maintained
- One job per module: the policy description, the export and the never-suggest list are each their own small
  module (under about 300 lines); `web.py` (860 lines today) and `web_reads.py` only gain thin routes. On the page,
  the Settings rework goes into its own file (`web/src/Settings.tsx`), out of `ReadScreens.tsx`.
- A small, stated interface: each new module names what it offers at the top; each public function's docstring
  says what it does, what it refuses and what it must never do (for example "never writes an argument name",
  "never removes a line already in MEMORY.md", "never raises a level").
- One seam for every outside effect: the platform check behind the sandbox status, the clock in the export's file
  name and the scheduler's job name are injected; no test changes global state (§2.5).
- Its own tests, in files named after each module (`tests/test_policy_view.py`, `tests/test_audit_export.py`,
  `tests/test_memory_never.py`, …), with the security guards marked.
- A short README where a module is new to its folder, or a section in the existing one: what it's for, how to run
  its tests, the rules it keeps, its known limits, where it's used.
- No reaching into another module's private names: the new feed code doesn't import `_protected_paths` or
  `_known_secret_names`; if it needs them, they become public with a docstring. Plain names, plain-English messages.

## Tests that must exist
- For every rule: a failing-first test, run against the base commit and shown failing in the builder's report.
- Security guards shown to fail with the guard switched off (§2.3b): the sandbox line (rule 2), the approval values
  (rule 6), the never-suggest filter (rule 7), the export's fields (rule 9), the job's name (rule 12), the lower
  level (rule 13).
- A whole-path test (§1.13): a scripted job asks for a confirm-level tool → its card names the job and the job's
  line says Waiting for you → allow → the activity log has it → filter by its kind finds it → the export holds it
  without its arguments; and a scripted memory suggestion with a never-listed line → the line is gone from the card.
- Browser tests at 375, 768 and 1024 px for Settings (rule 4), and at 375 px for the new card buttons ("Allow
  reading only", "Never suggest this") and the export button's absence from a phone.
- Cross-platform (§3.4): the sandbox status cases run on every OS through the seam; the CSV opens the same with
  Windows line endings. No test depends on wall-clock speed (§3.6). Adversarial input (§2.4): a 10 000-entry activity
  log exports and filters in under a second on this Mac; a 1 MB never-suggest entry is refused quickly.
- No test reads the real home folder, keyring, settings or state folder (§1.6).

## Not in this phase
- Editing settings or scheduled jobs from the cockpit (their own phase, with approvals and the audit log).
- Search across conversations, attaching files, task working time, "always allow for this folder", guidance while
  Atlas works, highlighting exact suspicious words.
- Voice (phase 8). Custom providers (phase 7).
- Raising a website's level from the card, or any choice that grants more than Atlas asked for.
- Exporting conversations, memory or anything with content.

## Run notes
- **The team:** the builder builds and then runs its own review round (step 2a); the reviewer and a second
  reviewer (a third model family) review read-only; the lead verifies, runs the gate and demos. Model names stay out
  of commits and committed docs (§5).
- **Never install anything on this Mac.** No new dependency is expected; any new one needs the owner's yes first.
- **Isolation, always (§1.6):** a temp HOME and XDG folders under the clone's `.build/` folder, a null keyring, a
  scripted model. Never a real model API, Telegram bot, push service or token. Never read `~/.config/atlas`,
  `~/.local/state/atlas`, `~/.ssh` or any keychain.
- **Where to write:** only inside your full clone on the external drive (§1.18), under
  `/Volumes/External_SSD/atlas-work/`. Commit each section there on branch `build/p6-cockpit-items`. No push,
  nothing on `main`.
- **Headless runs (§1.17):** input closed, trust flags passed; the lead reads the first lines a minute in.
- **Tests:** `.venv/bin/python -m pytest -q -p no:cacheprovider <files>`; the full suite once at the end; the
  frontend's `npm test` and build. The lead runs the full local gate (`scripts/local_ci.sh`).
- **Self-review before handing over:** reread the brief rule by rule against the diff; list each rule with the test
  that covers it and whether it failed first; check the routes table against the code.
- **The builder's review round (step 2a):** a separate run with the plan's checklist and the maintenance rules,
  plus, for this phase: every value a new card or screen shows, checked verbatim against what the server sent;
  every route the phone door reaches that this phase touched, with who may call it; what the never-suggest list
  and the export do with a damaged or huge file; that `status()` and `sandboxed()` still agree after the change.
- **The real check (§2.8):** before asking to merge, the owner opens Settings, Activity, Memory, Scheduled jobs and
  a website approval card on their iPad (phone access is on), and the lead does the same at iPad and phone size in
  a throwaway cockpit. What the owner says goes in the report and, if it's a change, into a fix round.
- **Report:** each section's commit, the exact test commands and their summary lines, screenshots before and after,
  what couldn't be run and why. The lead re-runs everything.
- **Commit messages** describe the change in plain English and name roles, not products or models (§5).
- **Reviews:** the reviewer and the second reviewer, each given the brief, the commit range, the routes table and
  what the lead verified. The harness's cockpit suite gains cases: the export from outside the app (content, phone
  refusal), `allow_read` on every kind of card, and a phone trying `never`.
- **Time cap:** five hours. **Fallbacks:** if the builder stops, the lead finishes from its commits (a cheaper
  coding agent may help in a throwaway clone); if a reviewer's quota runs out, the third family covers (§1.23).

## Known limits to add
- A sandbox that fails to start (Atlas running inside another sandbox) shows only when a program runs; Settings
  can't know in advance.
- "Never suggest this" matches whole lines exactly; a reworded line can be suggested again.
- The activity export holds what kind of action happened and how it was decided, never what was in it, so it can't
  be used to see what a command or a file change was.
- A job's approval names the job; Telegram and background tasks' approvals don't name a job (they aren't jobs).
- Remove: "Generic approval cards show the raw request".
