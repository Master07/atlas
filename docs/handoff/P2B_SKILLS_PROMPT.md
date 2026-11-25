Implement Phase 2b of Atlas: teaching by demonstration, jobs that run a skill, Telegram and voice triggers, and
the R6 memory hardening. Then verify it yourself.

You are Muse, in a new worktree based on `feat/p2b-skills`. That branch is `main` after Phase 2a was merged
(PR #3), plus this brief. Commit there. Do not push. No network.

Read first:
- docs/DESIGN_V2.md §2.1 (level 2), §2.3 (triggers and scheduling), §2.4 step 4, §2.6 and §2.7.
- docs/handoff/P2A_SKILLS_PROMPT.md and P2A_FIX_PROMPT.md: their decisions still stand, and P2a's code is the
  base. That covers SkillStore as the only writer, skill_propose always asking, the provenance gate,
  narrowing, and `run_triggered_skill`.

Use one commit per section below, each with its tests, and each ending with a blank line and
"Co-Authored-By: Muse". Write the failing tests first for every security rule.

## Decisions already made (don't reopen)
- **Recording only turns a session into a *proposal*.** Everything goes through `skill_propose` and its full
  SKILL.md preview. Nothing is saved without the human approving that preview. All the P2a rules apply
  unchanged: always ask, never session-grantable, denied when unattended, and the provenance gate.
- **Only tool *calls* are recorded, never tool *results*.** A recorded step runs through `decide()` again every
  time, exactly like a hand-written step.
- **Voice is the existing `interfaces/voice.py` loop.** No new audio stack (that's P4).
- **The web cockpit gets triggers in P3, not here.**

## 1. Demonstration: `skills/record.py` and `atlas skills record`
Add `build_from_session(messages, name, description, registry) -> Skill`. It builds a level-2 skill from a
session's message list.

**Steps.** Take every assistant tool call, in order, whose matching tool result:
- doesn't start with `ERROR`;
- isn't a denial (reuse P2a's `_classify`, or the same rule);
- isn't from `skill_use`, `skill_propose` or `skill_forget`;
- isn't from a tool missing from the registry.

Each one becomes `{tool, args}`. Drop the steps of an earlier failed attempt that a later call repeated.
Simplest rule: keep a call only if its result was ok.

**`allowed_tools`.** Exactly the set of tools in the steps.

**Parametrising.** Find the literal values the user typed:
- user-message tokens of 3 or more characters, split on whitespace with surrounding punctuation stripped;
- plus whole quoted strings.

For each string arg value (recurse into nested dicts and lists) that **equals** such a literal, or **contains**
it as a whole path segment or word:
- replace the literal with `{{<input>}}`;
- the input is named after the arg key (`path`, `query`, `command` → `path`, `path_2`, …), lowercase
  `[a-z0-9_]`;
- the type is `string`, with the literal as its `default`;
- the same literal everywhere maps to the same input.

Never parametrise:
- tool names;
- the keys of `args`;
- values shorter than 3 characters;
- literals that appear only in tool results.

**The body.** A short instruction written by the model, or by the user with `--description`: what the skill
does and how to present the result. If there's no model, use a template:
`Run the recorded steps, then summarise the result for the user.`

**Validation.** Run the result through the existing P2a validation (64 KB cap, forbidden tools, Cc/Cf
characters, …). If validation fails, report why, and save nothing.

**CLI.**
- `atlas skills record <name> [--session ID] [--description TEXT] [--last N]`.
- The default session is the most recent chat session in the SessionStore. `--last N` takes only the last N
  user turns.
- Show the full rendered SKILL.md, then ask y/n/edit, the same flow as `atlas teach` (including re-validating
  after an edit).
- On y, save through the same code path as an approved `skill_propose`, so history, version and the
  enabled-state rules all apply.
- An empty session, or no successful calls, means a clear message and exit 1.

**Chat.**
- `skill_propose` gains an optional `record: bool`, or add `skill_record(name, description)`. Pick one, give the
  reason, and keep it confirm-risk and always-ask, in `ALWAYS_ASK_TOOLS`.
- When recording, the loop fills steps, inputs and allowed_tools from the **current** session's messages before
  building the Confirmation, so the preview shows the real steps.
- "save that as a skill called invoice-filing" must reach an approval card.
- The provenance gate still applies. "save … skill" contains a teaching word, so the request asks, and
  untrusted output without a teaching word still denies.

**Tests:**
- A scripted session (fs_list → fs_read → shell_run) produces 3 steps with the right allowed_tools.
- A failed or denied call is skipped.
- skill_* calls are skipped.
- A typed path becomes `{{path}}` with a default.
- A literal seen only in a tool result is not parametrised.
- A value shorter than 3 characters is untouched.
- The same literal in two steps becomes one input.
- The recorded skill round-trips through parse/render.
- `atlas skills record` with y saves version 1 plus history; with n it saves nothing.
- Chat "save that as a skill called x" → ask, with the steps in the preview. In full-auto it still asks;
  unattended, it denies.
- Running the recorded skill through `skill_use` executes the steps through `decide()`. A confirm-risk step
  still asks.

## 2. Jobs that run a skill
- `JobConfig` gains `skill: str | None` and `inputs: dict[str, Any] = {}`. Make `instruction` optional.
  Exactly one of `instruction` / `skill` must be set; anything else is a config validation error with a clear
  message.
- In `scheduler.run_job`, a skill job runs `agent.run_triggered_skill(f"[job {name}]", skill, inputs)` with a
  fresh context, the same as now. Inputs are coerced with P2a's `coerce_inputs`.
- If the skill is missing, disabled, malformed or unavailable on this platform, log and deliver
  `[name] skill <x> unavailable: <reason>`. Don't fall back to the model.
- Unattended rules are unchanged: `interactive=False`. A confirm step goes to the job-approval queue when
  job_approvals is on, else it's declined. skill_propose and skill_forget are denied.
- Wherever jobs are listed (`atlas jobs …`, doctor, the web status JSON), show the skill and its inputs.
- **Tests:**
  - a config with both or neither fails validation;
  - a skill job runs its steps;
  - a disabled or missing skill → the error is logged and delivered, and the model is never called;
  - a confirm step in a job → it's queued (or declined), never run;
  - a step that calls skill_propose is impossible (P2a validation), and the scheduler agent denies it anyway.

## 3. Telegram and voice triggers
- **Telegram:** in `on_message`, after the allow-list check, an exact trigger match (P2a's
  `SkillStore.match_trigger`: case-insensitive, trimmed) runs the skill directly through the runner.
  - Add `AgentRunner.run_triggered(text, skill, …)` so the lock, the confirm wiring and the busy handling are
    the same as `run`.
  - A confirm-risk step uses the existing Telegram approval buttons.
  - Prefix the reply with `skill › <name>`.
- **Voice:** in `interfaces/voice.py`, after transcription and wake-word handling, an exact trigger match on the
  remaining text runs the skill the same way, and the reply is spoken as now.
- Only enabled skills that are available on this platform can be triggered. Anything else falls through to the
  normal model turn.
- **Tests:**
  - a fake Telegram update with a trigger phrase → `run_triggered` is called with that skill;
  - a non-matching phrase → the normal run;
  - a disabled skill's trigger → the normal run;
  - an unauthorized user → nothing runs;
  - voice: a transcribed "standup" runs the standup skill. Mock the transcription; no audio.

## 4. R6: memory hardening
`maintain-memory` must never write model output into MEMORY.md without a human approving the diff.
- **Validate the distilled text:**
  - it starts with the header;
  - it's at most 64 KB;
  - it has no NUL or Cc/Cf control characters except `\n` and `\t`;
  - it isn't empty.

  If it fails, save nothing and exit 1 with the reason.
- **Interactive** (`atlas maintain-memory`):
  - show a unified diff of the current MEMORY.md against the proposal;
  - ask y/n, default **no**;
  - `--yes` skips the question for scripted use, and is never the default;
  - `--dry-run` prints the diff and writes nothing;
  - an identical result prints "no changes".
- **Unattended** (`--unattended`, and any scheduler or heartbeat path that runs maintenance):
  - write `MEMORY.proposed.md` next to MEMORY.md;
  - raise a job approval whose preview is the full diff;
  - never touch MEMORY.md;
  - on approval (`atlas approvals approve <id>`, Telegram, or the web), apply the proposal **only if** its
    SHA-256 still matches the one recorded in the approval, and MEMORY.md hasn't changed since. Otherwise
    refuse and say why;
  - on deny, delete the proposal.
- Add `MEMORY.proposed.md` to the protected paths, so `fs_write`, `fs_move`, `fs_delete` and `shell_run` deny
  it. Otherwise the model could write a proposal and get it approved.
- Writes use the encoding and newline rules from the store (`encoding="utf-8"`, `newline=""`).
- **Tests:**
  - a bad header, an oversized text or control characters → nothing written;
  - interactive n → unchanged;
  - y → written;
  - the default is no;
  - `--dry-run` writes nothing;
  - unattended → the proposal plus an approval, with MEMORY.md unchanged;
  - approving applies it;
  - a tampered proposal, or a MEMORY.md changed since, is refused;
  - deny removes the proposal;
  - fs_write and shell_run on `MEMORY.proposed.md` → deny.

## 5. Docs
- Update DESIGN_V2 §2.4 step 4, §2.3 and §2.7 to match what you built, including your choice in §1.
- Update `atlas --help` and the command docstrings.
- Don't touch `docs/USER_GUIDE.md`. It's untracked and isn't yours.

## Self-verification (required before you finish)
1. Run the full suite natively: 0 failed. Then run it with `ATLAS_PLATFORM=win32` and `ATLAS_PLATFORM=linux`.
   There must be no new failures compared with base `feat/p2b-skills`; measure the base yourself first and
   report both.
2. Run ONE probe script with temp HOME/XDG_*/USERPROFILE/APPDATA/LOCALAPPDATA, a real `AgentLoop` and a scripted
   fake client:
   - **Record:** a 3-call session, then `build_from_session`; print the rendered SKILL.md. Run it with
     `skill_use` and show each step passing through `decide()`.
   - **Chat:** "save that as a skill called x" → the Confirmation preview contains the steps. Show it in normal
     mode, full-auto and unattended.
   - **Job:** a skill job with a disabled skill, then an enabled one.
   - **Telegram:** a trigger phrase, a non-trigger phrase, and an unauthorized user, all with fake updates.
   - **Memory:** interactive (n/y), unattended plus approve, a tampered proposal, and a write to
     MEMORY.proposed.md through fs_write and shell_run.
   - **Regression:** P2a's F1, F3 and N3 repros, plus 3 of the H repros. All must still deny or ask as before.
3. Self-review your diff for:
   - any new path where a tool runs without `decide()`;
   - a recorded value that could carry text from a tool result;
   - a save that skips the approval;
   - text I/O without an encoding;
   - module-level platform-only imports.

   Fix and repeat.

## Rules
- Never read or write the real ~/.config/atlas, ~/.local/state/atlas, %APPDATA%\atlas, %LOCALAPPDATA%\atlas,
  ~/.ssh or keychains.
- Touch only what these items need.

## Finish with
- each section → done / not done (reason)
- the tests added
- test counts for the native, win32 and linux runs, for base and branch
- the probe output
- any deviations, and why
