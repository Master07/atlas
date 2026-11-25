Review only. Do NOT edit, create or commit files, and don't switch branches. No push, no network.

Repo: Atlas (Python). Muse implemented Phase 2a (skills runtime and teaching) on its worktree branch: 8 commits
on top of `feat/p2-skills` (39696eb). The checkout is at `.muse/worktrees/20261124-acae`.

    git -C .muse/worktrees/20261124-acae log --oneline feat/p2-skills..HEAD
    git -C .muse/worktrees/20261124-acae diff feat/p2-skills..HEAD

The brief Muse followed is docs/handoff/P2A_SKILLS_PROMPT.md. Read it first. Its "Decisions already made"
are settled, so don't reopen them.

Tests: `cd .muse/worktrees/20261124-acae && ../../../.venv/bin/python -m pytest -q -m "not browser" -p no:cacheprovider`.
Muse reports 792 passed natively. Under ATLAS_PLATFORM=win32 it reports 25 failures and under linux 13, and
says they are identical on base 39696eb. Spot-check that claim with one command per override; don't rerun the
whole matrix twice.

For the probes, put `.muse/worktrees/20261124-acae/src` first on sys.path and drive a real `AgentLoop` with a
scripted fake client. Batch everything into ONE script. Use tmp_path-style temp dirs and monkeypatched
HOME/XDG_*; never touch the real config/state/workspace or ~/.ssh.

## Check (attack each one; don't just read the code)
1. **Gate bypass.**
   - Is there any path where a tool runs without `decide()`? Look at skill steps, triggers, `atlas skills
     test`, `atlas teach`, the web cockpit and the scheduler.
   - Does a step's confirm-risk tool still ask, and does the R1 cwd default still apply to steps?
2. **Narrowing.**
   - Can the model reach a hidden tool by name or alias (e.g. the peekaboo_* aliases), through a nested
     `skill_use` of a second skill with wider `allowed_tools`, or through a tool error path?
   - Is narrowing reset if `run()` raises mid-turn?
3. **Provenance gate.** Try to get `skill_propose` to *ask* (not deny) after untrusted content when the user's
   message has no teaching word:
   - untrusted tools that are missing from `UNTRUSTED_CONTENT_TOOLS`: shell_run running `curl`, fs_search
     snippets, the macOS tools that read mail/notes/calendar, telegram input, `skill_use` results containing
     body text;
   - the teaching word only in an earlier message;
   - a word like "skillful" or "saved";
   - a skill whose body tells the model to call skill_propose.

   Decide which of these are real holes and which are acceptable, and give your reasoning.
4. **Unattended.**
   - Can a job, Telegram or the web cockpit create or forget a skill without a human approving the full
     preview?
   - Is the preview really untruncated on every surface, including the job-approval JSON and the web JS?
5. **Store.**
   - Path traversal through name, version or rollback.
   - A symlink at `skills/<name>` or `.history/` that points outside the workspace.
   - Concurrent saves.
   - A crash mid-save leaving a half-written file.
   - A malformed file at startup.
   - An enabled-state file that's corrupt or missing.
6. **Templating and shell quoting.**
   - Injection through inputs, `save_as` outputs, or step args other than `command` (e.g. `cwd`, `path`).
   - The PowerShell quoting under ATLAS_PLATFORM=win32 with `'`, `` ` ``, `$()` and a unicode quote
     (U+2019).
   - Is a `{{x}}` inside a substituted value re-expanded?
7. **Validation.**
   - Can `allowed_tools`, `steps` or `triggers` smuggle `skill_propose` or `skill_forget` in? Try case and
     whitespace variants, and YAML tricks (anchors, `!!python/` tags, duplicate keys).
   - Is a huge SKILL.md (1 MB) rejected or capped?
8. **UX of teaching.**
   - Do `atlas teach` and a chat "learn this: …" produce a sensible SKILL.md with the fake client?
   - Is the y/n/edit flow correct when the edit introduces a validation error?
9. **Regressions.**
   - Do the P1 protections still hold? `fs_write` and `shell_run` must deny under `skills/`, `.history/`,
     MEMORY.md and the other protected files.
   - Prompt size: what does the Skills section add for 50 skills?
10. **Code quality.** Dead code, duplicated logic, and tests that assert too little (spot-check five tests).

## Output
- A table: item, status (ok / issue), evidence.
- A table of new findings: severity, file:line, repro, suggested fix.
- A verdict: merge into `feat/p2-skills` as-is, or the list of fixes needed first.
