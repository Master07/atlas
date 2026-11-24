Review only. Do NOT edit, create or commit files, and don't switch branches. No push, no network.

You reviewed Phase 2a and found F1–F15. Muse has fixed them in 17 commits on top of c357f91, in
`.muse/worktrees/20261124-acae`:

    git -C .muse/worktrees/20261124-acae log --oneline c357f91..HEAD
    git -C .muse/worktrees/20261124-acae diff c357f91..HEAD

Read the fix brief first: docs/handoff/P2A_FIX_PROMPT.md. Muse reports 888 passed natively, and under
ATLAS_PLATFORM=win32 / linux the same 25 / 13 failures as base 39696eb. Spot-check one override run.

Muse's deviations from the brief, which you need to judge:
- F1: the CLI has no "always allow" option, so nothing was hidden there.
- F2: the trusted set is only fs_write/mkdir/move/delete plus skill_use/propose/forget. The "looks like a
  reader" test matches underscore-delimited segments, so `skill_forget` passes.
- F6: a nested skill that stops now returns text starting with `ERROR`.
- F11: the output cap is counted in characters, the validation cap in bytes.

Use ONE probe script, the worktree `src` first on sys.path, a real `AgentLoop` with a scripted fake client,
and temp HOME/XDG_*. Never touch the real config/state/workspace or ~/.ssh.

## Check
1. **Each F1–F15:** rerun your original repro and record before → after. Then try one variant per item that
   goes around the fix. For example:
   - F1: the web cockpit's or Telegram's "always" path; a job approval approved with "always".
   - F2: a tool registered after import; an alias; a tool on the trusted list whose result embeds
     third-party text (does fs_move's or fs_delete's result echo a path or name an attacker chose?);
     skill_use returning a step output.
   - F3: a symlink created between the check and the write (TOCTOU); a symlinked `workspace/skills` root; a
     hard link; Windows junction handling under the override.
   - F4: unicode or zero-width lookalikes of the tool names.
   - F5: other PowerShell metacharacters that can close a single-quoted string.
   - F6: depth-3 chains; an exception type that is still escaping.
   - F7: an empty file, valid JSON of the wrong type (a list, or a string as a value), and a quarantine name
     collision.
   - F9: unicode and emoji at the chunk boundaries, and the order the chunks arrive in.
   - F10: unicode line separators (U+2028/U+2029, U+0085).
   - F11: multibyte text at the cap.
   - F13: the protected paths under the win32 override.
   - F14: duplicate keys in nested maps (inputs, steps args).
2. **Regressions:**
   - Does the fail-closed taint rule now make normal teaching annoying? Walk through "list my files, then
     learn this: …" and "check git log, then save that as a skill called standup" and say whether they ask
     or deny, and whether that's the right UX.
   - P1 protections and the earlier OK items from your first review still hold.
3. **Code quality** of the fixes: duplication, dead code, tests that assert too little (spot-check five new
   ones).

## Output
- A table: F item, status (fixed / partial / not fixed), evidence, and what the bypass attempt showed.
- New findings: severity, file:line, repro, suggested fix.
- A verdict: merge into `feat/p2-skills` as-is, or the list of fixes still needed.
