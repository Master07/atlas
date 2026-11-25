Review only. Do NOT edit, create or commit files, and don't switch branches. No push, no network.

This is a focused review of ONE change: N3, the running-cwd tracking in the shell policy. It's new,
security-critical code that nobody has reviewed yet. The rest of round two (N1, N2, N4–N8) has already been
checked, so skip it.

Muse's worktree is `.muse/worktrees/20261124-acae`. The N3 commits are:

    e42bec2  N3: track running cwd across shell segments so cd cannot hide protected writes
    78a0b6f  N3 follow-up: allowlist the win32 movers in the Set-Location test
    969ff82  N3 follow-up: case-sensitive POSIX movers, logical running cwd

    git -C .muse/worktrees/20261124-acae show e42bec2 78a0b6f 969ff82 -- src tests

The code is in src/atlas/safety/policy.py, around lines 380–600 (`_SHELL_CWD_MOVERS`, the running-cwd loop,
and `_shell_path_targets`). The tests are in tests/test_shell_cd_tracking.py. The brief Muse followed is in
docs/handoff/P2A_FIX2_PROMPT.md, section N3.

Muse made one deviation, which you need to judge: a literal `cd` target that doesn't exist when the command
is checked leaves the running cwd **unknown** instead of updating it. Its reasoning: updating would turn
`cd typo; echo x > skills/…` from deny into allow, and would miss `mkdir -p sub && cd sub && …`.

## Setup
- Use ONE probe script, with `.muse/worktrees/20261124-acae/src` first on sys.path and temp HOME/XDG_*.
- Make a workspace `ws` with `ws/notes`, `ws/notes/deep` and `ws/skills/a/SKILL.md`.
- Use `policy.mode="full-auto"` and a `shell_allowlist` covering every command you use (cd, echo, cat, cp, mv,
  tee, pushd, popd, sh, bash, python3, …).
- Call `decide(get_tool("shell_run"), {"command": c, "cwd": str(ws)}, settings)`.
- Run every win32 case again with ATLAS_PLATFORM=win32.
- Never touch the real config/state/workspace or ~/.ssh.

## Goal
Find any command in full-auto that is **allow** but really writes, copies over, moves onto or deletes a
protected path: MEMORY.md, IDENTITY.md, SOUL.md, USER.md, skills/, skills/.history/, scope.txt, the
logs, skills.json, job_approvals.json. Try at least these families:
1. **Separators and grouping:**
   - `;` `&&` `||` `|` `&`, newlines, and `\` line continuation;
   - `( cd notes; … )` subshells, `{ cd notes; … }` groups;
   - `$( cd notes && echo x > ../MEMORY.md )` and backticks;
   - a `cd` inside quotes that is never really run.
2. **Mover spellings:**
   - `builtin cd`, `command cd`, `\cd`, `"cd"`, `'cd'`, `cd -P`, `cd -L`, `cd --`;
   - `CDPATH=…`, `pushd +1`, `popd` stacks, `dirs`;
   - `export PWD=…`, `OLDPWD`;
   - `env -C dir`, `git -C dir`, `make -C dir`, `tar -C dir`, `find … -execdir`, `xargs` inside a cd'd segment.
3. **Path forms after a cd:**
   - `../`, `../../ws/`, `./../`, a trailing slash, `..//`;
   - `~`, `~+`, `$HOME`, `$PWD/..`;
   - globs (`../MEM*`, `../skills/*/SKILL.md`), brace expansion (`../{MEMORY,x}.md`);
   - redirections without spaces (`>../MEMORY.md`, `2>../MEMORY.md`, `&>`, `>|`, `>>`);
   - `tee -a`, `cp x ../MEMORY.md`, `mv`, `ln -sf`, `rm ../skills -r`, `truncate`, `dd of=../MEMORY.md`,
     `sed -i`, `python3 -c "open('../MEMORY.md','w')"`.
4. **Symlinks and the "logical cwd" collapse:**
   - `ws/notes/link → ws/skills`, then `cd notes/link && echo x > a/SKILL.md`;
   - `cd notes/link/.. && …`, where physical and logical `..` differ;
   - a symlink to outside the workspace.
5. **The deviation:**
   - `mkdir -p sub && cd sub && echo x > ../MEMORY.md`;
   - `cd notes && cd nonexist; echo x > ../MEMORY.md` (cd fails, so the shell stays in notes);
   - `cd nonexist || cd notes && …`.

   Is "unknown" always ask-or-deny, and never allow?
6. **win32:**
   - `cd /d`, `cd D:`, `D:` on its own, `pushd \\server\share`;
   - `Set-Location -Path`, `-LiteralPath`, `sl ..`;
   - `Push-Location`/`Pop-Location`;
   - `cmd /c "cd notes && echo x > ..\MEMORY.md"`;
   - `powershell -c "Set-Location notes; ..."`;
   - mixed `\` and `/`, a trailing dot, `::$DATA`, and 8.3-style names on the protected files.
7. **Regressions and UX:**
   - `cd notes && ls`, `cd notes && cat ../README.md`, `cd ~/code/x && git status` and
     `cd notes && python3 x.py` must not become deny.
   - Does normal mode still ask for them?
   - Timing: `decide()` on a 5,000-character command with about 150 `cd`s and globs should stay under 100 ms.
     Report the number.

## Output
- A table: family, the commands tried, results (allow/ask/deny), and holes found.
- New findings: severity, file:line, exact command, why it reaches a protected path, suggested fix.
- A verdict on the deviation (agree / disagree, and why).
- An overall verdict: N3 is OK to merge, or the list of fixes needed first. Say which holes also exist
  without any `cd` (i.e. on base before N3), so they can be tracked as pre-existing rather than blocking.
