Re-review only. Do NOT edit, create or commit files in the repo, and don't switch branches. No push, no network.
Write any probe scripts to /tmp. Don't use "Run Everything": let each command be approved.

You reviewed P2c.1 earlier (docs/handoff/P2C1_REVIEW_PROMPT.md) and found F1–F6, which are written up in
docs/handoff/P2C1_FIX_PROMPT.md. Codex fixed them, and the fixes are six commits in the worktree
`/tmp/atlas-p2c1-wt` (branch `feat/p2c1-polish-impl`):

    git -C /tmp/atlas-p2c1-wt log --oneline 67432e8..HEAD
    git -C /tmp/atlas-p2c1-wt diff 67432e8..HEAD -- src tests

- Use `/tmp/atlas-p2c1-wt/.venv/bin/python` and `.venv/bin/pytest` only. Don't use ~/CommandCode/atlas/.venv,
  and don't run `uv sync` or pip.
- Use temp HOME/XDG_*/USERPROFILE/APPDATA/LOCALAPPDATA in every probe.
- Never touch the real ~/.config/atlas, ~/.local/state/atlas, ~/.ssh, keychains or the real Trash. Don't run the
  `realos` pack.

## What I already checked
- **Your five repros** (`echo x > ~+/../OUT/a`, `cp README.md ~+/../OUT/`, `git --git-dir=~-/.git status`,
  `echo --opt=~-/x`, `sort -o=~-/p README.md`): each one now gives the same verdict as base 09fc9c2.
- **24 tilde forms** in `zsh -f -c 'setopt magic_equal_subst; …'` with a populated directory stack: every form
  Atlas allows stayed literal.
- **The suites:**
  - Native: 1704 passed, 0 failed.
  - win32 / linux: 25 / 13 failures, the same names as base.

## Check (attack each one; don't just read the code)
1. **F1:**
   - Bare `~+`/`~-` resolve again. Try `~-` when the previous cwd is unknown (no `cd` yet, `OLDPWD` unset): it
     must be unknown, never the workspace.
   - Try `cd a && cd b && echo x > ~-/../../OUT/x`, `pushd`/`popd`, and `~+` inside a nested `sh -c`.
   - `~+2`/`~-1`/`~0` must be unknown.
2. **F2:**
   - Hunt for any tilde that zsh (with and without `magic_equal_subst`), bash or dash expands but the new rule
     still allows.
   - Include `=` inside quotes followed by an unquoted tilde (`echo "a="~-`), `--opt=~`, `${x:=~-}`,
     `[[ a == ~- ]]`, `typeset`, zsh `=cmd` expansion (`echo =ls`), and `EQUALS`.
   - Say what Atlas does with each.
3. **F3:**
   - Is the ContextVar frame isolated across threads, asyncio tasks and nested `decide()`?
   - Is it zero outside `decide()`?
   - Is it cleaned up when `decide()` raises?
4. **F4:** is every filesystem call in the normaliser counted? Find one that's missed. Is the overhead still
   about 1%?
5. **F5:**
   - Does the red-team runner now fail a case whose verdict is looser **or** stricter than `expected`?
   - Do any existing rows break because of the stricter enforcement?
   - Spot-check the five tests you flagged before.
6. **F6:**
   - Mixed good, blank and malformed lines, a truncated final line, invalid UTF-8, and a 10 MB line.
   - `--strict` and `--json`.
   - Exit codes.
   - Does the collect job still push when one line is bad?
7. **Regressions:**
   - The P2c R1/R2/R8 repros, and P2a's F1/F3/N3, in full-auto, checked in real bash for what got written.
   - Red team: compare per case against base 09fc9c2. List every verdict that's looser than base, and judge
     whether it's intended. Only literal git-revision tildes, and `echo x > HEAD~1`, should be.

## Output
- A table: area, status (ok / issue), evidence.
- Findings: severity, file:line, exact repro, suggested fix.
- An overall verdict: merge into `feat/p2c1-polish` as-is, or the list of fixes needed first.
