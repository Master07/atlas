Review-only task. Do NOT edit, create, or commit files, and do not switch branches. No push, no network.

Repo: Atlas (Python, uv). Muse fixed follow-ups R1 and R2 and the CI failures on PR #1, on branch
`muse/session-01a20c05-fc5d-79b2-b93a-352e3371c6cc`: 5 commits on top of 34aab87. The checkout is at
`.muse/worktrees/20261124-ac6c`. Review it with:

    git log --oneline 34aab87..muse/session-01a20c05-fc5d-79b2-b93a-352e3371c6cc
    git diff 34aab87..muse/session-01a20c05-fc5d-79b2-b93a-352e3371c6cc

Briefs Muse followed: docs/handoff/P1_R1R2_FIX_PROMPT.md and docs/handoff/P1_CI_FIX_PROMPT.md.
Findings: docs/reviews/P1_REVIEW.md, section "Final", R1–R5.

Run the tests in Muse's checkout:

    cd .muse/worktrees/20261124-ac6c && ../../../.venv/bin/python -m pytest -q -m "not browser" -p no:cacheprovider

Muse reported 554 passed and 1 skipped. Probe `atlas.safety.policy.decide` from Muse's code by putting
`.muse/worktrees/20261124-ac6c/src` first on sys.path (set ATLAS_PLATFORM=win32 for Windows rules). Batch all
probes into ONE script.

Check:
1. R1 (f6f724a). `Agent._execute` fills `cwd` from `self.settings.workspace` for shell_run before `decide()`,
   on a copy of the args.
   - Do the gate, the Confirmation/question, the audit log and execution all see the same cwd?
   - Is there any other path that calls tools without going through `_execute` and now loses the workspace
     default? Look at the scheduler, web, telegram, skills and any direct `shell_run(...)` calls.
   - Is the direct-call fallback (process cwd) safe, given that a direct call bypasses the gate anyway?
2. R2 (6f26a3f + 02c2cca).
   - `powershell -c Get-Date; grep -ex Bypass f` → ask.
   - Quoted separators must NOT reopen a bypass. These must deny:
     - `powershell -c "a;b" -EncodedCommand x`
     - `pwsh -c 'a&b' -ex Bypass`
     - `powershell -c "x|y" -Verb RunAs`
   - Try to break the quote-aware gap yourself:
     - unbalanced quotes: `powershell -c "a;b -enc x`
     - escaped quotes: `` `" `` and `\"`
     - nested quotes: `"it's;x"`
     - an empty string `""`
     - `&&` / `||` / a newline inside quotes
     - catastrophic backtracking: time the decide() call on a 5,000-char command with many quotes and
       separators. It must stay under 100 ms.
   - Every existing deny in tests/test_windows_danger.py must still deny.
3. Windows lock (ff84a03).
   - Is the msvcrt branch correct? Check `LK_LOCK` retry semantics (it raises after about 10 s; is that
     handled with a loop?), the seek(0) before lock and unlock, and unlock in `finally`.
   - Is there a deadlock or a lock leak if the body raises?
   - Do the fake-msvcrt tests actually exercise the branch?
   - Does the AST test really ban module-level `fcntl`/`msvcrt`/`pwd`/`termios` imports in src/?
4. Config and Linux (6d923f6).
   - The legacy and primary dirs and the deny pack now follow `effective_platform()`. Does native behaviour
     on real macOS, Linux and Windows stay identical to before, so existing installs aren't moved? Pay
     particular attention to Windows LOCALAPPDATA vs APPDATA, which the design doc disagrees with.
   - Are any assertions weakened, or tests skipped instead of fixed?
5. Normal use must not produce false denies on real macOS paths:
   - `git status`, `ls -la`, `python3 x.py`, `rm -f file`, `echo -e hi`
   - win32 rules: `powershell -NoProfile -File a.ps1`, `powershell -ExecutionPolicy RemoteSigned`,
     `Start-Process notepad`
6. Muse says 13 linux-override and 27 win32-override failures exist on base as well. Spot-check that claim
   on 34aab87 with ONE command per override. Don't run every test.

Output:
- A table: item, status (ok / issue), evidence.
- A table of new findings: severity, file:line, repro, fix.
- A verdict: merge Muse's branch into design/v2-crossplatform-skills-cockpit as-is, or list which fixes it
  needs first.
