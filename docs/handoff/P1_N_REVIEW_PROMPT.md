Review-only task. Do NOT edit, create, or commit files, and do not switch branches. No push, no network.

Repo: Atlas (Python, uv). Muse fixed review findings N1–N9 on branch
`muse/session-01a20a8f-fe16-7a43-ac67-aa950bb617d4` (6 commits on top of 6b40ac6). Its checkout is at
`.muse/worktrees/20261124-bcc2`. Review it with:

    git log --oneline 6b40ac6..muse/session-01a20a8f-fe16-7a43-ac67-aa950bb617d4
    git diff 6b40ac6..muse/session-01a20a8f-fe16-7a43-ac67-aa950bb617d4

The findings and their repros are in docs/reviews/P1_REVIEW.md ("Re-review of fixes" section, N1–N9).
The brief Muse followed is docs/handoff/P1_N_FIX_PROMPT.md.

Run the tests in Muse's checkout:

    cd .muse/worktrees/20261124-bcc2 && ../../../.venv/bin/python -m pytest -q -m "not browser" -p no:cacheprovider

Probe `atlas.safety.policy.decide` from Muse's code by putting `.muse/worktrees/20261124-bcc2/src` first on
sys.path (set ATLAS_PLATFORM=win32 for Windows rules). Batch probes into one script.

Check:
1. Each of N1–N9: fixed / partial / not fixed, with the repro output.
2. False denies on normal use (real macOS paths): `git status`, `ls -la`, `python3 x.py`, `rm -f file`,
   `echo -e hi`, `powershell -NoProfile -File a.ps1`, `powershell -ExecutionPolicy RemoteSigned`,
   `Start-Process notepad`, `reg query HKCU\x` (win32 rules).
3. Over-broad prefix regexes: does `-e`/`-ex`/`-v` now match flags that aren't EncodedCommand /
   ExecutionPolicy / Verb on other programs (e.g. `echo -e`, `grep -e`, `git -v`)?
4. Claude's concerns to confirm or refute:
   a. N9 usability: with `include_cwd = false` and allow_roots = [workspace] (the documented config),
      launching `atlas chat` from any other folder makes EVERY shell_run without `cwd` deny. Should
      shell_run default its cwd to the workspace instead of the process cwd?
   b. The cwd gate uses host `Path.is_absolute()` and `Settings.allowed_roots()` uses host `_expand`, so
      Windows cwd/roots can't be tested via ATLAS_PLATFORM=win32 on macOS (C:\... looks relative). Not a
      runtime bug on real Windows, but leaves the cwd gate untested for Windows.
   c. N7: `backup~1.txt` still fails closed because it matches the requested 8.3 regex. Acceptable?
5. Test quality: do the new tests pin behaviour with exact repros + controls?

Output: table (ID, status, evidence), table of new findings (severity, file:line, repro, fix), and a
verdict: merge Muse's branch into design/v2-crossplatform-skills-cockpit as-is, or with which fixes first.
