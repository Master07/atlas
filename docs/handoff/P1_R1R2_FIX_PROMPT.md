Fix follow-ups R1 and R2 for Atlas (Python, uv), then verify your own fixes. The findings are in
docs/reviews/P1_REVIEW.md, section "Final: N1–N9 + pre-merge fixes", table "Follow-ups". You are on your
own branch in a new worktree based on design/v2-crossplatform-skills-cockpit. Commit on that branch.
Do not push. No network.

For each item: first add a failing decide()-level (or AgentLoop-level for R1) regression test with the
exact repro, sibling variants, and benign controls. Then make the fix.

## R1 — gate and execution must use the same default cwd (Low–Med)
Today `safety/policy.py` (`_effective_cwd`) gates a missing `cwd` against the runner's
`settings.workspace`, but `tools/shell.py:45` executes with `load_settings().workspace`, which re-reads
config and `.env` from disk on every call. The two disagree whenever an AgentLoop is built with injected or
custom Settings.

Fix:
- In `AgentLoop._execute` (src/atlas/agent/loop.py, before the `decide()` call at ~line 89), when the tool is
  `shell_run` and `cwd` is missing or None, set `args["cwd"] = str(self.settings.workspace)`. The policy
  gate, the approval card/question, the audit log and execution then all see one value.
- Remove the `load_settings()` call and its import from tools/shell.py. If `cwd` is still None when the
  tool runs directly (outside the loop), run in the process cwd as before the pre-merge change, or raise. Pick
  one, keep it simple, and explain the choice in the commit message. Keep `_effective_cwd` in policy.py as
  defence in depth.
- Don't mutate a dict the caller still owns in a way that leaks. Copying args before filling in cwd is fine.

Tests (tests/test_shell_scanning.py or a new tests/test_loop_cwd.py):
- An AgentLoop with custom Settings whose workspace is tmp_path/"ws", a different workspace on disk via a
  monkeypatched config/HOME, and `shell_run` without cwd. The gate, the Confirmation args and the actual
  execution cwd (e.g. `pwd`, or a monkeypatched subprocess) all equal tmp_path/"ws".
- The confirmation question / Confirmation.args shows the filled-in cwd.
- An explicit cwd is unchanged and still denied outside the roots.
- Assert that tools/shell.py no longer calls load_settings (for example, monkeypatch it to raise).

## R2 — the ExecutionPolicy rule spans `;` / `&` (Low)
Repro (ATLAS_PLATFORM=win32): `powershell -c Get-Date; grep -ex Bypass f` → deny today. It must be ask,
because `-ex` belongs to grep after the `;`.
Fix: in src/atlas/platform/windows.py, end the gap after the powershell|pwsh token at command separators
`;`, `&` (covering `&&`), `|` and newline, not just `|` and newline. Check the other PowerShell-anchored rules
in the same pack (`-EncodedCommand` prefixes, `-Verb RunAs`, and any other `[^|\n]*` gap) and apply the same
boundary so they stay consistent.
Must stay deny: every positive case already in tests/test_windows_danger.py, plus
`powershell -c Get-Date -ExecutionPolicy Bypass`, `cmd /c "powershell -ex Bypass"`, and
`powershell -ep Bypass; echo hi`.
Must be ask: `powershell -c Get-Date; grep -ex Bypass f`, `pwsh -c x && echo -ex Bypass`,
`powershell -NoProfile -File a.ps1 & curl -ex Unrestricted`, and the matching cross-segment cases for
`-e`/`-enc` and `-v RunAs` if you change those rules.

## Self-verification (required before you finish)
After both fixes are committed, verify your own work:
1. Run the full suite with the repo's venv: `../../../.venv/bin/python -m pytest -q -m "not browser"
   -p no:cacheprovider` (uv is blocked in your sandbox). Everything must pass.
2. Write ONE probe script in your scratch space (not committed) that imports atlas.safety.policy.decide
   from your worktree's src, sets ATLAS_PLATFORM=win32, and prints the decision for every R2 repro,
   positive and control listed above. Also check that R1 is end to end: build an AgentLoop with custom
   Settings and a fake confirm_fn, run shell_run without cwd, and print the cwd it was gated on and
   executed in. Batch every probe into this one script. Don't run probes one at a time, because the
   approval state holds only 32 entries.
3. Review your own diff (`git diff design/v2-crossplatform-skills-cockpit..HEAD`). Look for leftover
   `load_settings` use in tools, regex changes that loosen any existing deny, and tests that only assert
   the happy path.
4. If anything fails, fix it, commit, and repeat steps 1–3.

## Rules
- Touch only the files needed for R1, R2 and their tests.
- Never read or write the real ~/.config/atlas, ~/.local/state/atlas, ~/.ssh or keychains. Use tmp_path,
  monkeypatch HOME/XDG vars, and use monkeypatch.chdir.
- One commit per item. End each message with a blank line and "Co-Authored-By: Muse".
- Finish with:
  - item → fixed / not fixed
  - the tests you added
  - test counts
  - the probe script output (decision per command, plus R1's gated and executed cwd)
  - a self-review verdict, with any doubts you still have
