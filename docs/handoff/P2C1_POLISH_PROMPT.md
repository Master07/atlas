Implement P2c.1, a small polish round after Phase 2c, then verify it yourself.

Work in a new worktree based on `feat/p2c1-polish`. That branch is `main` after Phase 2c was merged (PR #5),
plus this brief. Commit there, one commit per item. Each commit message ends with a blank line and
"Co-Authored-By: Muse". Do not push.

Read first:
- docs/DESIGN_V2.md §4: the P2c.1 row.
- docs/handoff/P2C_PROMPT.md and P2C_FIX_PROMPT.md: their decisions still stand.

Write the failing test first for every item.

## Environment rules (headless: nobody can approve anything)
- **No network, at all.** Never run `uv sync`, `uv run`, `uv pip`, `pip`, `npm`, `npx`, `curl`, `brew` or anything
  else that installs or fetches.
- Use only the worktree venv: `.venv/bin/pytest`, `.venv/bin/python`, `.venv/bin/atlas`. If `.venv` is missing,
  stop and say so.
- If something fails because the sandbox blocks network, don't retry it and don't work around it: mock it, skip
  it, or note it.
- Use temp HOME/XDG_*/USERPROFILE/APPDATA/LOCALAPPDATA in every probe. Write scratch files to /tmp, never into the
  worktree.
- Never read or write the real ~/.config/atlas, ~/.local/state/atlas, %APPDATA%\atlas, %LOCALAPPDATA%\atlas,
  ~/.ssh, keychains or the real Trash.
- Keep tool calls few and batched. Don't start background processes.

## 1. Tilde expansion only where the shell does it
`git diff HEAD~1` asks in full-auto ("shell command too complex to auto-approve: tilde expansion"). The S1 rule
in `_simple_char_reason` (`src/atlas/safety/policy.py`, around line 2125) flags `~+`, `~-` and `~N` anywhere.
`_CWD_TILDE_INDEX` (around line 761) does the same for cwd references.

bash and dash expand a tilde only:
- at the start of a word;
- in an assignment value: after the `=` of `name=`, and after each `:` in that value.

Elsewhere it's a literal character.

- **Fix:** flag `~+`, `~-` and `~N` only in those positions, in both places. Inside single or double quotes,
  nothing expands, so you can either leave it literal or stay stricter; say which you chose.
- **Must become simple:**
  - `git diff HEAD~1`
  - `git log main~3..HEAD`
  - `git show HEAD~2:src/x.py`
  - `git rebase -i HEAD~4` (ask is fine because of `-i`, but not because of tilde)
  - `git checkout v1.0~1`
- **Must stay not simple, or unknown:**
  - `echo ~+/x`, `cd ~-`, `cat ~1/x`, `ls ~+2`
  - `x=~+/MEMORY.md`, `PATH=/bin:~-/x`, `echo a b ~-`
- **Oracle check:** for each case, run real bash and dash in a throwaway dir with a clean env (`OLDPWD` set to a
  known dir). Show that the "must become simple" forms don't expand and the "must stay" forms do. Add them as
  red-team cases.

## 2. Workflow hardening (`.github/workflows/fieldtest.yml`)
- **The collect job runs on cancelled runs.**
  - Cancelling the first run on `main` still ran `collect` (`if: always()`). It pushed an empty `summary.md` to
    `fieldtest-results`.
  - Change it to `if: ${{ !cancelled() && github.repository == 'Master07/atlas' }}`.
  - Skip the commit and push when no `results.jsonl` was downloaded, with a clear log line.
- **Unescaped and unvalidated dispatch inputs.**
  - The `plan` job builds JSON by pasting `inputs.machines` into a string.
  - The `fieldtest` job pastes `inputs.packs` straight into `run:`. That's a script-injection pattern.
  - Pass both through `env:`.
  - Validate `machines` against `all` plus the four labels, and fail with a clear message otherwise.
  - Validate `packs` against `^[a-z]+(,[a-z]+)*$` and the known pack names.
  - Build the matrix JSON with `jq` (it's on `ubuntu-latest`), not string concatenation.
- **Tests:** extend `tests/test_p2c_workflow.py`:
  - the collect `if:`;
  - no `${{ inputs.* }}` or `${{ github.event.inputs.* }}` inside any `run:` block;
  - the validation step exists for both inputs.
- Run `actionlint` if it's installed; otherwise say so.

## 3. Make the Windows `decide()` timing explainable
`decide()` on the 5k-character command takes about 280 ms on the hosted Windows runner but about 33 ms under
simulated win32 on a Mac. That points at the real Windows filesystem calls, but we can't profile from here.

- Add lightweight counters to the per-call decide cache (the `_DECIDE_CACHE_STACK` frame):
  - `_safe_norm` calls and memo hits;
  - filesystem calls made by the normaliser (resolve/realpath/exists/stat, and `GetLongPathNameW` on Windows);
  - the time spent in them.
- Keep the cost negligible, and don't change any verdict. Counters live only inside `decide()`'s frame.
- The perf pack's `decide-5k` case adds these numbers to its `actual`/`reason` string, e.g.
  `p95=…ms norm=834 hits=830 fs=4 fs_ms=…`. The first nightly on the real Windows PC then tells us where the
  time goes.
- Don't change the budgets: 100 ms in the perf pack, and the unit test's 500 ms ceiling on Windows only.
- **Tests:**
  - the counters appear in the decide-5k result;
  - they're zero outside `decide()`;
  - verdicts are identical with and without them: run the red-team pack before and after and compare per case.

## 4. Empty reports
- `atlas fieldtest report` on a directory with no results, or with an empty `results.jsonl`, should print
  `no results` and exit 0 for `--json`/markdown, not print an empty table.
- The collect job then never produces an empty summary.
- Add tests.

## Self-verification (required before you finish)
1. **The suites:**
   - Native: `.venv/bin/pytest -q -m "not browser"` → 0 failed.
   - `ATLAS_PLATFORM=win32` and `linux`: the **same failing test names** as base `feat/p2c1-polish`. Measure the
     base yourself in a temporary worktree, using this venv with `PYTHONPATH=<tmp>/src`. Compare by name.
2. **The rig:** `.venv/bin/atlas fieldtest run --packs unit,redteam,skills,perf --label local --out /tmp/ft-p2c1`
   in a temp HOME.
   - Red team: 0 fail, and 0 allows with `real_shell_wrote: true`.
   - No existing case's verdict loosened.
   - Show the decide-5k line with its new counters.
3. **One probe script:** every tilde case from §1 through `decide()` in full-auto with `git`/`echo`/`cat`/`ls`/
   `cd` allowlisted, next to what real bash and dash did.

## Rules
- Touch only what these items need. Don't touch `docs/USER_GUIDE.md`.

## Finish with
- each item 1–4 → done / not done (reason), with its commit hash;
- the tests and red-team cases added;
- the native/win32/linux results against base;
- the fieldtest summary, including the decide-5k counters;
- the probe output;
- any deviations, and why.
