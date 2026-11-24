Fix the CI failures on PR #1 for Atlas (Python, uv), then verify your own fixes. You are in your existing
worktree, on the branch where you just fixed R1/R2. Commit on that branch. Do not push. No network.

CI runs `pytest -m "not browser"` on macos-latest, windows-latest and ubuntu-latest. macOS passes. The other
two fail:

## 0. R2 follow-up: quoted separators reopen a bypass (MEDIUM, from your own self-review)
After R2, `powershell -c "a;b" -EncodedCommand x` (and the same with `&` or `|` inside quotes, and the
`-ExecutionPolicy Bypass` / `-Verb RunAs` rules) goes from deny to ask. That's a fail-open regression.
Fix: make `_SEGMENT_GAP` quote-aware so it steps over quoted strings whole, e.g.
`(?:"[^"\n]*"|'[^'\n]*'|[^|;&\n"'])*`. Add deny tests with `"a;b"`, `'a&b'` and `"x|y"` before each flag.
The R2 cross-segment ask cases must still be ask. Commit this separately.

## 1. Windows: `ModuleNotFoundError: No module named 'fcntl'` (HIGH, real runtime bug)
`src/atlas/job_approvals.py:3` imports `fcntl` at module level and uses `fcntl.flock` in `_lock()`. On
Windows, tests/test_job_approvals.py, tests/test_scheduler.py and tests/test_telegram.py fail to collect.
At runtime the scheduler, the job approval queue and Telegram would all crash on Windows.

Fix: add a cross-platform exclusive file lock.
- On Windows use `msvcrt.locking` on byte 0 of the lock file. Retry `LK_LOCK` until it gets the lock, and
  call `LK_UNLCK` in finally.
- Use `fcntl.flock` everywhere else.
- Keep the imports lazy or inside `if os.name == "nt"`, so neither module is imported on the wrong OS.
- Put the helper in the platform layer (e.g. `atlas/platform/` or a small `atlas/_filelock.py`) so other
  modules can reuse it.
- Don't add a new dependency unless the stdlib route can't be made correct. If you do add one, say why.
- Grep src/ for any other POSIX-only imports or calls that would break on Windows: `fcntl`, `pwd`, `grp`,
  `termios`, `resource`, `os.getuid`, `os.geteuid`, `os.killpg`, `signal.SIGKILL`/`SIGHUP` used
  unguarded, and `os.fork`. Fix or guard each one, and list them in your report.

Tests: the lock serialises two concurrent writers (threads, or processes on POSIX). On non-Windows hosts,
monkeypatch so the Windows branch runs against a fake msvcrt. There must be no module-level `fcntl`
import anywhere in src.

## 2. Ubuntu: 6 failures in tests/test_config.py
- test_default_deny_paths_cover_personal_data — asserts `Library/Messages` is in the default deny paths,
  but on Linux the pack is the Linux pack.
- test_legacy_platformdirs_dir_wins_when_xdg_missing
- test_n8_empty_xdg_config_loses_to_legacy_with_config
- test_n8_legacy_env_only_counts_as_config
- test_n8_empty_xdg_state_loses_to_legacy_with_files
  These expect the legacy dir to be `~/Library/Application Support/atlas`, which only exists on macOS. On
  Linux the code picks `~/.config/atlas`.
- test_deny_pack_covers_legacy_and_current_dirs — this one sets `ATLAS_PLATFORM=darwin` but still fails on
  Linux. That points at a real bug: the legacy-dir candidate (or the deny pack) is probably computed with
  host `platformdirs` / `sys.platform` instead of `effective_platform()`. Find out which one.

For each failure, decide whether it's a test bug or a code bug, and say which in the commit message.
- Test bug: pin the platform explicitly with `monkeypatch.setenv("ATLAS_PLATFORM", ...)`. Don't skip the
  test. Add Linux and win32 variants where the behaviour differs.
- Code bug, where the code ignores the override: make legacy-dir selection and the deny pack follow
  `effective_platform()`, and add a test that would have caught it on macOS.

Reproduce Linux locally on macOS with `ATLAS_PLATFORM=linux` where you can. Look for any other test that
silently assumes macOS (paths containing `Library/`, `/Users/`, `osascript`, `pbcopy`) and pin or
parametrise it.

## Self-verification (required before you finish)
1. Run the full suite with the repo's venv: `../../../.venv/bin/python -m pytest -q -m "not browser"
   -p no:cacheprovider`. Everything must pass.
2. Run it again under each override: `ATLAS_PLATFORM=linux` and `ATLAS_PLATFORM=win32`. Report the counts
   for each run. If a failure is impossible to fix under the override on a macOS host (host path semantics,
   R4), list it with the reason. Don't hide it.
3. Run `python -c "import ast,sys; ..."`, or simply grep, to confirm there's no top-level import of a
   POSIX-only module anywhere in src/.
4. Review your own diff against design/v2-crossplatform-skills-cockpit. Check for weakened assertions,
   tests that got skipped instead of fixed, and lock code that could deadlock or skip unlock on an
   exception.
5. If anything fails, fix it, commit, and repeat.

## Rules
- Touch only the files needed for these items and their tests.
- Never read or write the real ~/.config/atlas, ~/.local/state/atlas, ~/.ssh or keychains. Use tmp_path and
  monkeypatch HOME/XDG/APPDATA.
- One commit per item. End each message with a blank line and "Co-Authored-By: Muse".
- Finish with:
  - item → fixed / not fixed
  - each config test: test bug or code bug
  - the POSIX-only uses found
  - test counts for the native, linux and win32 runs
  - a self-review verdict
