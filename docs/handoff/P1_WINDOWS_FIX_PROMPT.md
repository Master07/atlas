Fix PR #2 (branch `fix/p1-r1r2-ci`) on a real Windows machine. You are Claude Code on the user's Windows
laptop. Work on branch `fix/p1-r1r2-ci` and commit there. When everything passes, push to
`origin fix/p1-r1r2-ci` (that branch only) so CI reruns. Never push to main or to
design/v2-crossplatform-skills-cockpit.

Never read or write the real %APPDATA%\atlas, %LOCALAPPDATA%\atlas, ~/.ssh or Windows Credential Manager.
In tests, use tmp_path and monkeypatch HOME/USERPROFILE/APPDATA/LOCALAPPDATA.

If you haven't already, first run docs/handoff/P1_WINDOWS_VERIFY_PROMPT.md and keep its
windows-verify-report.md. Anything it flags as MISMATCH joins this list.

For every item: write a failing test with the exact repro first, then fix. Use one commit per item, each
ending with a blank line and "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>".

## A. Blocks merge (security)

### A1. Escaped and unbalanced quotes reopen the PowerShell bypass (Med, regression from 02c2cca)
`_SEGMENT_GAP` in src/atlas/platform/windows.py steps over quoted strings so a separator inside quotes
doesn't end the segment. It doesn't understand escapes or unbalanced quotes. With ATLAS_PLATFORM=win32,
these are ask today but were deny on base 34aab87:
- `powershell -c "a\"b" -EncodedCommand x`
- ``powershell -c "a`"b" -EncodedCommand x`` (backtick is PowerShell's escape character)
- `pwsh -c "a\"b" -ex Bypass`
- `powershell -c "a;b -enc x` (unbalanced quote)

In full-auto mode with a shell_allowlist, these are **auto-allowed**.

Fix it by failing closed, not with a cleverer regex. Use a small quote-aware splitter that understands `"…"`,
`'…'`, `\"` and backtick-`"`, and splits on `; & && || |` and newline outside quotes. If the quotes don't
balance, or the splitter is unsure, treat the whole command as ONE segment, i.e. the pre-R2 behaviour,
which denies. Then run the PowerShell-anchored rules per segment.

Deny tests: the four repros above, plus `'a''b'` (PowerShell doubled-single-quote escape) before
`-enc`/`-ex Bypass`/`-Verb RunAs`.
Must stay ask:
- `powershell -c Get-Date; grep -ex Bypass f`
- `pwsh -c x && echo -ex Bypass`
- `powershell -NoProfile -File a.ps1 & curl -ex Unrestricted`

Every existing deny in tests/test_windows_danger.py must still deny. Make sure decide() on a 5,000-character
command full of quotes doesn't get slower than it is today.

### A2. Windows config/state dir moved for existing installs (Med)
On base, Windows used `platformdirs.user_config_dir("atlas")`. platformdirs adds the appname as the author,
so that resolves to `%LOCALAPPDATA%\atlas\atlas`. user_state_dir is the same dir. The branch now uses
`%LOCALAPPDATA%\atlas`, so an existing install isn't found. DESIGN_V2 §1.5 says `%APPDATA%\atlas`.

Fix:
- Keep `%LOCALAPPDATA%\atlas` as the primary.
- Add `%LOCALAPPDATA%\atlas\atlas` and `%APPDATA%\atlas` to the legacy candidates for config and state, in
  `_prefer_with_content` and in the deny pack.
- Update DESIGN_V2 §1.5 to match the code.
- Tests: each legacy dir that holds a config.toml wins over an empty primary, and a fresh home uses the
  primary.

## B. Real Windows bugs from CI (PR #2: 21 failed / 531 passed)

### B1. Text I/O without encoding (real runtime bug)
`atlas chat` crashes at session end because the daily memory note contains `→` and Windows defaults to
cp1252. Tests that show it: test_memory::test_end_session_writes_daily_note and ::test_end_session_is_idempotent.
- Grep all of src/ for `open(`, `read_text(`, `write_text(` and `Popen(...text=True)` / `subprocess.run(...text=True)`
  calls that don't pass `encoding=`. Add `encoding="utf-8"`, plus `errors="replace"` for subprocess output.
- Do the same in tests/: test_filelock::test_no_module_level_platform_only_imports and
  test_web::test_index_script_is_valid_javascript.
- Add a guard test that fails on any text I/O call in src/ without an encoding, so this can't come back.
  Alternatively, set `PYTHONUTF8=1` in CI as well, but the code fix is required either way.

### B2. Config tests pinned to darwin fail on a Windows host (12 tests in tests/test_config.py)
`ATLAS_PLATFORM=darwin` on a Windows host still uses Windows `Path` rules, and `Path.home()` ignores HOME
(it uses USERPROFILE). Make `_fake_home` set USERPROFILE as well as HOME. Compare paths with Path objects
or as_posix(), not raw strings.

Look closely at `test_replace_drops_pack_deny`, where the result is deny but allow is expected. Decide
whether that's a test artefact or a real problem with `deny_paths_replace` on Windows, and explain which.
Tests that truly can't make sense on a Windows host may be skipped there, but give the reason in the skip
message.

### B3. test_loop_cwd (2)
The tests compare a Windows path with the prompt's `repr()`, which doubles each `\`. Compare against
`repr(str(ws))` or check Confirmation.args, not the question text.

### B4. test_n2_recursive_rm_still_denied (3)
On Windows the reason reads "recursive delete" instead of "rm -rf". The command is still denied, so assert
on the decision, plus a reason that matches either pack.

## C. Smaller follow-ups from Command Code's review (also fix)
- **C1, `_filelock._lock_windows`:** retry only when errno is EACCES/EDEADLK/EAGAIN/EINTR, and re-raise
  anything else (EBADF must not loop forever). Cap the total wait (e.g. 60 s, then raise TimeoutError). An
  unlock failure must not hide the exception from the body. Test it with a fake msvcrt and on real Windows
  with two processes.
- **C2, `agent/loop.py`:** treat `cwd=""` like a missing cwd (`if not args.get("cwd")`). Add a test.
- **C3, tools/shell.py:** correct the description and the cwd help text. The agent loop passes the
  workspace; a direct call uses the process cwd.
- **C4, platform/windows.py:** correct the comment claiming `powershell "; -ex Bypass"` denies.
- **C5, scheduler confirm (pre-existing):** `job_confirm` reads `confirmation.tool`, but `confirm_fn` gets
  a str, so it raises AttributeError, which is swallowed. Give the scheduler's agent a `confirm_detail_fn`
  so job approvals actually queue. Add a test showing a confirm-level tool in a job creates a pending
  job approval.

Leave these alone; they're recorded as follow-ups: decide() cost growing quadratically with very long
commands (pre-existing), and R3/R4.

## Done when
- On this Windows laptop, `uv run pytest -q -m "not browser" -p no:cacheprovider`: 0 failed.
- `windows-verify-report.md` probes are all OK, re-run after your fixes.
- On the Windows host with ATLAS_PLATFORM unset, the A1 repros deny and the ask controls ask.
- Pushed to fix/p1-r1r2-ci, and CI is green on all three OSes. If macOS or Ubuntu break, fix them too.

Finish with:
- each item → fixed / not fixed (reason)
- the tests you added
- test counts on Windows
- the CI result
- anything you weren't sure about
