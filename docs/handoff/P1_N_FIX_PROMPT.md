Fix findings N1–N9 for Atlas (Python, uv). Read the "Re-review of fixes" section at the end of
docs/reviews/P1_REVIEW.md first — each finding has file:line, an exact repro, and a suggested fix.

For EVERY finding: first add a failing decide()-level regression test (ATLAS_PLATFORM=win32 where it's a
Windows rule) that uses the exact repro from the review, plus at least two sibling variants and one
benign control that must stay "ask". Then make the fix. Put Windows-pack tests in
tests/test_windows_danger.py, shell tests in tests/test_shell_scanning.py, normpath tests in
tests/test_paths_matrix.py, config tests in tests/test_config.py.

- N1: accept every prefix of `-encodedcommand` from `-e` (e, en, enc, enco, …, encodedcommand),
  case-insensitive, only after powershell|pwsh (with optional .exe). Build the alternation from a helper
  that generates prefixes so it can't drift.
- N2: `_dangerous_rm` denies only recursive deletes: short flags containing r/R, `--recursive`. Plain
  `rm -f file` and `rm --force file` go back to normal confirm. Keep `rm -rf`, `rm -fr`, `rm -R`, `rm -r -f`.
- N3: every prefix of `-executionpolicy` from `-ex`, followed by Bypass|Unrestricted (space or colon).
- N4: `-Verb RunAs` with every prefix of `-verb` from `-v` plus PowerShell's `-vb` alias, separator
  space or colon (`-Verb:RunAs`), RunAs quoted or not.
- N5: optional `.exe` / `.com` suffix on every Windows binary in the pack (reg, vssadmin, wbadmin, cipher,
  format, diskpart, bcdedit, powershell, pwsh, cmd).
- N6: glued `/s` (`rd/s`, `del/s`, `rmdir/S`) and quoted pipe interpreters (`| "powershell" -`, `| 'pwsh'`).
- N7: fail closed only on true 8.3 shape: a component matching `^[^.~]{1,6}~\d+(\.[^.]{0,3})?$`
  (e.g. PROGRA~1, DOCUME~2.TXT). `backup~1.txt` stays fine only if it doesn't match that shape —
  add tests for both.
- N8: when choosing config/state dirs on macOS/Linux, prefer the candidate that actually contains
  config.toml / .env (config) or any file (state) over an empty one; print a one-line stderr notice when
  the legacy dir is chosen. Tests use tmp_path + monkeypatched HOME/XDG vars, never the real home.
- N9: gate the *effective* cwd for shell_run: if `cwd` arg is omitted, check the process cwd the same way
  (inside allowed roots unless include_cwd is true; never in a deny path).
- Also add one documentation line to README's safety section: shell path scanning is best-effort;
  command substitution can hide paths; set shell_allowlist (which denies `$(…)`) for full-auto.

Rules:
- Only touch files needed for N1–N9 and their tests. No P2/P3 work, no web UI changes.
- Never read or write the real ~/.config/atlas, ~/.local/state/atlas, ~/.ssh or keychains.
- No network.
- Run the full test suite before finishing; all tests must pass. Use `uv run pytest -q`; if uv is blocked
  in your sandbox, use the repo's .venv/bin/python -m pytest -q.
- Commit on your branch: one commit per finding group (N1+N3+N4+N5+N6 Windows pack, N2, N7, N8, N9, docs),
  messages ending with a blank line and "Co-Authored-By: Muse". Do not push.
- Finish with a table: finding → fixed / not fixed (reason), the test names you added, and test counts.
