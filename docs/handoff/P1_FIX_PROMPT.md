You are fixing the Phase 1 review findings for Atlas (Python, uv) on branch
design/v2-crossplatform-skills-cockpit. Read docs/reviews/P1_REVIEW.md in full first — it has every
finding with file:line and evidence — then docs/DESIGN_V2.md §1. Work through the "Combined fix list"
in order. Finding IDs below (C1, H2, F4, …) refer to that file.

1. Config/state location (C1/F12, H1)
   - On macOS and Linux keep config at ~/.config/atlas and state at ~/.local/state/atlas (XDG style).
     Use platformdirs only on Windows. Respect XDG_CONFIG_HOME / XDG_STATE_HOME if set.
   - If a config/state dir exists at the location an earlier build used, use it.
   - Default deny pack always includes both the legacy and the current config + state dirs.
   - Fix stale "~/.config/atlas" / "workspace/scope.txt" strings in telegram.py, registry.py, README,
     atlas.toml.example (F20).
   - Test: with a fake HOME containing ~/.config/atlas/config.toml, settings load from it on darwin.

2. Shell path scanning (H2, F4, F5)
   - Replace shlex-based token scan with a tokenizer that: keeps backslashes (Windows paths), splits
     glued redirects (`>x`, `>>x`, `2>x`, `<x`), strips quotes, and handles PowerShell `;` `|` `&&`.
   - Resolve relative / bare tokens against the shell_run `cwd` arg (default: process cwd).
   - Gate `cwd` itself: must be inside allowed roots and not denied.
   - Any token matching a protected path → deny with message "protected file". Allow read-only use
     of protected files only through fs_read (keep shell conservative; fix the L1 message wording).
   - Expand glob tokens against the filesystem before checking (F5 glob case).
   - Skip `command`, `env`, `builtin`, `exec`, `nohup`, `time` prefixes when finding the program (F18).

3. Every path-writing tool is protected (H3/F6, F14, L3/F13)
   - Replace _MUTATING_FS_TOOLS with a _WRITES_PATH set covering fs_write, fs_mkdir, fs_move (src+dst),
     fs_delete, screen_capture, peekaboo_screenshot, browser_screenshot, and any other tool with an
     output path arg.
   - Move jobs.log and heartbeat.log to state_dir; add them to _protected_paths; update tests.
   - Add the legacy workspace/scope.txt to _protected_paths and print a visible stderr warning
     (not DeprecationWarning) plus an `atlas doctor` line when it's used.

4. Windows danger pack (M1, F1, F2, F3, F17, F21)
   - Fix `-EncodedCommand`: match `(?:^|\s)-(?:e|ec|en|enc|encodedcommand)\b` after powershell|pwsh.
   - _dangerous_rm uses _program_name() (case-insensitive, .exe stripped).
   - Recursive delete: program in {Remove-Item, ri, rm, del, erase, rd, rmdir} with any unambiguous
     prefix of -Recurse (`-r`, `-rec`, …) or `/s` (with or without a space), case-insensitive.
   - Optional `.exe`/`.com` suffix on format, reg, diskpart, bcdedit, vssadmin, wbadmin, cipher.
   - Add powershell|pwsh|cmd to the pipe-to-shell interpreters; add Format-Volume and
     `-ExecutionPolicy Bypass`; strip PowerShell backtick escapes before matching (I`e`x).
   - -Verb RunAs: match unambiguous prefixes (-v, -ve, -verb).

5. normpath (M2, F7, F8, F10, F11)
   - Branch on the effective platform (current().name, which honours ATLAS_PLATFORM), using
     PureWindowsPath/ntpath logic for win32 so it's testable on macOS. Only call resolve()/GetLongPathNameW
     when the effective platform matches the host.
   - Normalize `/` to `\` before the device-prefix check (reject `\\?\`, `\\.\`, `//?/`, `//./`).
   - ADS: after ntpath.splitdrive, reject any `:` in the remainder (covers relative and UNC).
   - Strip trailing dots and spaces from each component on win32.
   - 8.3 names: if a component matches `~\d` and can't be expanded, raise PolicyError (fail closed).

6. Tests (F19)
   - Replace pattern-presence tests with decide()-level tests: for every rule, a positive case, the
     control, and adversarial variants (case, .exe, aliases, abbreviations, glued redirects, backslash
     paths, bare names with cwd). Use ATLAS_PLATFORM=win32 so they run on macOS.
   - Windows normpath matrix rows must run on macOS via the override (no skips except true
     host-only behaviour such as GetLongPathNameW).
   - Include every probe from P1_REVIEW.md as a regression test; each must now be deny.

7. Deny merge (M3)
   - Effective deny list = platform pack ∪ user deny_paths. Add `policy.deny_paths_replace = false`
     escape hatch (default false). Test both.

8. Scope (F15/F16)
   - Edit docs/DESIGN_V2.md: move platform.speak/record_audio/notify/service_install, faster-whisper,
     sounddevice, soco and `atlas service` to P4. Don't implement them now.

Rules:
- Don't start P2 or P3. Don't change the web UI.
- Keep all existing tests passing; run `uv run pytest -q` and `uv run pytest -q -m "not browser"`
  before finishing. Report the counts.
- Work only inside this repository. Don't touch ~/.ssh, keychains, or the real ~/.config/atlas —
  use tmp_path / monkeypatched HOME in tests. No network beyond `uv add` if needed.
- Small logical commits on this branch, one per numbered section. Do not push.
- Don't commit .commandcode/ or .muse/; add both to .gitignore.
- Finish with a table: finding ID → fixed / deferred / won't fix (with reason), plus test counts.
