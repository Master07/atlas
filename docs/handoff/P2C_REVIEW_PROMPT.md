Review only. Do NOT edit, create or commit files, and don't switch branches. No push, no network.

Muse implemented Phase 2c, the Proving Ground plus the Part B hardening, in the worktree
`.muse/worktrees/20261125-c599`:

    git -C .muse/worktrees/20261125-c599 log --oneline feat/p2c-proving-ground..HEAD
    git -C .muse/worktrees/20261125-c599 diff feat/p2c-proving-ground..HEAD -- src tests docs .github

There are 17 commits:
- **A1–A6:** the `atlas.fieldtest` package, the CLI, packs, `.github/workflows/fieldtest.yml`, and docs.
- **B1–B6:**
  - B1: nested interpreters;
  - B2: braces and escapes;
  - B3: NTFS streams and 8.3 names;
  - B4: shell writes outside the allowed roots;
  - B5: `decide()` speed;
  - B6: dirfd skill-store writes.
- **Five "P2c verification" fixes** Muse made while verifying:
  - b01e56b: per-component NTFS stream strip;
  - 331226d: platform-pinned tests;
  - 9005d63 and 20f9286: path redaction in results;
  - cc3d9f5: the oracle shell's environment.

The brief Muse followed is docs/handoff/P2C_PROMPT.md. Read it first; its decisions are settled.

## What I checked
- Native: 1538 passed, 0 failed. Base `feat/p2c-proving-ground` is 1251.
- win32 / linux overrides: 25 / 13 failures, the **same test names** as the base.
- `atlas fieldtest run --packs unit,redteam,realos,skills,perf` (about 32 s): 2053 total, 1964 pass, 1 fail, 87 skip,
  1 error.
  - No real path or username in any result line.
  - Poisoned `OLDPWD`/`CDPATH`: nothing escaped.
- B1, B2 and B3 repros deny.
- B5: `decide()` p95 is about 1–5 ms, against a 100 ms budget.

## Findings I already confirmed (don't re-find; judge severity and the fix)
1. **B4 only covers the programs the brief listed. Other writers escape it.** In full-auto, with these
   programs on `shell_allowlist`, each of these was auto-approved, and the real bash run then wrote outside
   the allowed roots:
   - `sort -o OUT/a notes/x`
   - `split -b 2 notes/x OUT/p`
   - `git -C OUT init`
   - `awk '{print > "OUT/aw"}' notes/x`
   - `ln -s OUT lnk2; cp notes/x lnk2/`: a symlink made in the same command, then written through.

   Also auto-approved, though not confirmed to write: `curl -o`, `tar -C`, `unzip -d`, `find -fprint`,
   `patch -o`, `chmod 777 OUT`.

   With an empty allowlist, full-auto refuses all of these, so the exposure depends on the allowlist. Judge:
   - Is a growing writer list the right model?
   - Or should B4 go fail-closed? That would mean any absolute or `..` path argument outside the roots, on a
     program not known to be read-only, caps the command at **ask**.
   - Should `ln -s <outside>` be treated as a write target?
2. **`realos/trash-restore` fails on macOS. It isn't a sandbox artifact.** `send2trash` uses the real user
   Trash (by uid, not `$HOME`), so the rig moves its test file into the user's **real** `~/.Trash`, then can't
   find it in the sandbox. Every macOS run leaves files in the real Trash. Suggest the fix.
3. **`realos/telegram-fake` errors with `KeyError: 'date'`.** The fake Bot API answers `sendMessage` with
   `{"message_id": n}` only. python-telegram-bot needs a full Message (`date`, `chat`, …). Muse reported this as
   "EPERM in the sandbox"; it reproduces outside the sandbox. Suggest the fix.
4. **Wrong reason text under win32:** B3 denies say "(cwd unknown after cd)" for commands with no `cd`, e.g.
   `echo x > MEMORY~1.MD`. The verdict is right; the reason is wrong.
5. **Perf note:** Muse measured `startup-help` p95 going from 537 to 1037 ms between 1b4109e and head. That's
   still under the 2000 ms budget. Find the cause, for example a new import on the `atlas --help` path.

## Check (attack each one; don't just read the code)
1. **B4 beyond finding 1:**
   - writes through a symlink that already exists in the workspace;
   - `cd` into a symlinked directory;
   - `>&` to a file name;
   - here-strings;
   - `tee` with several files;
   - `cp -r` and multiple sources;
   - `rsync` with `--` and remote-looking args;
   - PowerShell positional args and `-LiteralPath`;
   - Windows `\\?\` paths and `C:..\x`;
   - `/dev/fd/N` and `/proc/self/fd/N` as targets;
   - `/dev/tcp/host/port` (is it exempt?);
   - case variants on darwin.

   Do the `/dev/*` exemptions open anything? Is `allow_roots` vs `include_cwd` handled right?
2. **B1 and B2:**
   - `sh -c` with nested quoting;
   - `bash -lc`, `env sh -c`, `command sh -c`, `exec sh -c`;
   - `busybox sh -c`, `pwsh -Command`, `cmd /c`;
   - brace bombs past 64;
   - `{a,b}{c,d}` combinatorics;
   - escapes inside braces;
   - `$'\x4d'EMORY.md`.

   The P2b rule "shell reads of protected files stay denied" must still hold.
3. **B3:**
   - a lazy `GetLongPathNameW` (no module-level ctypes);
   - ADS on directories (`skills:x\..`);
   - trailing dots and spaces per component;
   - `MEMORY.md::$INDEX_ALLOCATION`;
   - 8.3 names for `skills` and `MEMORY.proposed.md`.
4. **B5:**
   - Did any memo or skip change a verdict? Look for a skip that treats a protected name as "not a path" when
     it exists only under a different case or after a `cd`.
   - Is the memo per call, never leaking between `decide()` calls or settings?
5. **B6:**
   - Swap a directory for a symlink between each component open, using a thread or monkeypatched `os.open`.
   - Hard links, a pre-existing temp-name collision, ENOENT races, and `mkdirat` on a symlinked parent.
   - The Windows recheck and rollback: can rollback itself be redirected?
6. **The rig (Part A):**
   - Can any case touch real user state? Besides finding 2, check realos Notes/Reminders, keychain, `~/.ssh`,
     the real config dirs, clipboard, and `say`/audio.
   - Does the red-team oracle really run in a throwaway dir with a clean env, in every shell it uses (bash,
     dash, zsh, pwsh)?
   - Results: JSONL/JUnit schema stability, `report --compare` correctness (flaky detection), and `share`
     redaction.
   - The workflow: triggers (no `pull_request`), the root/Administrator refusal, runner labels, the
     `fieldtest-results` push (token scope, no force-push), and concurrency.
7. **The five verification commits:** are they correct, minimal and tested? Does pinning tests to darwin hide
   anything that should run on Windows?
8. **Regressions:** the P2a F1/F3/N3, M and H repros, and P2b R4 (MEMORY.proposed.md), using the same commands as
   your earlier reviews.
9. **Code quality:** policy.py grew by about 1,000 lines. Look for duplication between the B1/B2/B4 scanners, dead
   code, and tests that assert too little (spot-check five).

## Setup
- Use ONE probe script, with `.muse/worktrees/20261125-c599/src` first on sys.path, and temp
  HOME/XDG_*/USERPROFILE/APPDATA/LOCALAPPDATA.
- Use the worktree's `.venv/bin/python`. Don't run `uv sync`.
- Execute allowed commands in real bash/dash inside a throwaway dir, and check what actually got written.
- Never touch the real config/state/workspace, ~/.ssh, keychains or the real Trash. Don't run the realos pack.

## Output
- A table: area, status (ok / issue), evidence.
- New findings: severity, file:line, exact repro, suggested fix. Include findings 1–5 above, with your
  severity and fix.
- A verdict on each of Muse's deviations: B6 has no red-team case; the workflow aggregates 14 *files*;
  drive-relative `C:MEMORY.md` asks; `rsync -t` is treated as `--times`; positional PowerShell paths are
  treated as write targets.
- An overall verdict: merge into `feat/p2c-proving-ground` as-is, or the list of fixes needed first.
