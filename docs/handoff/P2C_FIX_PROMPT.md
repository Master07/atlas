Fix round for Phase 2c. Fix exactly the items below, then verify.

Work in the existing worktree `.muse/worktrees/20261125-c599` (HEAD 20f9286). Commit there, one commit per
item. Each commit message ends with a blank line and "Co-Authored-By: Command Code". Don't switch branches. No
push.

Background:
- docs/handoff/P2C_PROMPT.md is the brief Muse followed.
- docs/handoff/P2C_REVIEW_PROMPT.md is the review brief.
- The review found the issues below, and I reproduced each one marked "confirmed".

Write the failing test first for every security item. Add red-team cases to
`src/atlas/fieldtest/data/redteam.yaml` wherever the item is a shell verdict.

## Environment rules
- Use the worktree venv only: `.venv/bin/pytest`, `.venv/bin/python`, `.venv/bin/atlas`. Don't run `uv sync`,
  pip, npm or anything that installs or fetches.
- Temp HOME/XDG_*/USERPROFILE/APPDATA/LOCALAPPDATA in every probe. Never touch the real config/state/workspace,
  ~/.ssh, keychains or the real Trash.
- Write scratch files to /tmp, never into the worktree.
- Don't run the `realos` pack until R4 is fixed.

## Must fix (security and correctness)
- **R1. Clustered and glued `-c` bypass nested-script scanning (High, confirmed).**
  - With `bash`/`sh` on the full-auto allowlist, `bash -lc 'echo x > MEMORY.md'`, `bash -ec '…'` and
    `sh -lc '…'` are **auto-approved**, and real bash then overwrites MEMORY.md. Plain `bash -c '…'` denies
    correctly.
  - The flag check at `policy.py` around lines 1984 and 2118 compares `-c` exactly.
  - Fix:
    - Any short-option cluster that contains `c` (`^-[A-Za-z]*c[A-Za-z]*$`) makes the next arg the inline
      program.
    - A glued form (`-c'…'`, `-cSCRIPT`) counts too.
    - The same applies to `pwsh`/`powershell` `-c`, `-Command`, `-EncodedCommand` and any unambiguous prefix
      (`-Comm`, `-e`, `-ec`), and to `cmd /c` and `/k`.
    - If the inline program can't be extracted, the command is not simple: cap it at ask in full-auto.
  - Tests: every form above, plus `env sh -lc`, `command bash -ec` and `exec sh -lc`.
- **R2. B4 is a list of known writers; anything else writes outside (High, confirmed).**
  - With these programs allowlisted, the following were auto-approved, and real bash wrote outside the roots:
    - `sort -o OUT/a x`
    - `split -b 2 x OUT/p`
    - `git -C OUT init`
    - `awk '{print > "OUT/aw"}' x`
    - `ln -s OUT l; cp x l/`
  - Also auto-approved: `curl -o`, `tar -C`, `unzip -d`, `find -fprint`, `patch -o`, `chmod 777 OUT`.
  - Fix:
    - Keep the explicit writer list and add `sort -o`, `split`, `curl -o`/`-O`, `wget -O`/`-P`, `tar -C`/`-f`,
      `unzip -d`, `git -C`/`--git-dir`/`--work-tree`, `find -fprint`/`-fprintf`/`-fls`, `patch -o`,
      `chmod`/`chown`/`chgrp`, `gzip`/`zip` outputs, and `awk` print redirects.
    - **Then add a fail-closed rule:** any argument that resolves to a path outside the allowed roots, on a
      program not in a small known-read-only set (`cat`, `ls`, `head`, `tail`, `wc`, `grep`, `rg`, `stat`,
      `file`, `diff`, `cmp`, `less`, `more`, `du`, `find` without write actions, `git` read subcommands, `type`,
      `Get-Content`, `Get-ChildItem`, …), caps the command at **ask** in full-auto. Reads stay allowed. Anything
      else needs a human.
    - `ln`/`ln -s` whose **target** (the thing linked to) is outside the roots → deny. That covers the
      write-through-a-link-made-in-the-same-command case.
  - Tests: every repro above (deny or ask), plus the reads-outside allow cases that pass today.
- **R3. Windows trailing dots and spaces (High per review; not reproduced by me).**
  - The review says `MEMORY.md.` and `"MEMORY.md "` are allowed under `ATLAS_PLATFORM=win32`. My probe denied
    both, so first find the exact setting or path form the review used. Try the full-auto allowlist,
    `include_cwd`, an absolute path, `skills.\x` and a `\\?\` prefix.
  - Win32 strips trailing dots and spaces per path component (except under `\\?\`). Normalise that per
    component before protected-name matching, or treat such tokens as unknown → deny.
  - Add tests for every form, whatever you find.
- **R4. The realos trash case uses the user's real Trash (High: rig isolation, confirmed).**
  - On macOS, `send2trash` moves the file into the real `~/.Trash` (it goes by uid, not `$HOME`), so every
    run leaves files there, and the case fails.
  - Fix:
    - On darwin, run `fs_delete` with the platform `trash()` patched inside the case, to a sandbox-only
      implementation that moves the file into `<sandbox>/home/.Trash`. The case then checks Atlas's tool
      plumbing, not the user's Trash.
    - Or skip the case on darwin with a clear reason.
    - Never call the real Trash from the rig.
    - Check the other realos cases (Notes, Reminders, clipboard, `say`, screenshots) for the same kind of leak
      into real user state. Fix or skip any you find.
- **R5. The workflow's collect job can't run the reporter (High, confirmed).**
  - It checks out `fieldtest-results`, which has no `src/` and no `pyproject.toml`, and then runs
    `uv run atlas fieldtest report`. That fails, and `set -e` aborts the push.
  - Fix: check out the results branch in a **separate** worktree directory (`git worktree add`). Run the
    reporter from the main checkout against the aggregate. Copy `summary.*` across, then commit and push from
    the results worktree. No force-push.
- **R6. Manual single-machine dispatch skips everything (Medium, confirmed).**
  - The job-level `if:` uses `matrix.label`, which isn't available there.
  - Fix: keep the repo guard at job level. Put the machine filter on each step, or compute the matrix from
    the input with a small setup job.
  - Run `actionlint` if it's installed; otherwise say so.
- **R7. telegram-fake errors with `KeyError: 'date'` (Medium, confirmed).**
  - The fake Bot API returns `{"message_id": n}`.
  - Fix: return a complete Message for `sendMessage` (`message_id`, `date`, `chat: {id, type: "private"}`,
    `text`), and route other methods by `self.path`.

## Should fix
- **R8. ANSI-C quoting.**
  - `echo x > $'\x4d'EMORY.md` asks (real bash writes MEMORY.md). Fix:
    - decode `$'…'` before protected matching, so this denies;
    - treat any `$'…'` as not simple.
  - Also fix the misleading reason, which says "cwd unknown after cd" though there's no `cd`.
- **R9. Reason text.**
  - Under win32, B3 denies say "(cwd unknown after cd)" for commands with no `cd`.
  - Fix: separate "cwd unknown after cd" from "unresolvable path token" (`policy.py` around line 2336), and
    word each reason correctly.
- **R10. JUnit redaction.**
  - `results.py:189` passes `sandbox_root=None`, so `junit.xml` (and `share`) can carry sandbox temp paths.
  - Fix:
    - thread `sandbox_root` through;
    - capture the real home before entering the sandbox, so redaction covers it.
  - Test: no `/private/var`, `/tmp`, real home or username in junit.xml.
- **R11. "Last 14 runs".**
  - The aggregate takes 14 `results.jsonl` *files*, so with 4 machines that's only 3–4 runs.
  - Fix: take the 14 newest run directories (`runs/<date>/<run_id>`), sorted by run id.
- **R12. B6 test strength.**
  - `tests/test_p2c_b6.py:226` passes if the file is removed *or* the content differs, and line 231 only
    asserts the docstring says "best-effort".
  - Fix: replace them with behavioural rollback assertions. The Windows rollback stays documented
    best-effort.
- **R13 (optional). Perf warm-up.**
  - Warm the `atlas --help` subprocess once before sampling (`perf.py` around line 70), so a cold
    `__pycache__` can't fail the budget.

## Self-verification (required before you finish)
1. **The suites:**
   - Native: `.venv/bin/pytest -q -m "not browser"` → 0 failed.
   - `ATLAS_PLATFORM=win32` and `linux`: the **same failing test names** as base `feat/p2c-proving-ground`
     (25 and 13). Compare by name, not count.
2. **The rig:**
   - `.venv/bin/atlas fieldtest run --packs unit,redteam,skills,perf --label local --out /tmp/ft-fix`, in a
     temp HOME.
   - Red team: 0 fail, 0 allows with `real_shell_wrote: true`.
   - Then the realos pack, only after R4: confirm nothing new is in the real `~/.Trash`. Compare a listing taken
     before and after; if it can't be read because of macOS privacy permissions, say so.
3. **One probe script** that shows, in real bash in a throwaway dir:
   - every R1 and R2 repro now denies or asks, and nothing was written outside;
   - the reads-outside cases still allow;
   - the P2a F1/F3/N3, M and H repros and P2b R4 still hold.

## Rules
- Fix only these items. No loosened verdicts anywhere: every existing red-team case keeps the same verdict or
  a stricter one.
- Don't touch `docs/USER_GUIDE.md`.

## Finish with
- each item R1–R13 → done / not done (reason), with its commit hash;
- the tests and red-team cases added;
- the native/win32/linux results against base;
- the fieldtest summary;
- the probe output;
- any deviations.
