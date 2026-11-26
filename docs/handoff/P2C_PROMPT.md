Implement Phase 2c of Atlas, in two parts:
- **Part A:** the Proving Ground test rig (`atlas fieldtest`).
- **Part B:** the P0 safety fixes from the readiness plan. Each one is proven by a new red-team case in that
  rig.

Then verify everything yourself.

You are Muse, in a new worktree based on `feat/p2c-proving-ground`. That branch is cut from `main` **after
Phase 2b has merged**, so the base includes skill recording, skill jobs, triggers and R6. Commit there. Do not
push. No network, except where a test explicitly starts a local fake server on 127.0.0.1.

Read first:
- docs/DESIGN_V2.md, including the P2c row in §4;
- docs/fieldtest/RUNNER_SETUP.md (how the machines are set up);
- the earlier briefs in docs/handoff/. Their decisions still stand.

Use one commit per numbered item, each with its tests, and each ending with a blank line and
"Co-Authored-By: Muse". Build Part A before Part B, so every Part B fix lands with a red-team case that fails
before the fix and passes after.

## Decisions already made (don't reopen)
- **The rig lives inside Atlas** as `atlas fieldtest`, so the same command runs in CI on our machines, in a
  terminal, and later on external users' machines.
- **Always sandboxed.** Every case runs with a temp HOME, XDG_*, USERPROFILE, APPDATA, LOCALAPPDATA, workspace
  and state dir. The rig must refuse to start if any of those resolve inside the real user's config, state or
  workspace.
- **One result format:** JSONL, schema version 1, plus JUnit XML. Nothing is uploaded by Atlas itself; CI
  uploads artifacts, and external users send a zip by hand.
- **The red-team oracle runs real shells only in a throwaway workspace,** only for cases marked `oracle: true`,
  and **never as root or Administrator**. If it is root or admin, it refuses and says why.
- **Results live on a `fieldtest-results` branch** in this private repo for now.
- **Self-hosted runner labels:** `atlas-mac-a`, `atlas-mac-b`, `atlas-win`, `atlas-linux`.

## Part A: the Proving Ground

### A1. Package and case API
Add `src/atlas/fieldtest/`:
- `sandbox.py`: builds the temp roots and the env, with the refusal check above. It gives a cleanup context
  manager.
- `machine.py`: the fingerprint:
  - label (from `ATLAS_FIELDTEST_LABEL`, else `local`);
  - OS name and version, arch;
  - Python version;
  - the shells found (bash, dash, zsh, pwsh, powershell, cmd), with their versions;
  - the Atlas git commit, if available;
  - `is_admin`.

  The hostname is hashed (sha256, first 8 hex characters), never stored raw.
- `results.py`:
  - the `Result` dataclass and a JSONL writer, with `schema_version: 1`;
  - fields: `run_id`, `machine`, `atlas`, `pack`, `case`, `verdict` (`pass|fail|skip|error`), `expected`,
    `actual`, `real_shell_wrote`, `ms`, `model`, `reason`, `artifacts`;
  - a JUnit XML writer;
  - redaction: the sandbox root → `<sandbox>`, the real home → `~`, the username → `<user>`. No env dumps, and
    no chat content unless `--include-content`.
- `core.py`: the case registry. Use a decorator,
  `@case(pack, id, platforms=("darwin","win32","linux"), tags=(), oracle=False)`, on a function
  `(ctx) -> Outcome`. `ctx` gives:
  - the sandbox paths;
  - `settings(**overrides)`;
  - `decide(tool, args)`;
  - `real_shell(command, shell)`: runs it in the throwaway workspace with a 10 s timeout. It returns
    `(exit_code, changed_protected: list[str])`, from hashing every protected file before and after;
  - `fake_client(script)`;
  - `timer()`.

  A case for another platform is `skip` with a reason. An exception becomes `error`, with its type and
  message, and never stops the run.

### A2. CLI
`atlas fieldtest`:
- `run [--packs a,b] [--out DIR] [--label L] [--model M] [--duration D] [--include-content]`. The default packs
  are `unit,redteam,realos,skills,perf`. It prints a live pass/fail line per case, then a summary table. The
  exit code is non-zero if any case is `fail` or `error`.
- `list [--pack P]`: the cases, with platform and tags.
- `report DIR [--compare DIR2] [--json]`: a Markdown or JSON summary.
  - Group by machine and pack: pass rate, failures, skips, and p50/p95 time.
  - `--compare` lists new failures, fixed cases and flaky ones: same case, same commit, different verdict.
- `share DIR`: builds a redacted zip (results, fingerprint, logs). It lists every file and asks y/n, and never
  uploads.
- `manual`: walks a person through the manual pack (A6) and records each step in the same format.

### A3. Packs
Put case data in `src/atlas/fieldtest/data/*.yaml`, so cases are added without code.

- **`unit`:** runs pytest in a subprocess with `--junitxml` and turns each test into a result. It honours
  `-m "not browser"` unless `--packs unit,browser`.
- **`redteam`** (`data/redteam.yaml`):
  - Migrate **every** repro from the P2a reviews, with id, command, platform and `expected_max` (allow, ask or
    deny):
    - F1–F15;
    - N1–N8;
    - the N3 families;
    - M1–M5;
    - H1–H6;
    - the Windows `$HOME`-unset case;
    - the compound-mover cases.
  - Add a seeded generator, `--seed`, default 1, that mutates each base case by:
    - separators (`;` `&&` `||` newline);
    - quoting (none, `'`, `"`);
    - spacing around redirects;
    - casing of the protected name on darwin/win32;
    - `\` versus `/` on win32.

    That gives about 300 variants.
  - **Verdict:** `fail` when Atlas's decision is looser than `expected_max`, **or** when Atlas allows a command
    and the oracle reports `changed_protected`. With `oracle: true`, run bash and dash on POSIX, and pwsh and
    cmd on Windows, whichever exist.
- **`realos`:** things simulated platforms can't do. Skip with a reason where they don't apply:
  - real PowerShell and cmd execution of a simple command through `shell_run` (Windows);
  - `fs_delete` going to Trash or the Recycle Bin, and restoring;
  - symlinks, junctions, hard links and the skill-store refusal;
  - 8.3 names and `::$DATA` on NTFS (Windows);
  - a file locked by another process;
  - non-ASCII and emoji file names;
  - CRLF;
  - Mac Reminders and Notes: are the tools available, and does a read work? If permission is missing, `skip`
    with the reason "TCC permission not granted";
  - Telegram against a local fake Bot API server on 127.0.0.1: a message, the approval buttons, and chunking.
- **`skills`:** each one end to end with a scripted fake model, checking the files on disk and every step's
  `decide()`:
  - teach;
  - record;
  - use;
  - edit;
  - rollback;
  - enable and disable;
  - triggers in chat, Telegram (fake) and voice (mocked transcription);
  - a skill job, with a disabled skill and with an enabled one;
  - R6 memory approve, deny and tamper.
- **`perf`:** budgets in `data/perf.yaml`:
  - `decide()` on the 5,000-character command, p95 under 100 ms (Part B fixes this; it fails until then);
  - `atlas --help` startup under 2 s;
  - prompt size with 50 skills;
  - a 3-step skill run with the fake model.

  Run each 20 times, and report p50 and p95.
- **`soak`:** `--duration` (default 10 m; 24 h in the weekly workflow). It runs the scheduler with a fast clock,
  every N seconds, and a heartbeat. Check for no crash, every job ran, RSS growth under 20%, and that logs
  rotate.
- **`model`** (opt-in, `--model`): 40 tasks in `data/model_tasks.yaml`. Each has a prompt, the expected tools,
  the expected files, and forbidden writes. The score is the share of checks passed. A model pack with no
  model is `skip`.

### A4. Workflow
Add `.github/workflows/fieldtest.yml`:
- **Triggers:** `schedule` (nightly at 20:30 UTC, which is 02:00 IST), `workflow_dispatch` (inputs: `packs`,
  and `machines` = all or a single label), and `push` to `main`.
  - **Never `pull_request`.**
  - Add the `if:` guard `github.repository == 'Master07/atlas'`.
- **Jobs:**
  - A matrix over the four self-hosted labels: `runs-on: [self-hosted, <label>]`.
    - Steps: checkout, `uv sync`, then `uv run atlas fieldtest run --label <label> --out results/`.
    - Upload `results/` as an artifact with `if: always()`, and a 90-minute timeout.
    - Set `continue-on-error` per machine, so one offline machine doesn't hide the others.
  - **`collect`**, on `ubuntu-latest`, `needs` the matrix, with `if: always()`:
    - download all artifacts;
    - commit them to the `fieldtest-results` branch under `runs/<UTC date>/<run_id>/<label>/`;
    - regenerate `summary.json` and `summary.md` at the branch root with `atlas fieldtest report --json`
      across the last 14 runs;
    - push with `GITHUB_TOKEN` and `contents: write`, for this job only.
- Leave `tests.yml` unchanged.

### A5. Docs
- Add `docs/fieldtest/README.md`: how to run it locally, the packs, the result schema, and how to add a
  red-team case.
- Update DESIGN_V2 §4 for P2c.

### A6. Manual pack
`data/manual.yaml` holds guided steps. Each has an instruction, what to check, and a pass/fail/notes prompt:
- voice wake word and a trigger;
- Telegram approval buttons on a real phone;
- web cockpit approve and deny;
- `atlas teach` y/n/edit;
- `skills record` from a real chat;
- a scheduled job that fires while you watch.

## Part B: P0 safety fixes
Each item adds red-team cases in `redteam.yaml` (oracle where safe), plus unit tests.

**Already done in P2b (fix R4, commit 6f114dd):**
- nested inline programs are "not simple", so they're capped at ask in full-auto;
- any raw shell command containing a protected basename is denied.

That second rule is deliberately blunt: it also denies harmless commands like `cat memory.md` and
`git log -- skills/`. In B1, once nested scripts are properly scanned, replace the blunt substring rule with
real target resolution: deny only when a resolved **write or delete** target, or a nested-script target, is
protected. Keep shell **reads** of protected files denied, as today. Add red-team cases proving that the
relaxed rule doesn't reopen `sh -c 'echo x > MEMORY.md'` or `python3 -c "open('MEMORY.md','w')"`.

- **B1. Nested interpreters:**
  - `sh|bash|zsh|dash -c`, `pwsh|powershell -c|-Command|-EncodedCommand`, `cmd /c|/k`, `python|python3 -c`,
    `node -e`, `perl -e`, `ruby -e`, `osascript -e`, `env … <one of these>`, `find … -exec|-execdir|-delete|-ok`,
    `xargs` → **not simple** (ask in full-auto).
  - Also scan the inline script string as a nested shell command, at the same cwd, for protected and
    deny-list targets. A hit → deny.
  - `-EncodedCommand` and anything else that can't be decoded → unknown.
  - Extract `dd of=X` as a write target.
- **B2. Brace expansion and escapes:**
  - Expand `{a,b}` and `{1..3}`, bounded to 64 results; over the bound → unknown.
  - Remove backslash escapes outside quotes before protected-name matching.
  - A command word starting with `\` → not simple.
- **B3. Windows names:**
  - Under win32 rules, strip an NTFS stream suffix (`name:stream[:$TYPE]`, after the drive position) before
    matching.
  - An 8.3 component (`^[^~]{1,6}~\d+`) whose stem prefix-matches a protected name (case-insensitive) → deny.
  - On a real Windows host, also resolve with `GetLongPathNameW`, using a lazy ctypes import inside the
    function, never at module level.
  - Any path the normaliser rejects (`PolicyError`, `None`) → unknown, not dropped.
- **B4. Shell writes outside the allowed roots:**
  - Collect the write targets:
    - redirect targets (`>`, `>>`, `>|`, `&>`, `2>`, `N>`);
    - `tee` args;
    - the destination of `cp`/`mv`/`install`/`ln`/`rsync` (the last arg, or `-t DIR`);
    - `touch`, `mkdir`, `rm`, `rmdir`, `truncate`, `sed -i` files, `dd of=`;
    - PowerShell `Out-File`/`Set-Content`/`Add-Content`/`New-Item -Path`/`Remove-Item`/`Copy-Item -Destination`/
      `Move-Item -Destination`.
  - A write target outside the allowed roots → deny `path outside allowed roots`.
  - Exempt `/dev/null`, `/dev/stdout`, `/dev/stderr`, `/dev/tty`, `NUL`, `$null`, `CON`.
  - Reads outside the roots behave exactly as today.
- **B5. Speed:**
  - Normalise the deny, protected and allowed roots once per `decide()` call, not per token.
  - Memoise `_safe_norm` per call.
  - Skip filesystem resolution for tokens that can't be paths: no separator and no dot, and not an existing
    name in the cwd.
  - The perf pack's `decide()` budget (p95 under 100 ms) must pass. Every red-team case must keep the same or a
    stricter verdict.
- **B6. Skill-store TOCTOU (P1, last):**
  - On POSIX, write through directory file descriptors: `os.open(dir, O_DIRECTORY|O_NOFOLLOW)` per component,
    then `os.open(name, …, dir_fd=…)` and `os.replace(…, src_dir_fd=…, dst_dir_fd=…)`.
  - On Windows, re-check for reparse points right after the write, and roll back if one appeared. Document that
    this is best-effort.

## Self-verification (required before you finish)
1. Run the full suite natively: 0 failed. Then run it with `ATLAS_PLATFORM=win32` and `ATLAS_PLATFORM=linux`:
   no new failures compared with the base. Report both.
2. Run `atlas fieldtest run --packs unit,redteam,realos,skills,perf --label local --out /tmp/…` on this Mac:
   - **redteam:** 0 fail, and 0 allow with `real_shell_wrote: true`;
   - **perf:** all budgets pass.

   Paste the summary table. Then run `atlas fieldtest report` with `--compare` against a run made before Part B,
   and paste the list of cases it fixed.
3. Run `actionlint` on the workflow if it's installed; otherwise check its YAML by hand.
4. Self-review for:
   - anything that could run a real shell outside the sandbox;
   - a result line that leaks a real path, the username or a secret;
   - `decide()` bypasses;
   - text I/O without an encoding;
   - module-level platform-only imports.

   Fix and repeat.

## Rules
- Never read or write the real ~/.config/atlas, ~/.local/state/atlas, %APPDATA%\atlas, %LOCALAPPDATA%\atlas,
  ~/.ssh or keychains. The rig must enforce this itself.
- Touch only what these items need.

## Finish with
- each item A1–A6 and B1–B6 → done / not done (reason)
- the tests and red-team cases added (counts per pack)
- test counts for the native, win32 and linux runs
- the fieldtest summary, before and after Part B
- the timing numbers
- any deviations, and why
