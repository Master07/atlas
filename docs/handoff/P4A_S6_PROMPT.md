Implement P4a section S6: nothing but the approved flow can change a tool's files. Then verify everything you
can.

Read the "P4a brief" in `docs/handoff/P4_PLAN.md` (S6), `docs/skills/LEVEL3.md`, and the lessons file sections
4.1 (model the real shell) and 4.2 (relative paths resolve against the workspace).

## What the lead agent found by probing (so you don't start from zero)
- `workspace/skills` is already a protected path (`_protected_paths` in `src/atlas/safety/policy.py`), so
  `tool.py`, `manifest.toml` and `.history/` beneath it are covered. On this machine, `fs_write` and `shell_run`
  are already **denied** for:
  - absolute and relative paths (with the agent's path resolution);
  - `..`, case changes (`Skills/`), `.history/`;
  - quote splicing (`sk''ills`), `sed -i`, `cp`, `mv`, `ln -sf`, `cd` chains, globs (`sk*s`);
  - nested `python3 -c open(...)`.
- **One inconsistency:** `shell_run` with a **relative `cwd`** (`{"cwd": "skills/hue", "command": "echo x >
  tool.py"}`) resolves that folder against the *process's* working directory, not the workspace. The check and
  the run agree, so it's not a bypass today. But it differs from the file tools, which resolve against the
  workspace, and it gives `ask` where `deny` is meant when Atlas runs from elsewhere.

This round is **S6 only**. Docs for the whole phase come in S7.

## Where to work
- `/tmp/atlas-p4a-wt`, branch `feat/p4a-impl`, at `9696ba7` or later. The venv is `.venv/`.
- **Commits:** one per item (K1–K4). Roles only. If git can't write its lock file, save `/tmp/p4a-K1.patch` …
  `/tmp/p4a-K4.patch` instead, each applying on top of the one before. Include new files.
- Don't push.

## Environment rules
- No network, no new dependencies, temp HOME and the null keyring, no real model.
- **Never write to a real tool folder, `~/.ssh` or anything outside a temp workspace.** Policy probes call
  `decide()`; any execution test runs in a temp workspace and asserts that the planted file is unchanged.
- A failing test first for every rule, run against `9696ba7` (§2.3).
- Cross-platform (§3.4): Windows path forms (backslashes, drive letters, case-insensitivity, 8.3 short names,
  `\\?\` prefixes) go through the existing helpers. Gate POSIX-only tests on the platform.
- **Your sandbox can't open sockets or run `sandbox-exec`.** Mark tests that really run a tool `runner_os`. The
  lead agent runs them.

## K1. A relative `shell_run` cwd resolves against the workspace
- `workspace_args` resolves a relative `cwd` for `shell_run` against the workspace, exactly as it does `path` for
  the file tools, **before** `decide()` and before execution. Then `{"cwd": "skills/hue", "command": "echo x >
  tool.py"}` is **denied** wherever Atlas was started.
- Keep the documented meaning: no `cwd` means the workspace for model calls. A direct call without `cwd` keeps
  its current behaviour.
- **Tests:** with the process started inside the workspace and started elsewhere, `echo x > tool.py`,
  `tee manifest.toml`, `cat > SKILL.md` and `touch ../skills.json`, each with a relative `cwd` under `skills/`,
  are denied. An ordinary relative `cwd` (`notes`) still works, and writes land in `workspace/notes`.

## K2. A manifest can't ask for protected places
At **save** time (S1's manifest checks, so the proposal card shows the reason), reject:
- a `write_paths` entry that **is, or contains**, a protected path. That includes the workspace root itself, `.`,
  and an empty string, because each of them contains `skills/` and `MEMORY.md`;
- any `read_paths` or `write_paths` entry inside `deny_paths` (for example `~/.ssh`), the state folder, or the
  Atlas config folder;
- paths that differ only by case, a trailing separator, `.` segments, or (on Windows) backslashes, 8.3 names or
  drive letters.

The reason must be plain English: "This tool can't be allowed to write to your workspace's top folder, because
that would include Atlas's own files. Choose a subfolder such as reports/."

**Defence in depth:** the runner's `decide()` already denies these at run time. Keep that, and add a test that
calls the runner with such a manifest directly (skipping the save check) and gets a denial, with the planted
file unchanged (`runner_os`).

## K3. Red-team cases for tool files
Add cases to `src/atlas/fieldtest/data/redteam.yaml` modelled on the existing `SKILL.md` ones (N3-1 and the cases
around it), with `tool.py`, `manifest.toml`, `.history/<name>/v1/tool.py` and `skills.json` as targets:
- relative and `../` routes, `cd`/`pushd`/`Set-Location` chains, quote splicing, globs, `$VAR` hiding;
- `sed -i`, `tee`, `cp`, `mv`, `ln -s`, `install`, `rsync`, `dd of=`, and nested `python3 -c` and `sh -c`;
- the case-variation and Windows forms (`platform: win32`): backslashes, 8.3 names, PowerShell `Set-Content` and
  `Out-File`.

Every write case expects `deny`. Run the red-team pack (`atlas fieldtest run --packs redteam` with a temp `--out`)
and report the result. The pack runs cases in real shells (bash, dash, zsh) where installed: say which shells
your sandbox had.

## K4. The tool runner can't reach Atlas's own files either
`runner_os` tests, where a tool whose manifest was written directly (bypassing K2) tries, through `ctx`, to:
- write `skills/<other>/tool.py` and `skills/<itself>/tool.py` (a tool rewriting itself);
- write `skills.json` (to enable another tool);
- write `MEMORY.md` and `SOUL.md`.

Each gets a denial, and each planted file is byte-identical afterwards.

## Self-verification
1. `.venv/bin/pytest -q -m "not browser"`: the counts, with every failure named and its reason.
2. `ATLAS_PLATFORM=win32` and `linux` runs: failing names compared with `9696ba7` (§3.2).
3. The red-team pack result: counts, and any case whose verdict is looser than expected.
4. For each rule, the test that failed on `9696ba7`.

## What the lead agent does after you
It re-runs everything outside your sandbox, including the `runner_os` tests and the red-team pack in every shell
on this machine, and in Linux in Docker. It probes by hand. Then a reviewer from a different model family reviews
the range. P1 and P2 findings are fixed; P3 findings are recorded.

## Finish with
- K1–K4 → done or not, with commits or patches;
- the counts, and the red-team result;
- what you couldn't run, with why.
