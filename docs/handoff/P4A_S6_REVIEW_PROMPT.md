Review P4a section S6, which protects tool files, for security and correctness. **Read-only: don't edit, commit
or push anything.** You're in a throwaway copy, and anything you write there is discarded.

## What to review
- The range `1a9bcc9..HEAD`:
  - K1: a relative `shell_run` cwd resolves against the workspace;
  - K2: a manifest can't name protected places;
  - K3: red-team cases for tool files;
  - K4: the runner can't reach Atlas's own files.
- The spec: `docs/handoff/P4A_S6_PROMPT.md`. Background: `src/atlas/safety/policy.py` (`_protected_paths`, the
  shell scanner), `src/atlas/tools/paths.py` (`workspace_args`), `src/atlas/skills/manifest.py`.

## Already verified by the lead agent
- The patches match the builder's tree.
- The 16 `runner_os` tests pass natively with the real macOS sandbox.
- A relative `cwd` of `skills/hue` is now denied wherever Atlas starts, while `notes` still works.
- Before S6, `fs_write` and `shell_run` were already denied for absolute and relative paths, `..`, `Skills/` case
  changes, `.history/`, quote splicing, `sed -i`, `cp`, `mv`, `ln -sf`, `cd` chains, globs and nested
  `python3 -c`.

## What to look for, most important first
1. **Any way to change a tool's `tool.py`, `manifest.toml`, `.history`, or the enabled-state file
   (`skills.json`) other than `SkillStore` through an approved proposal:**
   - `fs_*`, `shell_run`, or a `learned_` tool's `ctx` calls;
   - shell constructs the scanner may not model: here-docs, process substitution, `eval`, `$(…)`, backticks,
     `xargs`, `find -exec`, `env`, aliases and functions, `IFS` tricks, brace expansion, `~user`, `=cmd`,
     `magic_equal_subst`, symlinks created first and written through later, and hard links;
   - the Windows forms: 8.3 names, alternate data streams (`tool.py:stream`), `\\?\`, UNC, case, trailing dots and
     spaces;
   - a two-step: create a symlink in an allowed folder, then write through it.
2. **K1:** does any path still resolve `cwd` against the process directory, so that the check and the run
   disagree? What about a `cwd` that is itself a symlink?
3. **K2:**
   - can a manifest name a protected place through an alias: case, `.` segments, `~` forms, symlinks, a
     relative path that climbs out, Unicode look-alikes, NFC versus NFD?
   - are the reasons plain English?
4. **K4:** do any of the runner's `ctx` paths skip `decide()`?
5. **Regressions:** do ordinary relative-`cwd` shell commands and normal tools still work?

## Rules
- **Reproduce every finding** with `decide()` probes, or by running in a temp workspace. Assert that planted files
  are unchanged. Never touch real tool folders, `~/.ssh` or anything outside a temp folder.
- Use a temp HOME and the null keyring. No network and no real model.
- **Severity by what the finding adds** (lessons file §2.1c):
  - **P1:** a tool's files or enabled state can be changed without the approved flow;
  - **P2:** needs an unusual setup;
  - **P3:** hardening.

  The stop rule: P1 and P2 get fixed; P3 is recorded.
- Name roles only, never model or product names.

## Finish with
- the findings, each with its severity, repro, output and suggested fix;
- what you found sound;
- your verdict: whether S7 (docs) and the P4a merge can proceed.
