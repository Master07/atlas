# Proposal: move the default workspace out of the denied config/state folder

- **Status:** proposal, for review. No code changed yet.
- **Branch:** `fix/p1-r1r2-ci` (PR #2), on top of `54f30fc`.
- **Found by:** the Windows verify run (`windows-verify-report.md`, smoke step) and a follow-up probe on a real Windows 11 host.
- **Severity:** High. With default settings on Windows, Atlas can't read, list, write or run commands in its own workspace. macOS is very likely affected the same way, but that hasn't been checked on a Mac.

## Summary

The default workspace is `<data_dir>/workspace`, where `data_dir()` is `platformdirs.user_data_dir("atlas")`.

On Windows and macOS, that folder is the same one Atlas protects as its own config/state folder, and that folder is on the default deny list. Every path tool and `shell_run` gate checks the deny list before the allowed roots, so the workspace being an allowed root doesn't help. Everything in it is denied.

Linux isn't affected: its data dir (`~/.local/share/atlas`) is separate from its config and state dirs.

## Evidence (real Windows host, `54f30fc`, `ATLAS_PLATFORM` unset, default `Settings()`, `include_cwd=False`)

Only `decide()` was called; no file was read or written.

```
platform     WindowsPlatform
data_dir     %USERPROFILE%\AppData\Local\atlas\atlas
workspace    %USERPROFILE%\AppData\Local\atlas\atlas\workspace
config_dir   %USERPROFILE%\AppData\Local\atlas
state_dir    %USERPROFILE%\AppData\Local\atlas
deny entries containing the workspace:
             %USERPROFILE%\AppData\Local\atlas          (primary config/state)
             %USERPROFILE%\AppData\Local\atlas\atlas    (legacy config/state, added in A2)
fs_read   deny  path is on the deny list: …\atlas\atlas\workspace\notes.txt
fs_list   deny  path is on the deny list: …\atlas\atlas\workspace
fs_write  deny  path is on the deny list: …\atlas\atlas\workspace\notes.txt
shell_run deny  path is on the deny list: …\atlas\atlas\workspace
```

`atlas doctor` on the same host shows the same workspace, inside the denied tree.

Code that writes the workspace directly, without going through `decide()` (for example the daily memory note in `agent/memory.py`), still works. That's why the problem doesn't show up as a crash: the agent just has every workspace tool call denied.

## Per-platform picture

| Platform | `user_data_dir("atlas")`, so the default workspace parent | Denied folder that contains it | Status |
|---|---|---|---|
| Windows | `%LOCALAPPDATA%\atlas\atlas` (platformdirs uses the appname as the author too) | `%LOCALAPPDATA%\atlas` (primary) and `%LOCALAPPDATA%\atlas\atlas` (legacy, A2) | **Confirmed** on a real host |
| macOS | `~/Library/Application Support/atlas` | `~/Library/Application Support/atlas`, which is `_library_dir()`, the macOS legacy config/state dir on the deny list | **Very likely**, from the code; not run on a Mac |
| Linux | `~/.local/share/atlas` | none (deny list has `~/.config/atlas` and `~/.local/state/atlas`) | Not affected |

## When it started

- **`main` (pre-P1):** `DEFAULT_WORKSPACE = ~/CommandCode/atlas/workspace`, which is in no deny list.
- **`b07f63b` "platform: add cross-platform layer and platformdirs config/state dirs":** the default became `<data_dir>/workspace` unless `~/CommandCode/atlas/workspace` already exists. At PR #1's base (`34aab87`), `config_state_dirs()` added `platformdirs.user_config_dir("atlas")` to the deny list on every platform. On Windows and macOS that's the same folder as `user_data_dir("atlas")`. So the default workspace has been denied on both since PR #1. It isn't a regression from PR #2's A2 commit; A2 only adds a second denied entry covering the same folder.
- **Why it wasn't noticed:**
  - Installs upgraded from `main` still have `~/CommandCode/atlas/workspace` and keep using it, because that path wins when it exists.
  - No test checks the default workspace against the deny list.
  - `data_dir()` uses host `platformdirs`, which ignores `ATLAS_PLATFORM` and, on Windows, the `LOCALAPPDATA` env var, so tests can't redirect it.

## Options

### A. Recommended: give the default workspace its own folder outside the config/state tree

The new default:

| Platform | New default workspace |
|---|---|
| Windows | `%USERPROFILE%\Atlas\workspace` |
| macOS | `~/Atlas/workspace` |
| Linux | unchanged: `$XDG_DATA_HOME/atlas/workspace`, default `~/.local/share/atlas/workspace` |

`_default_workspace()` would pick, in order:

1. `~/CommandCode/atlas/workspace`, if it exists (unchanged, for installs upgraded from `main`);
2. the new platform default above.

Old default workspace: if `<user_data_dir("atlas")>/workspace` exists **and holds files** on Windows or macOS, Atlas uses the new default and prints a one-line stderr notice, once, like the existing `_note_legacy_dir` notice:

```
atlas: your old workspace <path> is inside a protected folder and can't be used by tools;
       move it to <new path> (or set `workspace = "<path>"` in config.toml)
```

Atlas doesn't move files itself, so nothing is copied or deleted behind the user's back. `atlas doctor` would show the same line.

**Why A:**
- The deny list stays exactly as strict as it is. Nothing gets carved out of it.
- It puts the workspace in a visible place where people can find their notes, `MEMORY.md` and skills.
- It keeps the workspace apart from config, keys and logs, which was the point of R1 in DESIGN_V2: "policy-critical files live inside the writable workspace".
- Windows avoids `Documents`, because it's often redirected to OneDrive (it is on the test host). Syncing a workspace that holds `MEMORY.md` and daily notes to the cloud shouldn't happen by default.

**Cost:** a new folder in the home directory on Windows and macOS.

### B. Deny specific files instead of the whole config/state folder

Keep the current location, but replace the folder entries in the deny list with the files inside them: `config.toml`, `.env`, `sessions.db`, `approvals.log`, `security-log.jsonl`, `jobs.log`, `heartbeat.log`, `job_approvals.json`, the scope file, and so on.

- **Upside:** no move.
- **Downside:** the list needs upkeep. Any new file Atlas writes to config/state is unprotected until someone remembers to add it, so the default fails open. The workspace would also still sit right next to the keys and logs. **Not recommended.**

### C. Exempt the workspace when it sits inside a denied Atlas folder

Change the deny check so a path inside `settings.workspace` is allowed even when a denied folder contains it.

- **Upside:** smallest diff.
- **Downside:** it adds a hole to the most security-relevant check. A user (or an injected config) who sets `workspace` to a denied folder such as `~/.ssh` would then open it up, unless more special cases are added. It also keeps the workspace next to the files R1 was meant to separate it from. **Not recommended.**

## Plan for option A (if approved)

Two commits on `fix/p1-r1r2-ci`. Each item gets a failing test with the exact repro first, then the fix.

**Commit 1: invariant test**

`tests/test_default_workspace.py`, parametrized over `darwin`, `win32` and `linux` with a temp `HOME`/`USERPROFILE`/`LOCALAPPDATA`/`APPDATA`:
- `Settings().workspace` is not within any `effective_deny_paths()` entry;
- `decide()` gives `fs_read`, `fs_list`, `fs_write` and `shell_run` in the default workspace something other than deny;
- `~/CommandCode/atlas/workspace`, if it exists, still wins;
- an old `<user_data_dir>/workspace` with files triggers the notice once and is not used;
- an empty old workspace folder triggers no notice.

On the current code these fail for `win32` and `darwin`.

**Commit 2: fix**

- `platform/base.py`:
  - Add `workspace_dir()` per platform, computed from the effective platform and env vars (not host `platformdirs`), so tests and `ATLAS_PLATFORM` behave.
  - Keep `data_dir()` only for finding the old workspace.
  - Add `_note_old_workspace()`.
- `config.py`: `_default_workspace()` uses the order above.
- `cli.py doctor`: print the notice when it applies.
- `DESIGN_V2.md` §1.5: replace "default to `<data_dir>/workspace`" with the per-platform table, and add a §1.6 line saying the default workspace must never be inside the deny list.

**Then:** full suite on this Windows host, push, and CI on all three operating systems (Auto-fix is on for PR #2).

## Questions for the reviewer

1. **Folder name:** `~/Atlas/workspace` or `~/atlas/workspace`? The capitalised form matches how desktop apps usually name user-facing folders on Windows and macOS. Linux keeps the XDG path either way.
2. **Linux:** leave it on XDG, as proposed, or use `~/Atlas/workspace` everywhere for consistency?
3. **Old workspace with files:** notice only, as proposed, or offer `atlas workspace migrate` to move it with confirmation? A migrate command could be a follow-up.
4. **macOS:** someone with a Mac should run the repro above (`Settings()` → `decide()` on the default workspace) to confirm before or with the fix. CI will also cover it through the invariant test.
5. **Scope:** fold this into PR #2, as proposed, or a separate PR on top? It touches the same files as A2.

## Out of scope

- Workspaces set explicitly with `workspace = …` in config are unaffected by all three options.
- Option A doesn't change the deny list, the protected-paths list or any shell rule.
- The `decide()` slowdown on long commands (path tokens) is an existing follow-up and unrelated.
