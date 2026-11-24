Implement option A from docs/reviews/P1_DEFAULT_WORKSPACE_PROPOSAL.md. The user has **approved** it. You are
Claude Code on the Windows laptop. Work on branch `fix/p1-r1r2-ci`: `git pull` first, then commit there and
push to `origin fix/p1-r1r2-ci` only.

## Reviewer decisions (answers to the proposal's questions)
1. Folder name: **`~/Atlas/workspace`** on Windows (`%USERPROFILE%\Atlas\workspace`) and on macOS.
2. Linux: **keep XDG**: `$XDG_DATA_HOME/atlas/workspace`, default `~/.local/share/atlas/workspace`.
3. Old workspace with files: **notice only**, once per process, and in `atlas doctor`. No automatic move.
   `atlas workspace migrate` is a later follow-up, not part of this change.
4. macOS is **confirmed** on a Mac. With a fresh HOME and no `~/CommandCode/atlas/workspace`, `Settings().workspace`
   is `~/Library/Application Support/atlas/workspace`. fs_read, fs_list, fs_write and shell_run there are all
   `deny: path is on the deny list`, on both base 34aab87 and f950829.
5. Scope: **fold it into PR #2**, as the two commits in the proposal's plan.

## Extra requirements
- The invariant test must also run with the `ATLAS_PLATFORM` override on a host of a different OS. Compute
  the path from the effective platform and env vars (USERPROFILE/HOME, XDG_DATA_HOME), never from host
  platformdirs.
- The new default must not be in `effective_deny_paths()` or the protected-paths list, and must not contain
  any of them. Only the files that are meant to be protected inside the workspace stay protected:
  IDENTITY/SOUL/USER/MEMORY.md, skills/, scope.txt, and the logs.
- A workspace set explicitly with `workspace = ...` in config, and an existing `~/CommandCode/atlas/workspace`,
  must behave exactly as before. Add a test for each.
- If an explicitly configured workspace is inside a deny path, `atlas doctor` should warn (one line). Don't
  change the policy.
- Don't create the folder at import time. Create it lazily, wherever the workspace is first written today.
- Update docs/USER_GUIDE.md as well if it mentions the default workspace location.
- Include the proposal's original Windows repro as a test, and add the macOS one.
- Commit messages end with a blank line and "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>".

## Done when
- `uv run pytest -q -m "not browser" -p no:cacheprovider` on Windows: 0 failed.
- On this Windows host, with a temp USERPROFILE/HOME and default `Settings()`, decide() for
  fs_read/fs_list/fs_write/shell_run in the default workspace is ask or allow, never deny. Print the
  evidence.
- Pushed, and CI is green on macOS, Windows and Ubuntu.

Finish with:
- the commits
- the tests added
- the Windows test counts
- the probe output
- the CI result
