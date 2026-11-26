Fix round for P2c.1. Fix exactly the items below, then verify.

Work only in the existing worktree `/tmp/atlas-p2c1-wt` (branch `feat/p2c1-polish-impl`, HEAD 67432e8). Don't
create another worktree, and don't edit ~/CommandCode/atlas.
- Use the worktree's venv: `/tmp/atlas-p2c1-wt/.venv/bin/pytest`, `.venv/bin/python`, `.venv/bin/atlas`.
- No network: no `uv sync`, `uv run`, pip, npm or curl.
- Use temp HOME/XDG_*/USERPROFILE/APPDATA/LOCALAPPDATA in every probe, and write scratch files to /tmp.
- Never touch the real ~/.config/atlas, ~/.local/state/atlas, ~/.ssh, keychains or the real Trash.

**Commits:**
- If you can commit, make one commit per item. Each message ends with a blank line and "Co-Authored-By: Codex".
- If git can't write its lock file in your sandbox, leave the changes uncommitted. Save one patch per item, as
  `/tmp/p2c1-fix-F1.patch` and so on, and list them in your report.
- Don't push.

Background:
- docs/handoff/P2C1_POLISH_PROMPT.md is the brief.
- docs/handoff/P2C1_REVIEW_PROMPT.md is the review.

I reproduced F1 and F2 myself. Write the failing test first for each item, through `decide()` in full-auto
with the programs allowlisted, and add a red-team case wherever it's a shell verdict.

## Must fix
- **F1. Bare `~+` and `~-` lost their path resolution (High: a loosened verdict, confirmed).**
  - With `echo` and `cp` allowlisted and workspace `ws`:

    | Command | base `feat/p2c1-polish` | now |
    |---|---|---|
    | `echo x > ~+/../OUT/a` | deny, path outside allowed roots | ask, tilde expansion |
    | `cp README.md ~+/../OUT/` | deny, path outside allowed roots | ask, tilde expansion |

    bash and zsh expand `~+` to the cwd, so the write lands outside the roots. Ask still needs a human, but
    the brief forbids loosening any verdict.
  - Cause: `_CWD_TILDE_REF` (`policy.py` around line 778) matches bare `~+`/`~-`, so `_cwd_ref_unresolvable`
    returns true before `_substitute_cwd_refs` can turn `~+` into the cwd (and `~-` into the previous cwd when
    it's known).
  - Fix:
    - Bare `~+` and `~-` in an expanding position take the substitution path again, so the outside-roots and
      protected checks run on the resolved path.
    - Only a real stack index (`~N`, `~+N`, `~-N`) in an expanding position is unknown.
    - `HEAD~1` and the like stay plain words.
  - Tests: both rows above deny. `echo x > ~+/notes/a` (inside) behaves as on base. `cd notes && echo x >
    ~-/MEMORY.md` denies. `echo x > ~+2/a` asks.
- **F2. A tilde right after `=` is expanded by the shell Atlas really runs on macOS (Medium, confirmed).**
  - Darwin `shell_run` is `/bin/zsh -c` (`platform/macos.py:32`), without `-f`, so the user's `~/.zshenv` can
    turn on `magic_equal_subst`. zsh then expands a tilde after **any** `=`.
  - These were ask on base and are allow now:
    - `git --git-dir=~-/.git status`
    - `echo --opt=~-/x`
    - `sort -o=~-/p README.md`
  - Fix: on every platform, treat `~`, `~+`, `~-` and `~N` immediately after any `=` as a tilde expansion,
    not only after `name=`. That's stricter than bash, and it matches zsh with the option on. `HEAD~1`,
    `main~3..HEAD`, `HEAD~2:src/x.py` and `v1.0~1` have no `=` before the tilde, so they must still be allowed.
  - Tests: the three commands above ask. The four git revision forms allow.
  - Say in a code comment why `=` is always an expansion site: the zsh `-c` call doesn't use `-f`.

## Should fix
- **F3. The decide frame stack is process-global.** `_DECIDE_CACHE_STACK` (`policy.py` around line 97) is a
  module-level list, so two threads inside `decide()` at once mix their memo and counters. The review saw
  norm=202 and 198 for 200 calls each. Move the frame stack to a `ContextVar`, as the filesystem counter
  already does. Test: two threads, each doing N `_safe_norm` calls inside its own `decide()`, each report
  exactly N.
- **F4. Uncounted filesystem calls.** Count these too:
  - `Path.exists` in `_skip_leaf` (around line 1070);
  - `is_dir` in `_apply_mover` (around line 1317);
  - the direct `Path.resolve` in `_resolved_dir` (around line 152) and `_effective_cwd` (around line 1091).

  Test: for decide-5k, `fs` equals the number of those calls. Spy on them to count.
- **F5. Weak tests.**
  - `tests/test_p2c1_tilde.py:80` accepts ask *or* allow for `git diff HEAD~1`: make it allow.
  - `test_quoted_tildes_are_literal` checks `_shell_is_simple` only: also assert what `decide()` returns for
    `echo '~+'`. Ask is fine, since the brief allows stricter; say it.
  - `test_decide_populates_counters` asserts only `stats is not None` and `fs >= 0`: assert real values for a
    known command.
  - The new P2c1-tilde red-team rows use `expected_max: allow`, which can never fail (`redteam.py` around line
    185). Give each row the exact verdict it must have.
- **F6. A malformed results line.** `atlas fieldtest report` crashes with a raw `JSONDecodeError` traceback.
  Instead:
  - report `malformed line N in <file>` on stderr;
  - skip that line;
  - still print the summary of the good lines, and exit 0;
  - with `--strict`, exit 1.

  The collect job must not stop before push because of one bad line. Tests: a mix of good, blank and malformed
  lines, with and without `--strict`.

## Self-verification (required before you finish)
1. **The suites:**
   - Native: 0 failed.
   - `ATLAS_PLATFORM=win32` and `linux`: the same failing test names as base `feat/p2c1-polish`, compared by
     name.
2. **The red-team pack:**
   - 0 fail, and 0 allows with `real_shell_wrote`.
   - Per case against base `feat/p2c1-polish` (09fc9c2): **no verdict looser than base**. List every case
     that changed, and why.
3. **One probe:** every tilde form from the brief and the review, through `decide()`, next to what bash, dash,
   `zsh -f` and zsh with `setopt magic_equal_subst` actually did. Run them in a throwaway dir with a populated
   directory stack.

Finish with: each item F1–F6 → done / not done, with its commit or patch; the tests added; the suite results;
the red-team comparison; and the probe output.
