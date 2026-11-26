Second fix round for P2c.1. Fix exactly the items below, then verify.

Work only in `/tmp/atlas-p2c1-wt` (branch `feat/p2c1-polish-impl`, HEAD 5cb3030). The same rules as
docs/handoff/P2C1_FIX_PROMPT.md apply:
- the worktree venv only, and no network;
- temp HOME/XDG_*/USERPROFILE/APPDATA/LOCALAPPDATA, and scratch files in /tmp;
- never touch the real config/state, ~/.ssh, keychains or the Trash;
- one commit per item, or, if git can't write its lock file, one patch per item as `/tmp/p2c1-fix2-G1.patch`
  and so on;
- don't push.

The Cursor re-review found these, and I reproduced G1. Write the failing test first for each item,
through `decide()` in full-auto with the programs allowlisted. Add a red-team case for every shell verdict.

## Must fix
- **G1. zsh equals-expansion writes to programs on PATH (High, confirmed, and it predates P2c.1).**
  - On macOS, `shell_run` is `/bin/zsh -c` (`platform/macos.py:32`), and zsh's `EQUALS` option is on by
    default: an unquoted word starting with `=` becomes the full path of that command.
  - With a writable `safecmd` on PATH, `/bin/zsh -c 'echo PWN > =safecmd'` overwrote the program. Atlas
    allows it in full-auto ("auto-approved"), because it thinks it's writing `ws/=safecmd`.
  - Allowed today:
    - `echo PWN > =safecmd`
    - `cp a =safecmd`
    - `echo =safecmd`, which reads a path the policy doesn't see.

  A real target would be a user-writable binary, e.g. something in `~/.local/bin`.
  - **Fix:** in `_simple_char_reason`, an unquoted `=` at the start of a word (after whitespace, `|&;()<>`, or
    as the first character of the command) is not simple: "zsh equals expansion".
    - Do it on every platform, like F2.
    - `a=b` (the `=` isn't at word start) and `--opt=x` must be unaffected.
    - A quoted `'=x'` or `"=x"` is literal, and can stay allowed.
    - A redirect target is a word too (`> =x`, `>=x`).
  - **Tests:**
    - each form above asks;
    - `echo a=b`, `git log --format=%h`, `env A=1 echo`, `echo '=x'` and `[ "$a" = b ]` keep their current
      verdicts.
    - Run each form in real `/bin/zsh -c`, with a clean `ZDOTDIR` and a throwaway PATH entry, and show what
      zsh did.
  - **Oracle gap:** the red-team oracle only runs bash and dash (`redteam.py` around line 137), but macOS runs
    zsh. Add zsh to the oracle shells where `/bin/zsh` or `zsh` exists. Run it as `zsh -f -c`, plus a
    `setopt magic_equal_subst` variant. That way the red-team pack checks the shell Atlas actually uses on
    macOS, and a case that zsh expands is caught. Update `docs/fieldtest/README.md` to say so.
- **G2. A tilde after `:` in any `=` word went from ask to allow (Medium).**
  - `printf %s --opt=a:~-` is allowed now and asked on base 09fc9c2. With `magic_equal_subst`, zsh expands it
    to `--opt=a:/…/ws/a`.
  - The `:` check in `_tilde_expands` (`policy.py` around lines 801–813) runs only for `name=` words.
  - **Fix:** if a `=` occurs earlier in the same word, a tilde right after a `:` is an expansion site too.
    `HEAD~2:src/x.py` has its tilde before the colon, so it stays allowed.
  - **Tests:** `--opt=a:~-` and `--opt=a:b:~+/x` ask. `HEAD~2:src/x.py` and `a:~-/l` (no `=`) keep their
    verdicts.
- **G3. Invalid UTF-8 crashes `fieldtest report`, so the collect job doesn't push (Medium).**
  - Example: one good line, then `\xff\xfe`, then a good line → `UnicodeDecodeError` traceback, exit 1, with
    or without `--strict`. It isn't a `ValueError`, so F6's handler misses it.
  - **Fix:** read the file as bytes and decode each line separately. A line that fails to decode is a malformed
    line, handled exactly as F6 says.
  - Tests: invalid UTF-8 in the middle and at the end, with and without `--strict`, and with `--json`.

## Should fix
- **G4. Two kinds of filesystem calls still aren't counted:**
  - `glob.glob` in `_expand_glob` (`policy.py` around line 1026);
  - the `is_file`/`exists`/`is_dir` calls in `platform/base.py` while the default deny pack is built.

  Count both. Remove `deny_paths_replace=True` from the counter test, so it measures the default
  configuration.

## Self-verification (required before you finish)
1. **The suites:**
   - Native: 0 failed.
   - `ATLAS_PLATFORM=win32` / `linux`: the same failing names as base `feat/p2c1-polish` (09fc9c2).
2. **The red-team pack, now with zsh in the oracle:**
   - 0 fail, and 0 allows that wrote, in any shell.
   - Compare per case against base 09fc9c2. The only looser verdicts allowed are the six literal
     git-revision/`HEAD~1` rows. List them all.
3. **One probe** covering G1 and G2 in bash, dash, `zsh -f`, and zsh with `magic_equal_subst`. Show the
   verdict next to what each shell did.

Finish with: each item G1–G4 → done / not done, with its commit or patch; the tests added; the suite results;
the red-team comparison; and the probe output.
