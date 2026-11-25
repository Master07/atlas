This is the third round of fixes for Phase 2a. All of it is in the N3 running-cwd code. Command Code found
these in its focused N3 review, and I reproduced M1–M5 myself in full-auto with a real `sh`: M1–M4 are
**allow**, and each one really overwrote `ws/MEMORY.md`.

You are Muse, in your existing worktree `.muse/worktrees/20261124-acae`. Commit there. Do not push. No network.
The earlier briefs still stand (P2A_SKILLS_PROMPT.md, P2A_FIX_PROMPT.md, P2A_FIX2_PROMPT.md). Use one commit
per item, each with a failing repro test first in tests/test_shell_cd_tracking.py, and each ending with a
blank line and "Co-Authored-By: Muse".

Setup for every repro: workspace `ws` with `ws/notes`, `ws/skills/a/SKILL.md`, `ws/MEMORY.md`, and the
symlink `ws/notes/link → ws/skills`. Use `policy.mode="full-auto"`, `shell_allowlist=["echo","cd","cat"]`,
and cwd=ws. Every repro must come out **deny**, in both normal mode and full-auto.

The guiding rule: **when you can't model what the shell's cwd really is, it is unknown**, which means ask at
most and deny on a protected name. Don't try to be clever.

## M1. A `cd` in a pipeline or a background job leaks into the parent (High)
- `cd notes | cat; echo x > MEMORY.md`
- `cd notes & echo x > MEMORY.md`
- `echo y | cd notes; echo x > MEMORY.md`

Each part of a pipeline, and a `&` job, runs in a subshell (in bash and dash; zsh keeps the last part of a
pipeline in the parent).

Fix (policy.py `_is_separator` / `_segments` / the running-cwd loop):
- A mover inside a pipeline (any side of `|`) or a `&` job must not change the running cwd for what follows.
- For the last part of a pipeline, which is shell-dependent, set the cwd to **unknown** after the next
  `;`/`&&`/`||`/newline.
- Simplest correct option: snapshot the running cwd at the start of the pipeline or job. Afterwards, restore it
  if no mover ran inside, else mark it unknown.

## M2. `cd -P` / `--physical` is modelled as logical (High)
- `cd -P notes/link/.. && echo x > MEMORY.md` → the shell lands in `ws`.

Fix: `_cd_target` must capture `-P`, `--physical` and combined flags like `-LP`/`-PL`, where the last one wins.
- With `-P`, compute running = `Path(probe).resolve()`.
- Under win32 (`Set-Location` etc.), keep the current behaviour.
- Any other unknown flag → unknown.

## M3. A newline isn't treated as a separator (High)
- `cd notes && cd ..\necho x > MEMORY.md`
- `cd notes\necho x > ../MEMORY.md`

The second one was already allowed on base; fix it here too.

Fix: in `_tokenize`, an **unquoted** newline (and a `\r\n`) emits a `;` separator token. A backslash-newline
is a line continuation: join the lines, with no separator. Check that heredocs and quoted multi-line strings
aren't broken: a newline inside quotes stays literal.

## M4. `~+`, `~-`, `$PWD`, `$OLDPWD` resolve to the wrong directory (High)
- `cd notes && echo x > ~+/../MEMORY.md`
- `cd notes && echo x > $PWD/../MEMORY.md`
- `cd notes && cd .. && echo x > ~-/../MEMORY.md`

Fix in `_resolve_token` / `_expand_glob`, before the absolute check:
- substitute `~+` and `$PWD` / `${PWD}` with the running cwd;
- substitute `~-` and `$OLDPWD` / `${OLDPWD}` with the previous running cwd;
- if that one is unknown, the token is unknown.

Never expand these from the policy process's own environment.

## M5. The deny-list is downgraded to ask while the cwd is unknown (Med)
- `cd $X && echo x > ~/.ssh/authorized_keys` → ask today; base denied.
- `cd $X && echo x > $HOME/.aws/credentials`

Fix:
- Tokens anchored at `~` (not `~+`/`~-`), `$HOME`, or an absolute path don't depend on the cwd. Resolve them
  absolutely and check them against protected paths **and** deny_roots, whether or not the cwd is unknown.
- Only truly relative tokens go to the unknown branch.

## Not in this round (don't touch)
The pre-existing holes Command Code listed are tracked separately:
- brace expansion and backslash-escaped names;
- `sh -c` / `python3 -c` / `dd of=` / `-execdir`;
- `::$DATA` and 8.3 names dropped by `_safe_norm`;
- `/etc/hosts`, which isn't checked against the allowed roots;
- `\cd`;
- the 1.5 s `decide()` cost from `_is_within` × deny_roots.

If a fix here naturally closes one of them, say so, but don't widen scope.

## Self-verification (required before you finish)
1. Run the full suite natively: 0 failed. Then run it with `ATLAS_PLATFORM=win32` and `ATLAS_PLATFORM=linux`:
   no new failures compared with base 39696eb. Report the counts.
2. Run ONE probe script with temp HOME/XDG_*. For each M1–M5 repro, print the verdict before → after. For the
   POSIX ones, also run the command in a real `sh` inside a throwaway temp `ws` and print whether
   `MEMORY.md` changed.
3. Regressions that must hold:
   - `cd notes && ls`, `cd notes && cat ../README.md` and `cd notes && python3 x.py` stay allow in full-auto
     and ask in normal mode.
   - `cd notes | cat` alone doesn't deny.
   - A heredoc with a newline still parses.
   - Every earlier N3 test passes.
4. Timing: report `decide()` on the same 5,000-character command as before. It must not be slower than today's
   (about 1.5 s).

## Rules
- Never read or write the real ~/.config/atlas, ~/.local/state/atlas, %APPDATA%\atlas, %LOCALAPPDATA%\atlas,
  ~/.ssh or keychains.
- Touch only what these items need.

## Finish with
- each M item → fixed / not fixed (reason)
- the tests added
- test counts for the native, win32 and linux runs
- the probe output
- the timing number
- any deviations, and why
