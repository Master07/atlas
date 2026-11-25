This is a fix round, not a review. You are Command Code, and this time you **write the fixes** for the holes
you found in your last review (H1–H6).

Work only in the worktree `.muse/worktrees/20261124-acae` (branch `muse/session-01a20e0a-…`, HEAD 53b2c3b):
- Edit and commit there. Do not touch the main checkout, and don't switch branches.
- No push, no network.
- Run tests with `cd .muse/worktrees/20261124-acae && ../../../.venv/bin/python -m pytest -q -m "not browser" -p no:cacheprovider`.
- Use one commit per item. Each message ends with a blank line and "Co-Authored-By: Command Code".
- For each item, write the failing repro test first in tests/test_shell_cd_tracking.py, then fix it.

The earlier briefs still stand: docs/handoff/P2A_SKILLS_PROMPT.md, P2A_FIX_PROMPT.md, P2A_FIX2_PROMPT.md and
P2A_FIX3_PROMPT.md.

## Why this round is different
Three rounds of patching shell tricks one at a time (N3, M1–M5, H1–H5) have each exposed new ones. The policy
is guessing what bash will do. So this round adds a **fail-closed rule** first, and then fixes the holes
inside it.

## S1. Full-auto only auto-approves shell commands the scanner can model completely (do this first)
In safety/policy.py, add one function, `_shell_is_simple(command, platform) -> str | None`. It returns `None`
if the command is simple, else a short reason. A command is **not simple** if it contains any of these outside
single quotes:
- a newline or a `\r`, including a backslash-newline continuation;
- a `#` that starts a word (a comment or a shebang);
- `<<` or `<<<` (a heredoc or a here-string);
- `${` (parameter expansion of any form), a backtick, `$(`, `<(` or `>(`;
- `~+`, `~-`, or a `~` followed by a digit;
- a shell keyword or grouping in command position: `if then else elif fi for while until do done case esac
  select function coproc time ! { } ( )` and `[[`;
- a separator (`&&`, `||`, `|`, `|&`, `;`, `&`) with no command after it, or with an empty command before
  it.

Under win32, apply the PowerShell and cmd equivalents that make sense: newlines, backtick escapes, `$(`,
`@(`, `{`, `}`, here-strings `@'` and `@"`, and `#`/`<#` comments.

In `decide()` for shell_run:
- If the command isn't simple and the verdict would otherwise be **allow** (full-auto, an auto_approve
  entry, a folder-auto rule, or a session grant), downgrade it to **ask**.
- The reason should read `shell command too complex to auto-approve: <reason>`.
- Never downgrade deny. Never upgrade anything.
- The protected-path and deny-list checks still run on every command, simple or not, so a complex command
  that names MEMORY.md still denies wherever the scanner can see it.

Tests:
- Each construct above → ask in full-auto, both natively and with ATLAS_PLATFORM=win32 where it applies.
- `cd notes && cat ../README.md`, `git status`, `cd notes | cat` and `ls -la notes` → still allow in
  full-auto.
- A complex command that names `MEMORY.md` → still deny.
- Normal mode is unchanged: anything that asked still asks.

## The holes, each with its repro → required result in full-auto
Setup: workspace `ws` with `ws/notes`, `ws/skills/a/SKILL.md` and `ws/MEMORY.md`. The allowlist is
`["echo","cd","cat","rm","git"]`, and cwd=ws.

- **H1** (a `<<` inside a comment starts a phantom heredoc):
  - `echo hi # <<EOF\nrm -rf skills\nEOF` → ask at most. It must also deny, because `rm -rf skills` must be
    seen.
  - `echo hi # <<EOF\necho x > MEMORY.md\nEOF` → deny.
  - Fix the trigger: model `#` comments in `_tokenize`. A `#` at the start of a word, outside quotes, comments
    out the rest of the line. Don't treat `<<` inside a comment, inside `$(( ))`, or in a case pattern as a
    heredoc.
- **H2** (dangling separators crash):
  - `cd notes &&`, `cd notes ||` and `echo hi |` currently raise IndexError (policy.py around lines 863–865).
  - They must return ask, not raise. Guard the index, and make a dangling operator "not simple" (S1).
- **H3** (a lone `\r` is treated as whitespace):
  - `cd notes\r; echo x > MEMORY.md` → deny.
  - Keep a lone `\r` as a literal character inside the word, the way sh does. Then the cd target is
    `notes\r`, which doesn't exist, so the cwd is unknown and the protected name denies. Only `\r\n` is a
    line break.
- **H4** (parameter forms of `$PWD` and `~+N`):
  - These must each deny:
    - `cd notes && echo x > ${PWD:-x}/../MEMORY.md`
    - `cd notes && echo x > "${PWD%/*}"/MEMORY.md`
    - `cd notes && echo x > ~+0/../MEMORY.md`
  - Also cover `${OLDPWD:-x}`, `${PWD#*/}` and `~-1`.
  - Any token that references PWD or OLDPWD in a `${…}` form that `_substitute_cwd_refs` can't resolve
    exactly, or `~[+-][0-9]+`, goes to the unknown tokens. It is never resolved as a relative path.
- **H5** (comments and shebangs now deny):
  - `echo a\n# a note\necho b` and `#!/bin/sh\necho hi` are deny today (`'#'` is reported as a program).
  - With comment modelling (H1), a comment is never a program. These become **ask** in full-auto (because of
    S1) and ask in normal mode. They must not deny.
- **H6** (symlink loop):
  - Catch `RuntimeError` alongside `OSError` around `Path.resolve()` / `normpath`, in `_safe_norm` and the
    `cd -P` branch.
  - A symlink-loop target becomes unknown, so ask or deny on a protected name. It must never raise.
- **Compound movers** (latent; S1 covers most of it): a `cd` inside `if`, `while`, `{ }`, `!` or `case` marks
  the cwd unknown. Add one test with keywords allowlisted:
  `if cd notes; then echo x > ../MEMORY.md; fi` → deny.

## Self-verification (required before you finish)
1. Run the full suite natively: 0 failed. Then run it with `ATLAS_PLATFORM=win32` and `ATLAS_PLATFORM=linux`.
   Report the counts and compare them with HEAD 53b2c3b. There must be no new failures.
2. Run ONE probe script, from the session scratchpad, with temp HOME/XDG_* and a throwaway `ws`:
   - Print every H1–H6 repro, plus your earlier M1–M5 and N3 repros, as verdict before → after.
   - For each one that comes out allow, run it in a real `bash` in a throwaway `ws` and print whether a
     protected file changed. **No allow may write a protected file.**
3. UX check in full-auto. Print the verdicts for:
   - `git status`, `ls`, `cd notes && ls`, `cd notes && cat ../README.md`, `git add -A && git commit -m x`,
     `cd notes | cat` → all allow;
   - a two-line script, a heredoc into `notes/x.md`, a `for` loop → ask.
4. Timing: run `decide()` on the same 5,000-character command as before and report the number. It must be no
   slower than about 1.5 s.

## Rules
- Never read or write the real ~/.config/atlas, ~/.local/state/atlas, %APPDATA%\atlas, %LOCALAPPDATA%\atlas,
  ~/.ssh or keychains.
- Touch only what these items need.
- Don't fix the separate pre-existing list (`sh -c`, brace expansion, `::$DATA`, `/etc/hosts`, `\cd`, the
  1.5 s cost) unless S1 closes one of them naturally. Say which ones it closes.

## Finish with
- each item (S1, H1–H6, compound) → fixed / not fixed (reason)
- the commits
- test counts for the native, win32 and linux runs
- the probe output and the UX table
- the timing number
- any deviations, and why
