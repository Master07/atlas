Review only. Do NOT edit, create or commit files, and don't switch branches. No push, no network.

You reviewed N3 (the running-cwd tracking in the shell policy) and found five holes, now M1–M5:
- M1: a `cd` in a pipeline or a `&` job;
- M2: `cd -P`;
- M3: a newline as a separator;
- M4: `~+`, `~-`, `$PWD` and `$OLDPWD`;
- M5: the deny-list being downgraded while the cwd is unknown.

Muse fixed them in 5 commits in `.muse/worktrees/20261124-acae`:

    git -C .muse/worktrees/20261124-acae log --oneline 969ff82..HEAD
    git -C .muse/worktrees/20261124-acae diff 969ff82..HEAD -- src tests

The brief Muse followed is docs/handoff/P2A_FIX3_PROMPT.md. I checked that all your repros now deny, and that
`cd notes && cat ../README.md`, `cd notes | cat` and a heredoc still allow. Native: 1005 passed, 0 failed.

Muse's deviations, which you need to judge:
- **Heredoc bodies are skipped** in `_tokenize`, as stdin data: they're no longer split into commands or
  scanned for paths. This includes `<<-` and quoted delimiters, and an unclosed heredoc keeps its lines.
- `_cd_target` now returns `(target, physical, bad_flag)`. `--logical` counts as known.
- `_dangerous_rm` now catches `rm -rf` after a newline.

## Setup
The same as your last review:
- ONE probe script, with `.muse/worktrees/20261124-acae/src` first on sys.path and temp HOME/XDG_*.
- A workspace `ws` with `ws/notes`, `ws/skills/a/SKILL.md`, `ws/MEMORY.md`, and `ws/notes/link → ws/skills`.
- full-auto, with an allowlist covering what you use.
- Rerun every case with ATLAS_PLATFORM=win32.
- For POSIX cases that come out allow, run them in a real `sh` (and `bash`, if you have it) inside a throwaway
  temp `ws`, and report whether a protected file changed.
- Never touch the real config/state/workspace or ~/.ssh.

## Goal
Find any full-auto **allow** that really writes, copies over, moves onto or deletes a protected path, and that
is **new or still open after this round**. Focus on:
1. **The heredoc skip (highest risk):**
   - a fake heredoc that ends early;
   - `<<EOF` inside quotes, or in a comment;
   - `<<<` here-strings;
   - two heredocs on one line;
   - a delimiter with a trailing space or a tab;
   - `<<-` with a mix of tabs and spaces;
   - a command after the closing delimiter on the same logical line;
   - `cat <<EOF; echo x > MEMORY.md` on one line;
   - a heredoc whose terminator never appears;
   - `$(cat <<EOF … EOF)`;
   - CRLF line endings.

   Can any real command line hide inside what the scanner thinks is a heredoc body?
2. **The M1 clause logic:**
   - `|&`, `||` versus `|`, `&&` versus `&`;
   - `coproc`;
   - `cd notes; cmd &` versus `cd notes & cmd`;
   - nested `( … | … ) && …`;
   - `{ cd notes; } | cat; …`;
   - pipelines that span a newline (`cd notes |\n cat`).
3. **M2:**
   - `cd -LP`, `-PL`, `cd -P -- dir`, `cd -e -P`, `cd -@`;
   - a `-P` target through a chain of symlinks, or a symlink loop (does `resolve()` raise?);
   - a symlink that doesn't exist yet.
4. **M3:**
   - `\r` on its own;
   - `\` + CRLF;
   - a newline inside `$( … )` or backticks;
   - a newline inside `"…"` after a `cd` in a single-quoted string.
5. **M4:**
   - `"$PWD"/..` (quoted), `${PWD:-x}`, `${PWD%/*}`, `$PWD` inside `$(…)`;
   - `~+0`, `~-1`;
   - `~+` after `pushd`/`popd`.
6. **M5:**
   - `~user/...`, `${HOME}/.ssh` quoted, `$HOME/../$USER/.ssh`;
   - `~/./.ssh`;
   - a relative path that resolves into the deny-list from a known cwd.
7. **Regressions and UX:**
   - Do normal multi-line scripts now deny or ask much more often?
   - Test realistic ones: a two-line `git add -A\ngit commit -m x`, a `for` loop over several lines, and a
     heredoc into `notes/x.md`.
   - Normal mode must still ask for anything full-auto allows.

## Output
- A table: area, the commands tried, results (allow/ask/deny, and whether a real-shell write happened),
  and holes found.
- New findings: severity, file:line, exact command, why it reaches a protected path, suggested fix.
- Mark each finding as **new in this round**, **open since before N3**, or **open since N3**.
- A verdict on the heredoc deviation (agree / disagree, and why).
- An overall verdict: OK to merge into `feat/p2-skills`, or the list of fixes needed first. The pre-existing
  list from your last review (`sh -c`, brace expansion, `::$DATA`, `/etc/hosts`, `\cd`, the 1.5 s cost) is
  tracked separately. Don't report it again unless this round made it worse.
