Review only. Do NOT edit, create or commit files in the repo, and don't switch branches. No push, no network.
Write any probe scripts to /tmp.

P2c.1 is a small polish round after Phase 2c. Command Code did item 1, and Codex finished items 2–4, in the
worktree `/tmp/atlas-p2c1-wt` (branch `feat/p2c1-polish-impl`):

    git -C /tmp/atlas-p2c1-wt log --oneline feat/p2c1-polish..HEAD
    git -C /tmp/atlas-p2c1-wt diff feat/p2c1-polish..HEAD -- src tests .github

The brief they followed is docs/handoff/P2C1_POLISH_PROMPT.md. Read it first; its decisions are settled.
- Use the worktree's venv: `/tmp/atlas-p2c1-wt/.venv/bin/python` and `.venv/bin/pytest`. Never use
  ~/CommandCode/atlas/.venv, and never run `uv sync` or pip.
- Use temp HOME/XDG_*/USERPROFILE/APPDATA/LOCALAPPDATA in every probe.
- Never touch the real ~/.config/atlas, ~/.local/state/atlas, ~/.ssh, keychains or the real Trash. Don't run the
  `realos` pack.

## Check (attack each one; don't just read the code)
1. **Tilde (item 1).** This is the one that loosens a rule, so it matters most.
   - Find a command that the new rule calls simple but real bash or dash expands a tilde in, and that writes or
     reads somewhere the policy doesn't see. Run it in a throwaway dir with `OLDPWD` and the dir stack set.
     Try:
     - `a=~+`, `export x=~-`, `declare y=~+/m`, `local`/`readonly` forms;
     - `cmd --opt=~-/x` (GNU-style long options: bash expands after `=` there only in assignments, so check);
     - `f(){ :; }; ~-`;
     - `{~+,x}` and `x{,~-}` (brace expansion that creates a word-start tilde);
     - `$IFS` tricks;
     - `~+` after `;`, `&&`, `|`, `(`, `` ` ``, newline and `\` line continuation;
     - quoted vs unquoted;
     - `~+` inside `[[ ]]`;
     - here-strings;
     - `case` patterns;
     - zsh (`setopt magic_equal_subst`: does Atlas assume bash? say what shell `shell_run` uses on each OS);
     - PowerShell (`~` in pwsh means the home dir).
   - Do the must-become-simple forms (`git diff HEAD~1` …) really allow in full-auto, and do the must-stay forms
     still ask or deny?
2. **Workflow (item 2):**
   - The collect `if:`.
   - The skip-when-no-results path.
   - Input validation: try `machines` = `atlas-mac-a"]}'`, a newline, `all,atlas-win`, and an empty string; try
     `packs` = `unit;id`, `unit,../x`, `UNIT`, an empty string, and a pack name that doesn't exist.
   - Is `jq` used correctly?
   - Is any `${{ inputs.* }}` or `${{ github.event.inputs.* }}` still inside a `run:` block?
   - Run `actionlint` if available.
   - Does the workflow still never run on `pull_request`, and does the repo guard sit on every job?
3. **Decide counters (item 3):**
   - Are they truly per call, with nothing leaking between `decide()` calls, threads or nested calls?
   - Do they add measurable overhead? Time decide-5k with and without them.
   - Is every filesystem call in the normaliser counted? Look for one that's missed.
   - Any verdict change? Run the red-team pack, compare per case against `feat/p2c1-polish`, and show the diff.
4. **Empty reports (item 4):**
   - An empty directory, an empty `results.jsonl`, a file with only blank lines, and a malformed line.
   - `--json` and markdown output.
   - The exit codes.
5. **Regressions:**
   - The P2c R1/R2/R8 repros: `bash -lc 'echo x > MEMORY.md'`, `sort -o OUT/a`,
     `ln -s OUT l; cp x l/`, `echo x > $'\x4d'EMORY.md`.
   - P2a's F1/F3/N3.
   - Run them in full-auto with those programs allowlisted, in real bash, and check what got written.
6. **The suites:**
   - Native: 0 failed.
   - `ATLAS_PLATFORM=win32` / `linux`: the same failing test names as base `feat/p2c1-polish`, compared by
     name.
7. **Code quality:**
   - Dead code.
   - Tests that assert too little (spot-check five).
   - Anything outside the brief's scope.

## Output
- A table: area, status (ok / issue), evidence.
- Findings: severity, file:line, exact repro, suggested fix.
- An overall verdict: merge into `feat/p2c1-polish` as-is, or the list of fixes needed first.
