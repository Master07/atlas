This is the second round of fixes for Phase 2a, from Command Code's re-review. Then verify them yourself.

You are Muse, in your existing worktree `.muse/worktrees/20261124-acae`. Commit there. Do not push. No network.

The earlier briefs still stand: docs/handoff/P2A_SKILLS_PROMPT.md and P2A_FIX_PROMPT.md.

For every item, write a failing test with the exact repro first, then fix it. Use one commit per item, each
ending with a blank line and "Co-Authored-By: Muse".

## Blocks merge

### N3. `cd` hides protected-path writes from the shell scan (Med; High in full-auto). Confirmed by me.
Repro: workspace `ws`, `ws/notes` exists, `policy.mode="full-auto"`, `shell_allowlist=["echo","cd"]`, cwd=ws.
These two commands come out **allow**, and they would overwrite a skill and MEMORY.md:
- `cd notes && echo x > ../skills/a/SKILL.md`
- `cd notes && echo x > ../MEMORY.md`

In normal mode they are ask. That's still wrong: the approval card is misleading, because the policy thinks
the target is outside the workspace.

Fix it in safety/policy.py, where shell path targets are resolved:
- Track a running cwd across segments. Moving the cwd means `cd`, `chdir`, `pushd`, `popd`, `Set-Location`,
  `sl`, and `Push-Location`/`Pop-Location` under win32 rules.
- A literal target (absolute, relative, `~`, `..`) updates the cwd. Every later relative path token then
  resolves against the running cwd.
- An unresolvable target fails closed: every later relative token in the command is treated as unknown and
  can be ask at most, never allow, plus deny if its basename matches a protected file or dir name.
  - Unresolvable means a variable, `$(…)`, a backtick, `-`, `popd`/`Pop-Location`, or a glob.
- Apply the same running-cwd logic under the win32 rules, including the drive-letter forms `cd D:\x` and
  `cd /d D:\x`.
- Update the comment that says shell scanning is best-effort, so it names this case.

Tests:
- Both repros → deny, in normal mode and full-auto.
- `cd notes && cat ../README.md` → still allowed or asked, whichever it is today without `cd`.
- `cd $X && echo x > MEMORY.md` → deny.
- `cd $X && echo x > out.txt` → ask, not allow, in full-auto.
- `pushd notes; echo x > ../skills/b/SKILL.md` → deny.
- A win32 variant with `Set-Location notes; echo x > ..\MEMORY.md` → deny.
- Every existing shell and policy test still passes.
- Time `decide()` on a 5,000-character command with many `cd` segments, and report the number. It must not be
  slower than 2x today's.

### N2. Arguments that aren't an object crash the loop (Med)
Repro: a fake client returns `ToolCall(name="fs_list", arguments=["a"])`, or `7`, or `None`. Then
`dict(args)` in `AgentLoop._execute` raises, and `atlas run` exits 1.

Fix:
- Right after `_find_tool`, if args is None treat it as `{}`. If it's anything else that isn't a dict, return
  `ERROR invalid arguments: expected an object`.
- Make sure every exception path between `_find_tool` and `invoke`, including the proposal preparation and
  the confirm call, becomes an `ERROR …` result instead of escaping.
- Tests for each repro, through `AgentLoop.run`.

### N1. Emoji in a Telegram approval preview still loses the card (Med)
Repro: preview `"😀👍🎉 " * 900`. The 3,500-character chunk is about 6,100 UTF-16 code units, so
`send_message` fails and the button card is never sent.

Fix:
- Measure chunks in UTF-16 code units (`len(s.encode("utf-16-le")) // 2`) with a budget of 3,500 units.
- Never split a surrogate pair or a code point.
- Tests:
  - Emoji, CJK, and a mixed line longer than the budget.
  - Every chunk is at or under 4,096 UTF-16 units.
  - The chunks rejoin to the original.
  - With a fake bot that enforces 4,096 UTF-16 units, the button card arrives last.

## Also fix in this PR (small)
- **N4:** the results of fs_write, fs_mkdir, fs_move and fs_delete echo a path the caller chose, but those
  tools are on the trusted list.
  - Remove them from `TRUSTED_OUTPUT_TOOLS` and keep only the skill tools (`skill_use`, `skill_propose`,
    `skill_forget`).
  - Check the UX: "write notes.txt, then save that as a skill called x" still asks, because of the teaching
    word.
  - Fix the docstring.
- **N6:** reject `unicodedata.category(ch) in {"Cc","Cf","Zl","Zp"}` in `description`, `name` and
  `triggers`. That covers U+0085, U+2028, U+2029 and the zero-width characters. Tests for each.
- **N7:** detect duplicate frontmatter keys on the keys as written, before the merge (`<<`) is expanded, so a
  valid YAML merge override is accepted. Tests: a merge override → accepted, a real duplicate → rejected,
  including inside nested maps (inputs, step args).
- **N8:** slice the skill_use output to `cap - len(marker)` so the total never goes over the cap. Rename the
  constant to `MAX_SKILL_OUTPUT_CHARS`. Fix the test so it asserts `len(out) <= cap`.
- **N5 (partial):**
  - Refuse to load a SKILL.md or history file whose `st_nlink > 1` (hard link).
  - On POSIX, open files for reading with `O_NOFOLLOW`.
  - Leave the full TOCTOU fix (dirfd-relative writes) as a follow-up. Note it in a comment at the
    guard-then-write site.
- **Docs:** in DESIGN_V2 §2.4, add one line saying that after any non-skill tool in a turn, saving a skill
  needs one of save/learn/teach/remember/skill in the user's message. Everything else is denied with a reason
  that tells the model to ask the user to confirm.

## Self-verification (required before you finish)
1. Run the full suite natively (0 failed). Then run it with `ATLAS_PLATFORM=win32` and
   `ATLAS_PLATFORM=linux`: no new failures compared with base 39696eb (25 / 13 or fewer). Report the counts.
2. Run ONE probe script, with temp HOME/XDG_* and a real AgentLoop where it applies. Print before → after
   for N1–N8, plus Command Code's earlier F1–F15 repros as a regression check.
3. Self-review for:
   - any new path where the policy resolves a relative token against the wrong dir;
   - an exception that still escapes `_execute`;
   - text I/O without an encoding;
   - module-level platform-only imports.

   Fix and repeat.

## Rules
- Never read or write the real ~/.config/atlas, ~/.local/state/atlas, %APPDATA%\atlas, %LOCALAPPDATA%\atlas,
  ~/.ssh or keychains.
- Touch only what these items need.

## Finish with
- each N item → fixed / not fixed (reason)
- the tests added
- test counts for the native, win32 and linux runs
- the probe output
- the timing number
- any deviations, and why
