Fix Command Code's review findings on Phase 2a, then verify the fixes yourself. You are Muse, in your
existing worktree `.muse/worktrees/20261124-acae`, on the branch where you built P2a. Commit there. Do not
push. No network.

The original brief is docs/handoff/P2A_SKILLS_PROMPT.md, and its decisions still stand. I reproduced F1, F3,
F4 and F5 myself, so treat them as confirmed.

For every item, write a failing test with the exact repro first, then fix it. Use one commit per item, each
ending with a blank line and "Co-Authored-By: Muse".

## Blocks merge (security)

### F1. full-auto / auto_approve skip the skill approval (High)
Repro: `policy.mode="full-auto"`, or `auto_approve=["skill_propose"]`, makes `decide(skill_propose)` return
allow, so no preview is shown and the skill is saved with zero approval cards.

Fix: `skill_propose` and `skill_forget` must always **ask**:
- regardless of mode and auto_approve;
- they can never be session-granted ("always allow");
- in `readonly` mode they **deny**;
- unattended contexts still deny, as now.

Do it in `decide()`, so every surface inherits it. Tests: normal / full-auto / auto_approve → ask,
readonly → deny, a session grant is ignored, and the CLI and web "always allow" option is not offered for
these two tools.

### F2. The taint list misses realistic injection vectors (High)
Repro: `shell_run("curl …")`, `fs_search`, `reminder_*`, `things_*`, mail/notes/calendar readers aren't
tainted, so text from a page or a note can lead to `skill_propose` as a normal ask with no teaching word.

Fix: invert the rule so it fails closed:
- Add `TRUSTED_OUTPUT_TOOLS`: tools whose result is only Atlas's own status text or the user's own
  approved content. For example: fs_write, fs_delete, skill_propose, skill_forget, and `skill_use`'s body
  (its step outputs are already recorded as separate tool runs).
- **Every other tool, including shell_run, is untrusted by default.**
- A test iterates every registered tool, including the ones unavailable on this host and the aliases, and
  fails if a tool in TRUSTED_OUTPUT_TOOLS looks like a reader (name contains read/list/search/get/fetch/
  history/text/open/transcribe). Keep the list small; if you're unsure, it's untrusted.
- Remove `UNTRUSTED_CONTENT_TOOLS` and its prefix test, or keep it only as documentation.

Tests:
- `shell_run` followed by skill_propose with "summarise this" → deny.
- `fs_search` → deny.
- A reminders/notes reader → deny. Use whatever exists in the registry, or a fake registered tool.
- Only trusted tools → ask.
- Teaching words: "learn this from the page" → ask, "skillful" / "saved" → still deny, and a teaching word
  only in an earlier user message → deny.

### F3. The store follows symlinks out of the workspace (High)
Repro: `ln -s /outside ws/skills/evil`, then `save(evil)` writes `/outside/SKILL.md`. `.history` behaves the
same way.

Fix: before any read or write, refuse when `skills/`, `skills/<name>`, `.history/` or `.history/<name>` is a
symlink (or Windows junction/reparse point). Also refuse when the resolved target isn't inside
`skills_dir.resolve()`. `list_skills` reports such an entry as malformed, and nothing is followed.

Tests: a symlinked skill dir, a symlinked history dir and a symlinked SKILL.md file. Each one is refused on
save, load and rollback, and nothing is written outside the workspace. Skip the symlink creation on Windows
when it isn't permitted, and give the reason in the skip.

### F4. `skill_forget` and `skill_use` can be smuggled into skills (Med)
Fix:
- Forbidden in `allowed_tools`: skill_propose, skill_forget.
- Forbidden in `steps`: skill_propose, skill_forget, skill_use. No nested skills from steps.
- Compare names case-insensitively after stripping whitespace.

### F5. A Unicode quote breaks PowerShell quoting (Med)
Repro: `quote_shell_value("a’b", "win32")` → `'a’b'`. PowerShell treats U+2018–U+201B as single quotes,
so the string closes early.

Fix: on win32, reject (fail closed, like the newline/NUL rule) any value containing U+2018, U+2019, U+201A,
U+201B, U+201C, U+201D, U+201E or U+201F. Test each one.

### F6. A self-recursive skill crashes `atlas chat` (Med)
Repro: the model calls `skill_use` for the active skill (or A → B → A), and `RecursionError` escapes
`_execute`.

Fix:
- Keep a stack of active skill names.
- A nested `skill_use` of a name already on the stack, or a stack deeper than 3, returns
  `ERROR skill recursion`.
- `_execute` also turns any unexpected exception from a tool into an `ERROR <type>: <msg>` result instead of
  crashing the loop. Keep KeyboardInterrupt/SystemExit as they are.
- Narrowing must still reset when `run()` raises.

## Also fix in this PR
- **F7, corrupt `skills.json` re-enables forgotten skills (Med):** on a parse error, fail closed: treat every
  skill as disabled. Report it in `atlas doctor` and `skills list`. On the next `set_enabled`, move the
  corrupt file aside to `skills.json.corrupt-<timestamp>` and don't silently overwrite it.
- **F8, teach-edit on an update is a dead end (Med):** `cli.py:247` passes the unified diff to the editor.
  Pass the rendered SKILL.md instead, and show the diff again after re-validation.
- **F9, Telegram 4096-character limit (Med):** a preview over about 3,500 characters makes `send_message`
  fail, so the approval is never delivered.
  - Send long previews as a `.md` document (`send_document`) or as ordered chunks, then the short button
    card.
  - Test with a fake bot.
- **F10, prompt injection through the description (Low):** reject newlines and control characters in
  `description` at validation. Also collapse whitespace when building the Skills section, for skills already
  on disk.
- **F11, size cap (Low):** reject a SKILL.md over 64 KB in validation. `skill_use` caps what it returns to the
  model at 64 KB too, with a marker.
- **F12, crash mid-save (Low):** write the history file first, then SKILL.md, so the current version is always
  in history.
- **F13, protected files (Low):** add `<state_dir>/skills.json` and the job-approvals file to the protected
  paths, so fs_write and shell_run deny them even when state_dir sits inside the workspace.
- **F14, strict YAML (Low):** reject duplicate keys in the frontmatter, using a SafeLoader subclass.
- **F15, code quality:**
  - Remove the duplicated inputs/steps parsing in model.py (`parse` vs `build_skill`) by sharing one helper.
  - Drop the `_type_matches` alias and the unused `get_tool` import.
  - Strengthen `test_save_writes_skill_file_and_history`, so it asserts the content round-trips.
  - Strengthen `test_skills_list_shows_skills_and_malformed`, so it asserts the trigger column.

## Self-verification (required before you finish)
1. Run the full suite natively, then with `ATLAS_PLATFORM=win32` and with `ATLAS_PLATFORM=linux`.
   - Native: 0 failed.
   - The override runs must show no new failures compared with base 39696eb: list the same 25/13 or fewer.
   - Report the counts.
2. Run ONE probe script against a real `AgentLoop` with a scripted fake client and temp HOME/XDG_*. Print each
   F1–F14 repro with the before (expected bad) and after (now fixed) result.
3. Self-review your diff for:
   - new `decide()` bypasses;
   - a trust list that fails open;
   - symlink checks done after the write;
   - text I/O without an encoding;
   - module-level platform-only imports.

   Fix and repeat.

## Rules
- Never read or write the real ~/.config/atlas, ~/.local/state/atlas, %APPDATA%\atlas, %LOCALAPPDATA%\atlas,
  ~/.ssh or keychains.
- Touch only what these items need.

## Finish with
- each F item → fixed / not fixed (reason)
- the tests added
- test counts for the native, win32 and linux runs
- the probe output
- anything you changed from this brief, and why
