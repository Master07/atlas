Implement Phase 2a of docs/DESIGN_V2.md: Skills runtime plus teaching in plain English. Atlas is a Python
project; uv is blocked, so use the repo's venv. You are Muse, in your own worktree off branch `feat/p2-skills`.
Commit there. Do not push. No network.

Read these first:
- docs/DESIGN_V2.md §2 and §4
- src/atlas/agent/loop.py, agent/prompts.py, tools/base.py, safety/policy.py, approvals.py, cli.py

Phase 2 ships as two PRs, and this is the first. The second (P2b) adds demonstration (`skills record` /
"save that as a skill"), jobs that run a skill, Telegram and voice triggers, and the R6 memory hardening.
Level-3 generated tools stay in P4. Do none of those here.

`pyyaml` is already a dependency. Use `yaml.safe_load` only, never `yaml.load`.

## Decisions already made (follow them; don't reopen)
- **Where skills live:** `<workspace>/skills/<name>/SKILL.md`.
  - The skill manager (`atlas.skills.store`) is the only writer. It writes straight to disk and does not go
    through `fs_write`.
  - P1 already makes `skills/` unwritable through fs_* and shell_run. That must stay true.
- **History:** use plain version files, not git. Git is not guaranteed on Windows, and this keeps one code
  path. This deviates from DESIGN_V2 §2.4, so update §2.4 to match.
  - Every save writes `<workspace>/skills/.history/<name>/v<N>.md`.
  - Rollback is a new save whose content is an older version, so history is append-only.
- **Enabled/disabled state:** keep it in `<state_dir>/skills.json`, not in the frontmatter, so toggling a
  skill does not create a new version. New skills are enabled once they're approved.

## 1. Model and parsing: `src/atlas/skills/model.py`
- `Skill` dataclass. `parse(text) -> Skill` and `render(skill) -> str` must round-trip.
- Frontmatter keys: `name`, `description`, `version`, `platforms`, `allowed_tools`, `inputs`, `steps`,
  `triggers`.
  - Reject unknown keys.
  - Reject a name that doesn't match `^[a-z0-9][a-z0-9-]{0,40}$`.
  - Reject a missing description, or one over 300 characters.
  - Reject a `platforms` value outside darwin/win32/linux.
  - Reject an `allowed_tools` or step tool that isn't a registered tool name.
  - Reject a step tool that isn't in `allowed_tools` when `allowed_tools` is set.
  - Reject `skill_propose` inside allowed_tools or steps. A skill must never be able to teach skills.
- Templating is `{{name}}` substitution only, from inputs and earlier `save_as` values. There are no
  expressions or filters, and an unknown name is an error.

## 2. Store: `src/atlas/skills/store.py`
Implement `list_skills()`, `load(name)`, `save(skill) -> version`, `history(name)`, `rollback(name, version)`,
`set_enabled(name, bool)` and `is_enabled(name)`.
- `save` bumps `version` itself; it never trusts the value it's given.
- Writes are atomic: write a temp file, then replace it. Use `_filelock.exclusive_lock`. Use UTF-8 for
  everything.
- A skill whose `platforms` doesn't include the effective platform is listed as unavailable, with the reason.
- A malformed SKILL.md on disk is skipped and reported (`atlas doctor` and `skills list` show it). It must
  never crash prompt building.

## 3. Runtime: `skill_use` (risk safe) and the loop
- **Discovery:** `build_system_prompt` adds a "## Skills" section.
  - It lists one line per enabled, available skill: `name: description`, and nothing else.
  - It adds one instruction: use `skill_use` when a request matches a skill; "learn this / teach yourself /
    remember how to" means draft a skill with `skill_propose`; "forget the X skill" means `skill_forget`.
- **Activation:** `skill_use(name, inputs)`.
  - Validate the inputs against `inputs`, applying defaults and checking types string/number/boolean.
  - Run `steps:` in order, each one through `AgentLoop._execute`, so the policy gate, the confirmation and
    the R1 cwd default all apply exactly as they do for a model-issued call. Nothing skips `decide()`.
  - A step that is denied, declined or returns `ERROR` stops the skill. Return which step stopped and why.
  - The tool result is the skill body with the values filled in, plus the saved step outputs.
- **Narrowing:** while a skill is active, the tool specs sent to the model are `allowed_tools ∩ available`.
  - `skill_use` itself stays callable.
  - `_execute` also refuses any tool outside the narrowed set, so a model can't call a hidden tool by name.
  - Narrowing ends when `run()` returns, so the next user message starts with the full set.
  - A skill without `allowed_tools` does not narrow anything.
  - Narrowing can never widen anything: risk and policy are unchanged.
- **Shell injection:** when a value is substituted into `shell_run.command`:
  - Quote it for the effective platform: `shlex.quote` on POSIX, PowerShell single-quote with `'` doubled
    on win32.
  - Reject any value containing a newline or NUL.
  - Every other arg gets the raw value.
- **Triggers:** in `atlas chat` only, a user message that exactly equals a trigger (case-insensitive, trimmed)
  activates that skill directly, without asking the model to choose. Two skills claiming the same trigger is
  a validation error at save time.

## 4. Teaching: `skill_propose` (risk confirm) and `skill_forget` (risk confirm)
- `skill_propose(name, description, body, inputs?, steps?, allowed_tools?, triggers?, platforms?)` builds a
  `Skill`, validates it, then asks for approval.
  - Add a `preview: str = ""` field to `Confirmation`.
  - For skill_propose, preview holds the full rendered SKILL.md, or a unified diff against the current
    version when updating.
  - CLI, Telegram, the web cockpit and the job-approval queue must all show `preview` untruncated.
    `format_confirmation` truncates args at 300 characters today, so make sure the preview isn't cut.
  - On approval, the store saves the skill and the tool returns "saved <name> v<N>".
- `skill_forget(name)` disables the skill. It does not delete it; history is kept.
- **Provenance gate (security-critical):** the loop records which tools ran since the last user message.
  Deny `skill_propose` with reason "untrusted content in this turn" when both of these hold:
  - Any untrusted-content tool ran: every `web_*`, every `browser_*`, every `imessage_*`, `fs_read`,
    `clipboard_read` if present, and anything else whose output is third-party text. Put the list in one
    constant, with a test that fails if a new tool matching those prefixes isn't in it.
  - The last user message does not contain one of the words save / learn / teach / remember / skill (word
    boundary, case-insensitive).

  A skill's own step outputs count as tool runs.
- **Unattended contexts deny skill_propose and skill_forget outright:** scheduler jobs, and any loop running
  without an interactive confirm. Do it in `decide()` or in the loop; just make sure there's no path where a
  job can teach a skill.

## 5. CLI
- `atlas teach`:
  1. Prompt "Describe the skill in plain English".
  2. Send that to the agent with an instruction to call `skill_propose`.
  3. Show the preview and ask y/n/edit, where edit opens `$EDITOR` (`notepad` on Windows) on a temp copy and
     re-validates.
  4. Save.
- `atlas skills list`: name, version, enabled, available or reason, triggers. Malformed skills are flagged.
- `atlas skills show <name> [--version N]`.
- `atlas skills edit <name>`: same editor flow as teach, then save as a new version, after showing the diff
  and asking for confirmation.
- `atlas skills test <name> [--input k=v ...]`: run it once in a fresh session with the normal interactive
  confirmations.
- `atlas skills enable|disable <name>`.
- `atlas skills rollback <name> <version>`: show the diff, then confirm.

## 6. Tests (required, one test file per area)
- Parse and render round-trip, plus each validation rejection.
- Store: atomic save, version bump, history and rollback (rollback creates v3 equal to v1), enable/disable
  without a version bump, malformed file skipped.
- Narrowing:
  - The specs sent to the fake client only contain allowed tools.
  - `_execute` refuses a hidden tool by name.
  - The full set comes back on the next `run()`.
- Steps:
  - Each step calls `decide()`; use a monkeypatch spy.
  - A denied step stops the skill.
  - `save_as` chaining works.
  - An unknown `{{x}}` is an error.
- Shell quoting: `inputs.since = "x; rm -rf ~"` produces a quoted argument on POSIX and on win32 (via the
  ATLAS_PLATFORM override), and a value with a newline is rejected.
- Provenance:
  - `web_fetch` then `skill_propose` with the user's message "summarise this page" → deny.
  - The same with "learn this from the page" → ask.
  - No untrusted tool → ask.
  - A skill step that ran web_fetch counts as untrusted.
- Unattended: a scheduler job calling skill_propose → denied, with no pending approval created.
- Protection: `fs_write` and `shell_run` targeting `skills/x/SKILL.md` and `skills/.history/...` → deny.
- Prompt: a disabled skill, a skill for another platform and a malformed skill are all absent from the Skills
  section.
- Preview: a 5,000-character SKILL.md preview reaches the CLI confirm and the job-approval record untruncated.
- CLI: `teach`, `list`, `rollback` and `enable`/`disable`, using typer's CliRunner and a fake model client.
- Cross-platform: everything passes natively and with `ATLAS_PLATFORM=win32` and `ATLAS_PLATFORM=linux`.
  Never use the real config/state/workspace dirs; use tmp_path and monkeypatch HOME/USERPROFILE/APPDATA/
  LOCALAPPDATA/XDG_*.

## 7. Docs
- Update DESIGN_V2 §2.4 for the history decision.
- Add a "Teaching Atlas" section to docs/USER_GUIDE.md, if that file is tracked on your branch; otherwise
  skip it and say so.

## Self-verification (required before you finish)
1. Run `../../../.venv/bin/python -m pytest -q -m "not browser" -p no:cacheprovider` natively, then with
   `ATLAS_PLATFORM=win32` and with `ATLAS_PLATFORM=linux`. All must show 0 failed. Report the counts.
2. Run one script that drives a real `AgentLoop` with a scripted fake client end to end:
   - teach a `standup` skill (approve it);
   - list it in the prompt;
   - trigger it by phrase;
   - run a step through the gate;
   - forget it;
   - roll it back.

   Print each stage.
3. Review your own diff against `feat/p2-skills` for:
   - any path where a tool call skips `decide()`;
   - any narrowing leak;
   - provenance bypasses (a different tool name, the taint list going stale, a step output);
   - text I/O without an encoding;
   - module-level platform-only imports.

   Fix whatever you find and repeat.

## Rules
- Touch only what these items need.
- One commit per numbered section. End each message with a blank line and "Co-Authored-By: Muse".
- Never read or write the real ~/.config/atlas, ~/.local/state/atlas, %APPDATA%\atlas, %LOCALAPPDATA%\atlas,
  ~/.ssh or keychains.

## Finish with
- each section → done / not done (reason)
- files changed
- test counts for the native, win32 and linux runs
- the output of the end-to-end script
- the self-review findings
- anything you changed from this brief, and why
