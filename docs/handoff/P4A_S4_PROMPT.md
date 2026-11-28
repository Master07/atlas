Implement P4a section S4: let Atlas use enabled level-3 tools. Then verify everything you can.

Read the "P4a brief" in `docs/handoff/P4_PLAN.md` first. S1–S3 are done, with fixes and reviews, on this branch.
`docs/skills/LEVEL3.md` describes the runner and its known limits. **The runner (`run_enabled_tool` in
`src/atlas/skills/runner.py`) is the boundary.** S4 only connects it to the agent, so S4 must never weaken an
approval, the provenance gate or a limit.

This round is **S4 only**: no cockpit screens (S5) and no protected-path work (S6).

## Where to work
- `/tmp/atlas-p4a-wt`, branch `feat/p4a-impl`, at `d3abd6a` or later. The venv is `.venv/`.
- **Commits:** one per item (T1–T5). Roles only in messages, comments and docs. If git can't write its lock
  file, save `/tmp/p4a-T1.patch` … `/tmp/p4a-T5.patch` instead, each applying on top of the one before. Include
  new files (`git add -N`).
- Don't push.

## Environment rules (headless: nobody can approve anything)
- No network, and no new dependencies. Use temp HOME/XDG_* and the null keyring. Never touch the real config,
  state, keyring, `~/.ssh` or the Trash. No real model: use the scripted fake clients the existing tests use.
- **Your sandbox can't run `sandbox-exec` or open sockets**, so tests that really run a tool fail closed there.
  Write them anyway, mark them `runner_os`, and say which you couldn't run. The lead agent runs them. Don't
  weaken a test to pass in your sandbox (lessons file §1.3).
- **A failing test first for every rule,** run against `d3abd6a`, recording that it failed there (§2.3).
- Never install an audit hook in the parent or test process (§2.5). Cross-platform rules as before (§3.4).

## T1. Registration
- Each **enabled** `kind: tool` skill becomes a model-visible tool named **`learned_<name>`**, with `-` mapped to
  `_` (for example `learned_spending`).
  - The `learned_` prefix is reserved. No built-in tool may start with it; add a test that scans the registry.
  - A level-3 tool can never shadow or replace a built-in.
- Its description is the skill's `description`, plus its `when_to_use` text, capped at 600 characters. Its
  parameter schema comes from the skill's `inputs`. Its risk is always `confirm`.
- **The tool list is re-read on every model call**, so disabling a tool removes it from the very next call. A call
  to a `learned_` tool that is disabled, deleted or missing returns a plain error, and never runs anything.
- Skill narrowing (`allowed_tools`) applies as usual. A routine's steps can't call a `learned_` tool unless that
  routine lists it.

## T2. Approvals and policy
- A `learned_` call **always asks, every time**:
  - in every policy mode, including full-auto;
  - even when it's listed in `auto_approve`, or under a folder rule of `auto`;
  - it's never session-grantable (`is_session_grantable` returns False).

  Readonly mode **denies** it.
- **Unattended (jobs):** denied, unless `job_approvals` is on. Then it queues for approval like other job
  approvals.
- **The approval card's question** (the text every surface shows) has:
  1. the tool's name and that Atlas wrote it, with its version;
  2. the arguments;
  3. its manifest as plain lines (from S2's preview helper);
  4. whether the OS sandbox will be on (`ToolRunResult.os_sandbox`, and the reason when it's off or unavailable).
- **The result is untrusted.** `learned_` tools must never be in `TRUSTED_OUTPUT_TOOLS`. Add a test that
  fails if one ever is. After a `learned_` call, `skill_propose` and `tool_propose` are refused without the
  user's teaching words, exactly as after a `web_fetch`.
- Every call goes through `Agent._execute`, so it gets the audit log, live events and taint flags like any tool.
  Each `ctx` operation inside the run also goes through `decide()` (S3 already does this). Don't add a second
  path.

## T3. Turning a tool on is a deliberate act
- Today `POST /api/skills/{name}/enable` and `atlas skills enable` turn on **any** saved skill in one step, with
  no confirmation. For a `kind: tool` skill:
  - **CLI:** `atlas skills enable <name>` shows the manifest and the full code (or a diff against the last
    version that was enabled), plus the safety line from S2. It asks for a yes, defaulting to no. With no
    terminal, it refuses.
  - **Web API:** `POST /api/skills/{name}/enable` for a tool requires the JSON body
    `{"confirm": true, "version": <N>}`. `N` must equal the current version, so a tool changed since the user
    looked at it can't be enabled by an old click. Otherwise it returns 409, with a plain reason. Document this
    in `docs/web/API.md`; S5's UI will send it.
  - **Telegram:** a tool can't be enabled from Telegram at all ("Turn tools on from the computer").
  - **Enabling re-runs the S1 checker** on the stored files. If they fail, the tool isn't enabled.
  - Enabling never auto-approves anything: calls still ask every time.
- Disabling stays one step everywhere, and takes effect on the next model call.

## T4. What the result looks like
- The tool's string result goes back to the model, truncated like other tool results, and masked as usual.
- **Failures** (a limit hit, the sandbox failing, the child dying) give the model a plain error that names the
  limit. They never include a traceback or the parent's paths.
- The live event for the call carries `os_sandbox`, so S5 can show it.

## T5. Docs
- Update `docs/skills/LEVEL3.md`: how a tool is turned on, the `learned_` names, approvals, untrusted results, and
  jobs.
- Update `docs/web/API.md` for the enable body and the 409.

## Tests that must exist
- **Visibility:**
  - an enabled tool appears as `learned_<name>`, and a disabled one doesn't;
  - disabling between two model calls removes it from the second call;
  - a call to a disabled or missing `learned_` name runs nothing;
  - a skill can't be named so that it collides with a built-in, and no built-in starts with `learned_`.
- **Approvals:**
  - it asks in normal and full-auto mode, with `auto_approve` listing it, and under an `auto` folder rule;
  - it's denied in readonly mode;
  - it's never session-grantable;
  - it's denied for a job without `job_approvals`, and queued with it;
  - the question contains the manifest lines and the sandbox state.
- **Provenance:**
  - after a `learned_` call, `skill_propose` and `tool_propose` are refused without teaching words;
  - no `learned_` name is in `TRUSTED_OUTPUT_TOOLS`.
- **Enabling:**
  - the CLI shows the code and defaults to no;
  - the CLI refuses with no terminal;
  - the API without `confirm` returns 409, and with a stale `version` returns 409;
  - the API with the right body enables the tool;
  - Telegram refuses;
  - a tool whose stored `tool.py` no longer passes the checker can't be enabled.
- **End to end, through the agent with a scripted model** (mark `runner_os` where it really runs the child):
  teach the spending tool with `tool_propose`, approve it, enable it with the CLI or API flow, call
  `learned_spending` and approve it. The model then gets the right total from a planted statements folder. A
  variant: a tool whose code tries to read outside its manifest gets a denial back, and the planted file isn't
  read.

## Self-verification
1. `.venv/bin/pytest -q -m "not browser"`. Report the counts, and name every failure or error, with why.
2. `ATLAS_PLATFORM=win32` and `linux`: report the failing names, compared with `d3abd6a` (§3.2).
3. **Self-review:** for each rule above, name the test that fails without it, and say whether you ran it.

## What the lead agent does after you
It re-runs everything outside your sandbox, including the `runner_os` tests, the Linux run in Docker and the
browser tests. It re-runs the security tests against `d3abd6a`, and probes by hand. Then a reviewer from a
different model family reviews the range. P1 and P2 findings are fixed; P3 findings are recorded as known limits.

## Finish with
- T1–T5 → done or not, with commits or patches;
- the test counts, and what you couldn't run, with why;
- anything ambiguous, and what you chose.
