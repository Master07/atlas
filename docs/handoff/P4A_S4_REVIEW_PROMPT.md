Review P4a section S4, which lets Atlas use enabled level-3 tools, for security and correctness.
**Read-only: don't edit, commit or push anything.** You're in a throwaway copy, and anything you write there is
discarded.

## What to review
- The range `7069ea9..HEAD`:
  - T1: registration as `learned_<name>`;
  - T2: approvals, policy and provenance;
  - T3: deliberate enabling through the CLI, the web API and Telegram;
  - T4: results and failures;
  - T5: docs.
- The spec: `docs/handoff/P4A_S4_PROMPT.md`, `docs/handoff/P4_PLAN.md` ("P4a brief"), and `docs/skills/LEVEL3.md`.
- **Premise:** the S3 runner (`run_enabled_tool`) is the boundary, and it was reviewed separately. S4 must not
  open a path around it, and must not weaken any approval, the provenance gate or a limit.

## Already verified by the lead agent
- The patches match the builder's tree.
- Every P4a test passes natively outside a sandbox, including the runner tests that really run tools under the
  macOS sandbox.
- The only full-suite failures are timing tests under heavy load from an unrelated job.

## What to look for, most important first
1. **Getting a `learned_` call to run without the user's approval, every time:**
   - full-auto mode, `auto_approve`, folder `auto` rules, session grants ("Allow for this conversation" carried
     over from another tool), and the job paths with and without `job_approvals`;
   - routine (skill) steps and `allowed_tools` narrowing;
   - any surface: CLI, web, Telegram, voice;
   - name tricks: case, unicode, `-` versus `_`, a skill named like a built-in, a name that differs only in
     normalisation.
2. **Enabling without a deliberate act:**
   - the web API (missing or stale `version`, a `confirm` that is the wrong type, a race between save and
     enable);
   - Telegram;
   - the CLI with no terminal;
   - enabling a tool whose stored files no longer pass the checker, or were swapped on disk after the check (a
     time-of-check versus time-of-use gap). Does `store` pin the version that was approved?
3. **Provenance and taint:**
   - after a `learned_` call, can `skill_propose`, `tool_propose`, or anything that writes memory or routines run
     without the user's teaching words?
   - can a `learned_` name ever enter `TRUSTED_OUTPUT_TOOLS`?
4. **The approval card text:** does it truly show the manifest, the arguments and the sandbox state, with
   model-supplied text (description, `when_to_use`, arguments) masked and unable to forge lines or markup?
5. **Disabling:** does it take effect on the very next model call, including mid-run, and for jobs?
6. **Results:** failures stay plain, with no tracebacks, parent paths or secrets in what the model sees.

## Rules
- **Reproduce every finding** with a test or a probe under `/tmp`, using scripted fake models (see the existing
  tests' `ScriptedClient`). Paste the exact input and output.
- Use harmless effects only. Use a temp HOME and `PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring`. No
  network and no real model API. Never touch `~/.ssh`, keychains, or the real Atlas config or state.
- **Calibrate severity by what the finding adds over what the legitimate interface already allows** (lessons
  file §2.1c):
  - **P1:** a learned tool runs without the user's approval, gets enabled without a deliberate act, or escapes
    the provenance gate;
  - **P2:** a weakening that needs an unusual setup;
  - **P3:** theoretical or hardening.

  The stop rule: P1 and P2 get fixed; P3 is recorded as a known limit.
- Name roles only ("the builder", "the lead agent"), never model or product names.

## Finish with
- the findings, each with its severity, exact repro, observed output and a suggested fix;
- what you checked and found sound;
- your verdict: whether S5 (the cockpit) can be built on this.
