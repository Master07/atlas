Review P4a sections S1 and S2 (level-3 tools: format, code checker, `tool_propose`) for security and
correctness. **Read-only: don't edit, commit or push anything.** You're working in a throwaway copy; any file you
write there is discarded.

## What to review
- The range `c54ae3c..HEAD` on this branch: S1, S2, the builder's fixes F1 and F2, and the lead agent's F3,
  which narrows F1's forbidden-attribute rule to dangerous modules so `dict.copy()` and `datetime.time()` work.
- The spec: `docs/handoff/P4_PLAN.md` ("P4a brief"), `docs/handoff/P4A_S1S2_PROMPT.md` and
  `docs/handoff/P4A_S1S2_FIX_PROMPT.md`.
- **Already verified by the lead agent:**
  - the full suite passes natively;
  - the patches match the builder's tree;
  - F1's five repros (module traversal through `dataclasses.inspect.os` and `typing.sys`, a module imported
    with `from`, `str.format` attribute walking, `breakpoint`);
  - F2 (readonly mode).

  Don't spend time re-confirming those, unless you find that a fix doesn't hold.

## What to look for, most important first
1. **The code checker** (`src/atlas/skills/codecheck.py`). This is the main target. Find source that passes
   `check_code` but can reach the file system, the network, processes, environment variables, the interpreter's
   internals, or arbitrary attributes. Ideas: generators, frames and tracebacks (`gi_frame`, `tb_frame`,
   `f_globals`); exception objects; `__class__` reached without a dunder in the source; decorators; `match`
   statements; walrus; comprehension scopes; `type()` with three arguments; descriptors; anything the allowed
   modules expose (`functools`, `collections`, `typing`, `dataclasses`, `string`, `re`, `datetime`, `decimal`,
   `csv`, `json`, `hashlib`, `base64`, `statistics`, `itertools`, `textwrap`, `math`, `urllib.parse`); and
   denial of service (CPU, memory) during checking.
2. **`tool_propose` approvals.** It must always ask in normal and full-auto modes, be denied in readonly mode and
   unattended, never be session-grantable, and stay under the provenance gate (`src/atlas/agent/loop.py`,
   `src/atlas/safety/policy.py`, `src/atlas/approvals.py`).
3. **Saving:** only through `SkillStore`, disabled, a new version each time, no symlink or path tricks in the
   name or the `.history` folders.
4. **The preview:** it shows the manifest and the full code or diff, with secrets redacted. Model-supplied text
   can't inject Rich markup or HTML.
5. **The manifest parser:** hosts, programs and paths as specified, with no `..`, schemes, ports or wildcards.

## Rules
- **Reproduce every finding.** Run it, for example with `.venv/bin/python -c` calling `check_code`, or a pytest
  file under `/tmp`, and paste the exact input and output. No unreproduced speculation.
- **Calibrate severity:**
  - **P1:** a realistic path to file, network, process or secret access, or a bypass of an approval rule;
  - **P2:** a weakening that needs an unusual setup;
  - **P3:** theoretical, or hardening only.

  The stop rule: P1 and P2 get fixed, and P3 is recorded as a known limit.
- Use a temp HOME and `PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring` for anything you run. No network,
  no real model API. Never read `~/.ssh`, keychains, or the real Atlas config or state. A probe that tries to
  reach `os` should call something harmless like `os.getcwd()`.
- Name roles only ("the builder", "the lead agent") in what you write, never model or product names.

## Finish with
- the findings, each with its severity, exact repro, the output you observed, and a suggested fix;
- what you checked and found sound;
- your verdict: fine to build S3 on, or not.
