Review P4a section S3, the runner for level-3 tools, for security and correctness. **Read-only: don't edit,
commit or push anything.** You're in a throwaway copy, and anything you write there is discarded.

## What to review
- The range `a929a77..HEAD`: R1 (`src/atlas/skills/toolhost.py`, the child bootstrap), R2
  (`src/atlas/skills/runner.py`, the parent, and `runner_fetch` in `src/atlas/tools/web.py`), R3
  (`runner_sandbox.py`, `runner_windows.py`), R4 (running an enabled tool by name), R5 (`docs/skills/LEVEL3.md`),
  and the lead agent's fix to the macOS sandbox profile (`edf8d51`).
- The spec: `docs/handoff/P4_PLAN.md` ("Run the tool out of process", rewritten 2026-11-28) and
  `docs/handoff/P4A_S3_PROMPT.md`.
- **The design premise:** the runner is the security boundary. The static checker is defence in depth only, so
  **assume the tool's source is hostile and has passed the checker anyway.** The runner tests call it on raw
  source for that reason.

## Already verified by the lead agent (don't re-confirm unless a fix doesn't hold)
- All 3,010 tests pass natively outside a sandbox, including the 67 runner tests, with the real macOS
  `sandbox-exec` and local sockets.
- **By hand, under the fixed macOS profile:**
  - blocked: reading a planted home file and `/tmp` files, writing outside the tool's folder, the network, and
    launching programs;
  - allowed: normal CSV, decimal and JSON work.
- **Known limit, already recorded:** at the OS level, the names in the interpreter's, venv's and cwd's parent
  folders (the home folder included) can be listed. The audit hook still refuses `os.listdir`.

## What to look for, most important first
1. **Escaping the child**, with hostile code that skips the checker. Look for:
   - anything the audit hook doesn't see, or sees too late (work done before the hook is installed, references
     created before it, builtins reachable through objects the bootstrap leaves around, `ctx` proxy internals,
     the pipes' file objects);
   - ways to remove, replace or outlive the hook (threads, `atexit`, `__del__`, signal handlers, `gc`);
   - abusing the pre-imported allowed modules;
   - resource exhaustion that hurts the **parent**.
2. **The parent, which trusts nothing from the child:**
   - malformed, oversized or interleaved JSON lines;
   - requests that confuse the manifest or `decide()` checks: path tricks (`..`, symlinks, `~`, Windows forms,
     case), hosts (userinfo, IP forms, IDN, trailing dots, ports), redirects in `runner_fetch` (a 303 after a
     POST, cross-host hops, the manifest checked at every hop), and programs;
   - a request that is valid for the manifest but denied by policy (both checks must pass);
   - error text that leaks secrets or the parent's paths back to the child or the model.
3. **The environment and folder:** whether the child's environment is really built from scratch, the temp folder
   is removed even on a crash or timeout, and the planted `ATLAS_WEB_TOKEN`/`OPENAI_API_KEY` never reach the
   child.
4. **Limits:** wall clock, CPU, memory, output, call count. Whether killing reaches the whole process tree, and
   that no reader thread can hang the parent.
5. **The OS sandbox:** the macOS profile (what it allows, and whether it could be tighter while still starting
   Python), the bubblewrap arguments (read the code; it can't run here), whether everything fails closed, and
   whether the Windows Job object code looks right (read the code only).
6. **The parent's own process:** no audit hook is ever installed in it.

## Rules
- **Reproduce every finding** with a test or probe under `/tmp`, and paste the exact input and output. Use only
  harmless effects: read a file **you planted** in a temp folder, call `os.getcwd()`, connect to a listener
  **you started** on 127.0.0.1. Never read `~/.ssh`, keychains, or the real Atlas config or state. Never send
  anything off the machine.
- Use a temp HOME, and `PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring`. No real model API.
- **Calibrate severity:**
  - **P1:** a realistic path to files, network, processes or secrets, or to harming the parent;
  - **P2:** needs an unusual setup, or weakens a limit;
  - **P3:** theoretical or hardening.

  The stop rule: P1 and P2 get fixed; P3 is recorded as a known limit.
- Name roles only ("the builder", "the lead agent"), never model or product names.

## Finish with
- the findings, each with its severity, exact repro, observed output and a suggested fix;
- what you checked and found sound;
- your verdict: whether S4 (registering tools for the model) can be built on this.
