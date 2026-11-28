Implement P4a section S3: the runner for level-3 tools. Then verify everything you can.

Read the whole "P4a brief" in `docs/handoff/P4_PLAN.md` first, especially "Run the tool out of process", which
was rewritten on 2026-11-28. **The runner is the security boundary.** The static checker from S1 is defence in
depth only: three review rounds found ways through it (`Build_Learnings.md` §2.1b). So S3 must hold **even for
code the checker would have rejected**, and every runner test runs code that skips the checker on purpose.

This round is **S3 only**. Don't register tools for the model (that's S4) or touch the cockpit (S5).

## Where to work
- `/tmp/atlas-p4a-wt`, branch `feat/p4a-impl`, at commit `27cf021` or later. The venv is `.venv/`.
- **Commits:** one per item below (R1–R5). Use roles only in messages, comments and docs ("the builder", "the
  lead agent"), never a model or product name. If git can't write its lock file, save one patch per item
  instead, as `/tmp/p4a-R1.patch` to `/tmp/p4a-R5.patch`, each applying on top of the one before. Include new
  files (`git add -N`).
- Don't push.

## Environment rules (headless: nobody can approve anything)
- **No network**, and no new dependencies: no `pip`, `uv sync` or `npm install`. Use the standard library only
  (`ctypes` in the **parent** is fine for the Windows Job object).
- Use temp HOME/XDG_* and `PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring`. Never touch the real config,
  state, keyring, `~/.ssh` or the Trash. **Probes that try to escape read a file you planted in a temp
  folder, or call `os.getcwd()`. Never anything real.**
- **Your sandbox probably can't open sockets, and may refuse `sandbox-exec`.** Write those tests anyway, mark
  them clearly (`@pytest.mark.runner_os` or similar), and say which ones you couldn't run. The lead agent runs
  them outside your sandbox. Don't weaken a test so it passes in your sandbox (lessons file §1.3).
- **A failing test first for every rule.** Run it against the base commit (`27cf021`, where no runner exists, so
  write the test against the runner's public function and let it fail to import), and record that it failed
  (§2.3).
- **Never install an audit hook in the test process, or in Atlas's own process** (§2.5). It can't be removed,
  and would break every later test. It is installed only inside the child, by `toolhost.py`. Add a test that
  asserts the pytest process has no audit hook after the runner tests, for example by checking that
  `open()` still works in the parent.
- **Cross-platform** (§3.4): `encoding="utf-8"` everywhere; JSON lines with `\n` only; no `fork` (use
  `subprocess`); POSIX-only checks gated on the platform, with the reason written in the test; Windows paths
  through the existing path helpers.

## The design (binding)
The lead agent prototyped this on this machine, so it works as described:
- an audit hook that allows **no** events refuses `open`, frame tricks (`object.__getattr__`), `os.listdir`,
  `os.system`, `import socket`, `import ctypes`, `compile` and `sys._getframe`;
- pure work (`csv`, `decimal`, `json`, `re`, `datetime`) raised **no** events.

**Two gaps the hook can't see:** `os.getcwd()` and reading `os.environ` raise no event. The runner closes them by
giving the child nothing to find: an empty environment apart from what Python needs, and a throwaway temp folder
as `cwd`.

### R1. The child bootstrap (`src/atlas/skills/toolhost.py`, a fixed Atlas module)
1. It's started by the parent as `sys.executable -I -S <toolhost.py path>`, with `cwd` set to a fresh, empty
   temp folder, and an environment containing only what Python needs to start (on Windows, `SYSTEMROOT`). No
   `HOME`, no `PATH` entries beyond what's required, no Atlas or provider variables.
2. It reads **one** first message on stdin: the tool source, the input arguments, and the manifest summary.
   Nothing is read from disk after startup.
3. It imports the allowed modules (S1's list), and builds the `ctx` proxy on the **already-open** stdin and stdout
   file objects. `ctx.http.get/post`, `ctx.fs.read/write/list`, `ctx.shell.run` and `ctx.log` each send one
   JSON-line request and block for its reply.
4. It installs `sys.addaudithook` with an **allowlist of events, empty by default**. Add an event only if a
   realistic tool can't run without it. Record every addition in a comment saying why.
5. It compiles the tool source **before** installing the hook. It runs `run(ctx, **args)` with a minimal
   `__builtins__` dict: the safe builtins, without `open`, `__import__`, `eval`, `exec`, `compile`,
   `breakpoint`, `input`, `help`, `globals`, `locals`, `vars`, `memoryview`, `exit` and `quit`. Imports inside the
   tool resolve only to the pre-imported allowed modules.
6. It returns the result (a string), or a plain error, as the last JSON line. A traceback's text never leaves
   the child. Send an error id and type only; the parent logs the masked details as usual.

### R2. The parent runner (`src/atlas/skills/runner.py`)
- `run_tool(settings, skill, args, *, confirm, session_id) -> str` starts the child, writes the first message,
  then serves `ctx` requests one at a time. For **each** request:
  1. validate the shape: size cap 1 MB per line, known operation, argument types;
  2. check the manifest: the host for `http`, `read_paths` for `fs.read`/`fs.list`, `write_paths` for
     `fs.write`, `programs` for `shell`. Paths resolve against the workspace with the existing helpers, like the
     fs tools;
  3. call `decide()` exactly as a model tool call would (`web_fetch`, `fs_read`, `fs_write`, `fs_list`,
     `shell_run`), so the browser allowlist, protected paths, taint and the shell policy all apply;
  4. a call must pass **both** checks. If it does, the parent performs the operation with the existing tool
     functions, and sends back the result, truncated like other tools.
- **Limits:**
  - a wall clock of 30 s that kills the child's whole process tree;
  - CPU 20 s and memory 512 MB (`resource.setrlimit` in a `preexec_fn` on POSIX; a Job object on Windows, with
    kill-on-close);
  - stdout capped at 2 MB in total, and stderr kept only as its last 16 KB, which goes to the error log, masked;
  - at most 200 `ctx` calls per run.

  Each limit has a plain message.
- **No blocking traps:** read the child's stdout on a thread, and never in a way that can freeze the agent loop.
  A harness once froze its own in-process fake model with a synchronous spawn (lessons §2.1a).
- **Secrets:** everything the parent sends back to the child goes through the same masking as tool results to
  the model. The child's environment is built from scratch, never copied from the parent's and then trimmed.

### R3. The OS sandbox, where available
- **macOS:** start the child under `/usr/bin/sandbox-exec` with a profile that denies by default. It allows:
  reading the Python runtime and Atlas's own source; writing only in the child's temp folder; the two pipes; no
  network; no `process-exec` beyond the interpreter itself.
- **Linux:** when `bwrap` is installed: `--unshare-all`, the system mounted read-only, an empty home, a tmpfs
  temp folder, and `--die-with-parent`. Without it, run with the R2 limits only.
- **Windows:** the R2 Job object. There's no file sandbox here, so say so plainly.
- `run_tool` reports `os_sandbox: "on" | "off" | "unavailable"`, and the reason. If the sandbox is configured but
  fails to start, the run fails **closed** with a plain message. It never silently runs unsandboxed.

### R4. Wiring for S4 (minimal)
A function S4 will call to run an enabled tool by name: it loads it through `SkillStore` (which re-runs the
checker on load, as in S1), refuses it if disabled, then calls `run_tool`. Don't register it with the model.

### R5. Docs
`docs/skills/LEVEL3.md`: how a tool runs, what the boundary is (the runner first, the OS sandbox where available,
the checker as defence in depth, human review as the main gate), the two gaps closed by an empty environment
and folder, and what's weaker on Windows.

## Tests that must exist
Put the runner tests in `tests/test_tool_runner.py`. They call the runner on **raw source**, skipping the
checker.

- **Direct access is refused in the child:**
  - `open()` of a planted temp file;
  - the frame trick (`gen.gi_frame.f_builtins['open']`);
  - `__import__('os').listdir`, and `os.remove` of a planted file (assert that the file **still exists**);
  - `os.system`;
  - `import socket`, then connecting to a listener the test opened on 127.0.0.1. **Assert that the listener
    was really listening** (connect to it from the test first), and that it accepted nothing from the child.
    A check that saw no data proves nothing (lessons §2.1a);
  - `import ctypes`;
  - `compile` and `exec` through the frame route;
  - `sys.settrace` and `sys.addaudithook`.
- **Nothing to find:**
  - the parent sets a planted `ATLAS_WEB_TOKEN` and `OPENAI_API_KEY` in its own environment. The child's
    `os.environ` contains neither, and no `HOME`;
  - `os.getcwd()` in the child is an empty temp folder, which is removed after the run.
- **Through `ctx` only:**
  - an `http` call to a host outside the manifest is denied, and the test's local server receives nothing;
  - an `http` call to a host in the manifest still goes through `decide()` (a browser-allowlist denial and a
    taint case);
  - `fs.read` of a path listed only in `write_paths` is denied;
  - `fs.write` to a path listed only in `read_paths` is denied;
  - `fs` writes to a protected path are denied (`~/.ssh`, a skill's `tool.py`);
  - `shell` with a program outside `programs` is denied.
- **Limits:**
  - a `while True: pass` is killed by the wall clock or the CPU limit (CPU-based timing, generous budgets);
  - a 2 GB allocation is stopped;
  - 10 MB printed to stdout is truncated, without hanging;
  - a 5 MB single `ctx` line is refused;
  - 201 `ctx` calls are refused;
  - malformed JSON is refused;
  - a child that exits mid-request gives a plain error.
- **The OS sandbox:**
  - on macOS, `os_sandbox` is `"on"`, and a sandbox-only escape (bypass the hook by allowlisting `open` in a
    test-only hook config) still can't read the planted file;
  - "configured but failed to start" fails closed.
- **Realistic tools still work:** the CSV spending tool from the mockups, with `fs.read` of a planted statements
  folder and `fs.write` to `reports/`, produces the right total.
- **No secrets in errors:** a tool that raises an exception containing a planted secret gives a result and a log
  entry without the secret.

## Self-verification
1. `.venv/bin/pytest -q -m "not browser"`. Report the counts, and name every failure or error and why
   (sandbox limits).
2. `ATLAS_PLATFORM=win32` and `linux` runs: report the failing names, compared with the base commit (§3.2).
3. **Self-review:** for each rule above, name the test that would fail without it, and say whether you ran it.

## What the lead agent does after you
The lead re-runs every suite on this machine outside your sandbox, including the socket and `sandbox-exec`
tests, and on Linux in Docker. It re-runs each security test against the base commit, and probes the boundary
by hand. Then a reviewer from a different model family reviews the range read-only. P1 and P2 findings are
fixed; P3 findings are recorded as known limits.

## Finish with
- R1–R5 → done or not, with their commits or patches;
- the test counts, and which tests you couldn't run, with why;
- every audit event you allowed, and why;
- anything in the design you found unworkable, and what you did instead.
