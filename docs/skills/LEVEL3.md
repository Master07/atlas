# Level-3 tools

A level-3 tool contains `SKILL.md`, `manifest.toml` and `tool.py`. Human review
of the full source is the main gate. The runner is the security boundary;
the static checker is defence in depth and makes review easier. Checker
acceptance does not establish that code is safe.

S3 provides `run_tool(settings, skill, args, *, confirm, session_id)` and
`run_enabled_tool(settings, name, args, *, confirm, session_id)`. The latter
loads through SkillStore, rechecks the source and refuses disabled tools.
The agent adapter exposes enabled tools as `learned_<name>`, replacing hyphens
with underscores (for example, `spending-total` becomes `learned_spending_total`).
The `learned_` prefix is reserved; built-ins cannot register it and skills
cannot reuse a built-in's name. Descriptions include when-to-use guidance
(up to 600 characters), and parameters come from the declared inputs.

New or edited tools are saved disabled. To turn one on:

- Run `atlas skills enable <name>` at a terminal. Atlas shows the manifest,
  safety review line and full code, then asks for confirmation, defaulting
  to **no**. Redirected input cannot enable tools.
- The web API requires `{"confirm": true, "version": N}` at
  `POST /api/skills/{name}/enable`. Review the current source first; a missing
  confirmation or stale version returns 409. This is the API contract for
  the future cockpit toggle; this section adds no cockpit screens.
- Telegram refuses tool enabling: “Turn tools on from the computer”.
  `/skills disable <name>` disables it in one step.

Enabling re-runs the checker on the stored source and manifest. It grants no
approval for execution. Every learned call has confirm risk and asks every
time, including full-auto, auto_approve and folder-auto policies. Readonly
mode denies it. There is no session grant. The approval question identifies
Atlas as the author, names the tool and version, shows the arguments and
plain manifest lines, and reports the expected OS sandbox state and reason.
The live tool_end event reports the actual `os_sandbox` and
`os_sandbox_reason` from the runner. A sandbox selected but unable to start
fails closed.

The reviewed version stays pinned across the runner reload/run using the
existing skill-publication lock. Source publication and other learned runs
wait for that run to finish. Disabling uses the separate enabled-state lock
and remains available during a run.

The model tool list is rebuilt before every model call. Disabling or deleting
a tool removes it on the next call; stale calls return an error without
running code. Routines must explicitly list learned step tools in
`allowed_tools`. Active narrowing still applies to calls by name.

Calls use the same agent execution path as built-ins, with audit records,
live events and taint flags. Results are untrusted, masked and capped at 64 KB;
third-party output cannot teach a skill or tool without the user's teaching
words, just as with web_fetch. Runner errors remain plain error categories,
without parent exception text or tracebacks.

Scheduled jobs deny learned calls unless `job_approvals` is enabled. When it
is enabled, each call queues through the existing job approval flow, including
the full review preview. Each ctx operation still passes the runner's manifest
and policy gates and may require another approval.

The parent launches a fresh interpreter with `-I -S`, an environment built
from scratch (only SYSTEMROOT on Windows), and an empty temporary working
folder. It preloads the allowed pure standard-library modules, compiles the
source and installs an audit hook before calling tool code. **No audit events
are allowed.** Opening files, importing more modules, accessing frames,
compiling or executing new code, tracing, installing audit hooks, opening
sockets and starting processes are refused. Imports in source are bound to
the preloaded modules before compilation; the tool has no import builtin.
Precompiled code is called without granting an `exec` audit exception.

The hook cannot see `os.environ` reads or `os.getcwd()`. The empty environment
and throwaway folder close these two gaps by giving the child nothing useful
to find. The folder is removed after execution. Neither pytest nor the parent
installs an audit hook.

Only `ctx` grants effects:

- `ctx.http.get(url)` and `ctx.http.post(url, data="")` return response text.
  POST data is UTF-8 text. No ambient cookies, credentials or proxies are used.
- `ctx.fs.read(path)`, `ctx.fs.list(path)` and
  `ctx.fs.write(path, content, overwrite=False)` use workspace-relative paths.
- `ctx.shell.run(argv)` quotes each argument for the platform's shell.
- `ctx.log(text)` writes masked text to the parent log.

Every effect request must pass its manifest allowlist **and** the existing
policy decision. HTTP hosts are exact; redirects undergo both checks again
before a request is sent. Read/list permissions and write permissions are
separate. Existing protected paths and workspace roots still apply. Each
confirmation includes taint flags from earlier read results in the run.
`confirm(question) -> bool` receives the masked review text. The agent carries
conversation taint into its outer approval and any ctx approval.
All replies and returned results pass through the shared secret masker.

The parent uses threaded pipe reads and writes with a wall deadline. Limits
are 30 seconds wall time, 20 seconds CPU, 512 MB memory, 200 ctx requests,
1 MB per protocol line and 2 MB total stdout. Results are capped at 64 KB;
only the last 16 KB of stderr is retained and logged through the masker.
Errors expose an id and category, with no child exception text or traceback.
The parent logs the masked category. A wall timeout kills the child process
group on POSIX; closing a Windows Job kills its descendants.

On macOS, sandbox-exec denies by default and permits only the Python runtime,
the fixed bootstrap, the pipes and the temporary folder. It grants no network
or child execution. Darwin reserves a large nonresident virtual address range;
a finite 512 MB absolute address-space limit is rejected by the kernel. The
parent measures the fixed runtime baseline before sending tool source, and
the child sets a hard limit of baseline plus 512 MB, before tool compilation.
A parent monitor also kills runs whose resident memory exceeds 512 MB. The
resident monitor is sampled; the hard growth limit is enforced by the kernel.
This differs from Linux's absolute 512 MB address-space rlimit.

On Linux, installed bubblewrap runs with private namespaces, a read-only
system, masked home directories and a temporary filesystem. Without bubblewrap,
the OS sandbox is reported unavailable and the interpreter boundary and
resource limits remain. On Windows a suspended child joins a Job object before
it starts, with CPU, memory and kill-on-close limits. **Windows has no filesystem
sandbox here**, so its additional OS protection is weaker than macOS's and
bubblewrap's. Native Windows execution still requires independent verification.

`report_sandbox(os_sandbox="on"|"off"|"unavailable", reason=...)` emits structured
status for the agent adapter and the parent log. The returned string also
carries `os_sandbox` and `os_sandbox_reason` attributes. A configured sandbox that
fails to start fails closed; the runner never retries without it.

## Known limits (recorded after the S3 review, 2026-11-28)
Each was reproduced and rated P3, meaning hardening, not a realistic path to files, network, processes or
secrets. Under the stop rule, they are recorded rather than fixed:
- **Unicode look-alikes in manifest paths.** `write_paths` accepts fullwidth `ｓkills` and U+2044 `⁄`; these name different paths and cannot reach the protected `skills/` folder.
- **macOS: folder names above the runtime.** Python reads its own parent folders as it starts, so the sandbox
  profile allows those folders themselves (not their contents). At the OS level, the *names* in them, the home
  folder included, can be listed. The audit hook still refuses `os.listdir`.
- **Unaudited dunder access.** `object.__getattribute__(…, '__subclasses__')` raises no audit event, so a tool can
  enumerate classes. Probes found no route from there to files or processes: every effect still hits an audited
  event, the OS sandbox and the empty environment.
- **A tool can forge its own result line** by writing to the pipe. That gives it nothing beyond `return …`: the
  tool's author chooses its result anyway, and the child is killed once a result is accepted. Hardening later:
  keep the pipe handles off `ctx`, and use a dedicated descriptor.
- **`runner_fetch` keeps POST on a 303 redirect.** The manifest and policy are still re-checked at every hop.
  Switching to GET on a 303 is a correctness fix for later.
- **Result text can contain partly masked install paths** (for example a module's `__file__`). Secrets are masked,
  but path structure can remain.
- **Linux: the `bwrap` sandbox is not yet tested on a real host.** The CI container image has no `bwrap`, so only
  the argument shape is tested there.
- **Windows: no file sandbox.** The Job object limits memory, CPU and lifetime; the audit hook and the empty
  environment are the file and network boundary there.
- **Disguised dynamic shell commands (applies to `shell_run`, not only tools).** `eval`, `source`, `.` and shells
  reading here-docs are scanned like `sh -c`. A command that runs text the scanner can't read in advance is
  denied when it names a protected file. A name deliberately split apart, as in
  `eval "$(printf 'echo x > ../MEM''ORY.md')"`, still gets **ask**, not deny: you must approve a visibly unusual
  command. The structural fix is to run `shell_run` under the OS sandbox, the same way tools run, so the operating
  system blocks writes to protected folders however a command is phrased. That's a planned follow-up.
