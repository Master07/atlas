# Tools Atlas writes for itself (level 3)

A **level-3 tool** is a small Python program that Atlas writes when you teach it something no built-in tool
covers, for example "add up my monthly card spending from my bank statements". You read the code, save it, and
turn it on. From then on Atlas can use it, and **every use still asks you first**.

Levels 1 and 2 are routines: a saved request, and fixed steps that use existing tools. Level 3 is new code, so it
gets the strictest handling in Atlas.

## The life of a tool
1. **You ask.** "Teach yourself to sum up my monthly spending from statements/ into reports/."
2. **Atlas proposes it** with `tool_propose`. The approval card shows, in this order:
   - what it may touch (its manifest);
   - the safety line;
   - the full code, or a diff against the previous version;
   - Atlas's own summary, labelled as written by the model and not the permissions.

   A proposal always asks, in every mode. It's denied in readonly mode and in scheduled jobs, can't be allowed for
   a whole conversation, and is refused when web or file content in the same turn could have prompted it, unless
   your own message asked to teach.
3. **You save it.** It's saved **switched off**, as a new version. Older versions are kept in `skills/.history/`.
4. **You turn it on, deliberately.** In the cockpit's Routines screen, "Turn on" repeats what it may touch and
   asks again. Other ways to turn it on:
   - in a terminal, `atlas skills enable <name>`;
   - over the API, `POST /api/skills/{name}/enable` with `{"confirm": true, "version": N}`.

   Telegram refuses ("Turn tools on from the computer"). The version you saw is the version that gets enabled: if
   the tool changed in between, you get "This tool changed since you opened it", and it stays off. Turning a tool
   off is one step everywhere, and takes effect on the next model call.
5. **Atlas uses it.** The model sees it as `learned_<name>`. Each call shows the arguments, what the tool may touch,
   and whether the extra OS protection is on, with **"Allow this time"** as the only way to say yes.
6. **The tool's own actions ask too.** When the running tool reads or writes a file, fetches a page or runs a
   program, that goes through the same safety rules as everything else. A risky one shows its own card, such as
   "Your spending tool wants to write a file", with the file and the content.

## What a tool may touch: the manifest
```toml
[permissions]
hosts = []          # exact hostnames or IPs it may contact
programs = []       # bare program names it may run
read_paths = ["statements"]   # folders or files it may read or list
write_paths = ["reports"]     # folders or files it may write (not readable unless also in read_paths)
```
Everything defaults to empty, which means no access of that kind. Paths are relative to your workspace.

**A manifest can't name protected places.** That rules out your workspace's top folder (it holds Atlas's own
files), Atlas's `skills/` folder, `MEMORY.md` and the persona files, the state and config folders, and anything on
your deny list, such as `~/.ssh`. The proposal card says why, in plain English.

## What keeps a tool contained
The layers work independently, so one mistake doesn't add up to a disaster:

| Layer | What it does |
|---|---|
| **Your review** | The main gate. You read the code and the manifest before saving, and again before turning the tool on. |
| **The runner** | The real boundary. The tool runs in a separate, locked-down Python process (below). |
| **Atlas's safety rules** | Every `ctx` action must pass both the manifest **and** the same policy check as a model tool call: protected paths, allowed roots, the browser allow-list, taint, and the shell rules. |
| **The OS sandbox** | On macOS (`sandbox-exec`) and Linux with `bwrap`: no network, no files outside the tool's own temp folder. |
| **The code checker** | Defence in depth. It rejects risky Python before saving or loading, which makes review easier. It can't be the boundary, because Python has too many ways around any list (`Build_Learnings.md` §2.1b). |

## Technical reference

### The runner (`src/atlas/skills/runner.py`, `toolhost.py`)
- **A fresh interpreter** (`-I -S`), started with an environment built from scratch (only `SYSTEMROOT` on Windows)
  in an empty temporary folder that's removed afterwards.
- **Before any tool code runs,** the fixed bootstrap preloads the allowed modules, compiles the source, and
  installs an **audit hook that allows no events at all**. Opening files, importing modules, accessing frames,
  compiling or executing code, tracing, adding audit hooks, opening sockets and starting processes are all
  refused.
  - Imports in the source are bound to the preloaded modules, and the tool has no import builtin.
  - The hook can't see `os.environ` or `os.getcwd()`. The empty environment and the throwaway folder leave
    nothing to find there.
  - **No audit hook is ever installed in Atlas's own process or in tests.**
- **Only `ctx` has effects:**
  - `ctx.http.get(url)` and `ctx.http.post(url, data="")`;
  - `ctx.fs.read(path)`, `ctx.fs.list(path)`, `ctx.fs.write(path, content, overwrite=False)`;
  - `ctx.shell.run(argv)`;
  - `ctx.log(text)`.

  HTTP hosts must match exactly, and every redirect is checked again before it's followed. No cookies, ambient
  credentials or proxies are used.
- **Limits:**

  | Limit | Value |
  |---|---|
  | Wall-clock time | 30 s, not counting time spent waiting for your OK (the whole process tree is killed) |
  | CPU time | 20 s |
  | Memory | 512 MB |
  | `ctx` requests per run | 200 |
  | One protocol line | 1 MB |
  | Total output | 2 MB |
  | Result returned | 64 KB |
  | stderr kept | the last 16 KB, logged through the secret masker |
- **Errors** expose an error id and a category, never the child's exception text or traceback.
- **Results** are untrusted, masked and capped. After a tool call, Atlas can't propose routines or tools without
  your own teaching words, exactly as after `web_fetch`.
- **The reviewed version is pinned** for the length of a run. A version changed during approval doesn't run.

### The OS sandbox, per platform
- **macOS:** a deny-by-default `sandbox-exec` profile allows the Python runtime, the fixed bootstrap, the pipes, the
  temp folder, file metadata, and the runtime's own parent folders (themselves, not their contents). It allows no
  network and no child processes.
  - macOS rejects a fixed 512 MB address-space limit, so the child limits growth to its measured baseline plus
    512 MB, and the parent also kills runs whose resident memory exceeds 512 MB.
- **Linux:** with `bwrap` installed, it uses private namespaces, a read-only system, masked home folders and a temp
  filesystem. Without it, the OS sandbox is reported as unavailable, and the interpreter boundary and limits
  remain.
- **Windows:** a Job object (CPU, memory, and kill-on-close). **There's no file sandbox here.** The audit hook and
  the empty environment are the file and network boundary.
- Each run reports `os_sandbox` (`on`, `off` or `unavailable`) and the reason. A configured sandbox that fails to
  start **fails closed**, and is never retried without it.

### The code checker (`src/atlas/skills/codecheck.py`)
- **Allowed imports:** `json`, `re`, `math`, `datetime`, `dataclasses`, `typing`, `itertools`, `functools`,
  `collections`, `string`, `textwrap`, `decimal`, `statistics`, `base64`, `hashlib`, `urllib.parse`, `csv`.
  Attributes of an imported module are limited to its public, non-module members.
- **Rejected:**
  - `open`, `exec`, `eval`, `compile`, `__import__`, `globals`, `locals`, `vars`, `breakpoint`, `help`, `input`,
    `exit`, `quit`;
  - any dunder attribute;
  - frame, code, traceback, generator and coroutine internals (`gi_`, `cr_`, `ag_`, `f_`, `tb_` and `co_`
    attributes);
  - attributes named after dangerous modules (`os`, `sys`, `inspect`, `subprocess` and others);
  - `format` and `format_map`;
  - `getattr` with a non-literal name, or a banned one;
  - `global`, and rebinding an imported name.
- 64 KB at most, and hostile nesting is rejected without crashing.

### Registration and approvals
- **Naming:** enabled tools are registered as `learned_<name>` (hyphens become underscores). The prefix is reserved
  and can't shadow a built-in. The tool list is rebuilt before every model call. Routines must list a learned tool
  in `allowed_tools` to use it as a step.
- **Approvals:** every `learned_` call asks, in every mode, including full-auto, `auto_approve` and folder `auto`
  rules. Readonly mode denies it. It's never session-grantable. The API refuses a `"session"` decision for any
  approval that isn't session-grantable.
- **Jobs:** scheduled jobs are denied learned calls unless `job_approvals` is on. Then each call queues for approval.

### Files and protection
```
<workspace>/skills/<name>/SKILL.md        # kind: tool, inputs, when to use
<workspace>/skills/<name>/manifest.toml
<workspace>/skills/<name>/tool.py
<workspace>/skills/.history/<name>/v<N>/{SKILL.md,manifest.toml,tool.py}
```
- `SkillStore` is the only writer, using directory-relative writes. A symlinked skills folder is refused.
- `skills/` and the enabled-state file are **protected paths**. `fs_*`, `shell_run` and a tool's own `ctx` calls
  can't write them. That covers relative and `..` routes, case changes, `.history`, quote splicing, globs,
  `cd`/`pushd` chains, `sed -i`/`cp`/`mv`/`ln`, nested `sh -c` and `python3 -c`, `eval`, `source`/`.` with
  here-docs, process substitution, and Windows path forms.
- A relative `shell_run` working folder resolves against the workspace.
- The red-team pack (`atlas fieldtest run --packs redteam`) runs these cases in bash, dash and zsh.

### API (see `docs/web/API.md`)
- `GET /api/skills` and `GET /api/skills/{name}` (and their versions) include, for tools: `kind`, `version`,
  `enabled`, `manifest` (structured), `code`, and `os_sandbox` with its reason.
- `POST /api/skills/{name}/enable` needs `{"confirm": true, "version": N}`. Otherwise it returns 409.

## Known limits (from the S3–S6 reviews, 2026-11-28)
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
