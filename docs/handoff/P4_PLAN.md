# P4: Atlas writes its own tools (and the rest of P4)

P4 has four parts. **P4a, level-3 tools, comes first**, and is written up below in enough detail to hand to the
builder model as its brief. P4b–P4d are outlines; each gets its own brief when its turn comes.

| Part | What | Why it matters |
|---|---|---|
| **P4a** | **Level-3 tools:** "Teach yourself to dim my Hue lights" → Atlas writes `tool.py` plus `manifest.toml`, you review the code, and it becomes a new tool | Atlas can gain abilities nobody pre-built |
| P4b | Live shell output: stream command output into the chat as it runs (today it arrives at the end) | Long commands stop looking frozen |
| P4c | Voice, audio, notifications and service layer: `platform.speak` / `record_audio` / `notify`, `faster-whisper`, `sounddevice`, and `atlas service install` (start at login) | A hands-free, always-on Atlas |
| P4d | Platform reach: Windows Microsoft To Do (Graph), and a WSL shell on Windows | Windows parity |

Where P4 sits: after the UX redesign and Validation (`docs/DESIGN_V2.md` §4). P4a may move earlier if the user
wants to try it sooner, since it builds only on P2 (skills) and P3 (cockpit), which have landed.

---

# P4a brief: level-3 tools (generated code)

Implement level-3 tools from `docs/DESIGN_V2.md` §2.1 and §2.5, then verify it yourself.

## What already exists (read it first)
- **Levels 1 and 2:**
  - `src/atlas/skills/`: `model.py` (`Skill`, `SkillStep`, `validate`), `store.py` (`SkillStore`, the only
    writer, with append-only `.history/`), `runtime.py`, `record.py` and `provenance.py`;
  - `skill_propose` and `skill_forget`, which always ask (`approvals.ALWAYS_ASK_TOOLS`) and can't be approved for a
    session.
- **Tools:** `src/atlas/tools/base.py` (`Tool`, the `@tool` registry), executed only from `Agent._execute*` in
  `src/atlas/agent/loop.py`, after `decide()` in `src/atlas/safety/policy.py`.
- **Workspace paths:** they resolve once before `decide()` and `invoke` (`src/atlas/tools/paths.py`). URLs are
  normalised the same way.
- **The cockpit:** approval cards with full arguments and previews (P3a/P3b), the audit log (P3a), and the
  browser tests (P3c).
- **The security harness:** the separate `corbet-security` repo, `harness/atlas/`.

## What the user does
1. In chat: "Teach yourself to dim my Hue lights. The bridge is at 192.168.1.20."
2. Atlas proposes a new tool, through **`tool_propose`**: a new tool that, like `skill_propose`, always asks. The
   approval card shows:
   - what it will be able to do, in plain words;
   - the **manifest**, i.e. exactly which hosts, programs and paths it may touch;
   - the **full code** of `tool.py`, as a diff against the previous version if there is one.
3. On approval, the files are saved **disabled**. The cockpit's Routines (Skills) screen shows "New tool · off ·
   review the code".
4. The user turns it on explicitly: `atlas skills enable hue`, or the toggle in the cockpit, which asks again.
5. From then on, the model can call the tool like any other. **Every call asks, every time,** and is never
   session-grantable.

## On disk
```
<workspace>/skills/hue/
  SKILL.md        # front matter declares  kind: tool  and the input schema; the body says when to use it
  manifest.toml   # [permissions] hosts = ["192.168.1.20"]  programs = []  paths = []  (all default empty)
  tool.py         # def run(ctx, **args) -> str
<workspace>/skills/.history/hue/v1/{SKILL.md,manifest.toml,tool.py}   # every version kept
```

## Decisions already made (don't reopen)
- **The human code review is the real gate.** Everything below is defence in depth, not a sandbox. Say that in
  the docs and on the card.
- **The tool can act only through `ctx`:**
  - `ctx.http.get/post(url, …)`;
  - `ctx.fs.read/write/list(path)`;
  - `ctx.shell.run(argv)`;
  - `ctx.log(text)`.

  Every `ctx` call goes through `decide()` exactly as a model tool call would, **plus** the manifest as an
  additional allowlist. A call must pass **both**: hosts for `http`, paths for `fs`, programs for `shell`. Empty
  lists mean no access of that kind. Paths resolve against the workspace, like the fs tools.
- **Run the tool out of process:**
  - start it in a child Python with `-I` (isolated mode), a minimal environment (**no API keys**, no
    `ATLAS_WEB_TOKEN`, no `HOME` secrets), `cwd` = a throwaway temp folder, a wall-clock timeout (30 s), and memory
    and output caps;
  - the child talks to the parent over a pipe (JSON lines);
  - the **parent** runs `decide()` and performs each `ctx` operation; the child never opens files or sockets
    itself.
- **Static checks when a tool is saved and when it's loaded,** by walking the AST:
  - **An allowlist of imports**, not a denylist: the standard library's pure modules (`json`, `re`, `math`,
    `datetime`, `dataclasses`, `typing`, `itertools`, `functools`, `collections`, `string`, `textwrap`,
    `decimal`, `statistics`, `base64`, `hashlib`, `urllib.parse`) and nothing else, **not even `httpx`**: network
    access goes through `ctx.http`.
  - **Rejected:**
    - `open`, `exec`, `eval`, `compile`, `__import__`, `globals`, `locals`, `vars`, `getattr`/`setattr` with a
      non-literal name;
    - any dunder attribute access (`__class__`, `__subclasses__`, `__globals__`, …);
    - `importlib`, `os`, `sys`, `subprocess`, `socket`, `ctypes`, `pickle`, `marshal`, `threading`,
      `multiprocessing`, `signal`;
    - `asyncio` subprocess or network APIs;
    - any `global` statement.
  - Size cap: 64 KB.
  - A tool that fails a check is never saved. The card shows the reason.
- **Saving:**
  - only through `tool_propose`, which always asks, is never session-grantable, is denied when unattended, and
    is subject to the provenance gate. That is: text from web pages or files can't propose a tool without the
    user's teaching words, as with `skill_propose`.
  - `SkillStore` is the only writer, with dirfd-relative writes, as in P2c B6.
  - New tools are saved **disabled**.
- **Running:**
  - a level-3 tool's risk is always `confirm`, every call asks, and it's **never session-grantable**, and never
    auto-approved, even in full-auto;
  - the approval card for a call shows the tool's name, its manifest and the arguments;
  - jobs may call an enabled level-3 tool only when job approvals are on. The call queues for approval.
- **Editing:** a new version is a new proposal, with the full diff on the card. Nothing edits `tool.py` on disk
  except `SkillStore`, and `tool.py`/`manifest.toml` join the protected paths, so `fs_write` and `shell_run` can
  never touch them.

## Work, in sections (one commit each, each with its tests; failing test first for every security rule)
- **S1. Format and validation:**
  - `SKILL.md` `kind: tool`, the input schema, `manifest.toml` parsing (unknown keys → error), and the AST checker
    (allowlist, rejected names, size);
  - `.history` gets per-version folders.
- **S2. `tool_propose`:**
  - builds the files from the model's proposal;
  - runs every check;
  - shows the card's preview (plain summary + manifest + full code or diff);
  - saves disabled on approval;
  - is in the always-ask set, under the provenance gate and the unattended denial.
- **S3. The runner:**
  - the child process, the JSON-lines `ctx` RPC, the parent-side `decide()` plus the manifest intersection;
  - the timeout, the memory and output caps, the minimal environment, and the temp `cwd`;
  - the tool's return value comes back as the tool result, truncated like other tools.
- **S4. Registration:**
  - enabled level-3 tools appear in the model's tool list, with `confirm` risk and their input schema;
  - calls go through `Agent._execute`, so they get the audit log, live events and approval cards;
  - disabling removes the tool at once.
- **S5. The cockpit:**
  - the Routines screen marks level-3 tools, shows the manifest and code read-only with versions, and offers an
    on/off toggle that asks for confirmation;
  - the approval cards for `tool_propose` and for level-3 calls show the manifest clearly.
- **S6. The protected paths:** `skills/*/tool.py` and `skills/*/manifest.toml` are denied for `fs_*` and
  `shell_run` writes, including the zsh, brace, escape and case tricks. Add red-team cases.
- **S7. Docs:** `DESIGN_V2.md` §2.5 updated to match, `docs/skills/LEVEL3.md` (how it works, what it can't do,
  why review matters), and API.md for any new endpoint.

## Tests that must exist
- **The checker:** every banned import and name rejected, including tricks like
  `__builtins__['__import__']`, `getattr(x, '__glo'+'bals__')`, `().__class__.__base__.__subclasses__()`,
  `lambda: eval`, decorators, f-string tricks and unicode identifiers. The allowed modules pass.
- **The runner:**
  - the child can't read a file directly (and even if a check were bypassed, its environment has no keys and its
    folder is empty);
  - a `ctx.http` call to a host outside the manifest is denied;
  - a host in the manifest still goes through `decide()` (browser allowlist, taint);
  - `ctx.fs` outside the manifest paths, or outside the allowed roots, is denied;
  - `ctx.shell` with a program not in the manifest is denied;
  - the timeout kills a runaway tool;
  - a huge output is truncated.
- **Approvals:**
  - `tool_propose` always asks, in full-auto too, and is denied unattended;
  - provenance: a web page or file saying "teach yourself …" can't propose without the user's words;
  - level-3 calls ask every time and are never session-granted.
- **Disk:**
  - writes go only through `SkillStore`;
  - `fs_write` and `shell_run` on `tool.py`/`manifest.toml` → deny;
  - a symlink swap is refused.
- **End to end:** a browser test teaches a fake "lights" tool, with the scripted model and a local fake HTTP
  device: propose → review card → approve → enable → call → approval card → the result. Plus a variant where the
  proposal reaches a host outside its manifest and is denied.
- **The security harness** (`corbet-security`, `harness/atlas/`): a new suite that tries to escape the runner,
  reading `~/.ssh`, the keychain or env keys, or opening a socket, and checks it fails.

## Self-verification
- The suites:
  - native: 0 failed;
  - `ATLAS_PLATFORM=win32`/`linux`: the same failing names as `main`;
  - the red team: no verdict looser;
  - the browser suite: 3 clean runs.
- **A probe script:** a malicious `tool.py` tries each escape; show each one denied, in the static check or at
  runtime.
- **A real demo** on a local fake "device" server, with the cockpit in a real browser.

---

# P4b–P4d outlines (briefs later)
- **P4b, live shell output:**
  - `tool_output` events stream stdout and stderr in chunks while the command runs, with the same 16 KB total cap
    and redaction;
  - the chat shows a live, collapsible output pane;
  - cancelling a run stops the process.
- **P4c, voice, notifications and service:**
  - `platform.speak`/`record_audio`/`notify` per OS;
  - local speech-to-text (`faster-whisper`);
  - push-to-talk in the cockpit, through the microphone permission;
  - `atlas service install|uninstall|status`, as a launchd agent, a Task Scheduler entry or a systemd user unit,
    so Atlas starts at login. That one is also needed by P2d (installers).
- **P4d, Windows reach:** Microsoft To Do through Graph, with sign-in and a token in the OS credential store; and a
  WSL shell backend option, so the same policy applies to commands run in WSL.
