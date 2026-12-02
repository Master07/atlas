# Atlas v2 — Design & Review

Status: proposal · Branch: `design/v2-crossplatform-skills-cockpit` · Baseline: 197 tests passing, 35 tools

Three goals:

1. **Cross-platform** — one codebase that runs on macOS and Windows (Linux as a bonus).
2. **Teachable** — the user can teach Atlas new behaviour in plain English or by demonstration.
3. **Cockpit v2** — a web UI that is genuinely great to use (Figma design linked at the end).

This doc is written so an implementing agent (Command Code / Muse) can execute it phase by phase.
Every phase ends with `uv run pytest -q` green and new tests for the new behaviour.

---

## 0. Review of the current code (2026-11-24)

**State of the Muse audit (AUDIT_MUSE.md):** A1–A4 (shell bypasses), A5 (session grants now exact-call,
shell/security excluded), A11 (timeout clamp), A13 (mode is `Literal`) are fixed in code. Good work.

**Still open / new findings**

| ID | Sev | Finding | Where | Fix (phase) |
|---|---|---|---|---|
| R1 | High | Policy-critical files live inside the writable workspace: `scope.txt`, `approvals.log`, `security-log.jsonl`, persona + `MEMORY.md`. `fs_write` (with one approval) can widen scan scope, tamper with the audit log, or plant persistent prompt instructions. | `safety/scope.py`, `approvals.py`, `agent/memory.py` | Move scope + logs to `state_dir`; add workspace control files to an internal "protected" list that file/shell tools can never write (P1) |
| R2 | High | Web cockpit has no Origin/Host check. Loopback without a token is reachable by any web page via CSRF / DNS rebinding (POST `/api/run`, POST `/api/approvals/{id}`). | `interfaces/web.py:182-260` | **Implemented P3a:** mandatory generated token/keyring fallback, server-side cookies, exact Host/Origin guards; see `web/API.md` |
| R3 | Med | Path checks are POSIX-shaped. On Windows/APFS, case, `\\?\`, UNC, 8.3 short names, ADS (`file:stream`) and junctions are unhandled; `_shell_path_targets` only recognises `/`. | `safety/policy.py:39-75,170-181` | `normpath()` helper with `normcase` + rejections; Windows-aware shell tokeniser (P1) |
| R4 | Med | Shell deny patterns are POSIX-only. | `policy.py:18-33` | Per-platform pattern packs (P1) |
| R5 | Med | Exfil via URL: approval card truncates args at 300 chars; long query strings hide data. | `approvals.py:25-35` | **Implemented P3a:** full args, URL breakdown, bounded tool-result taint and `query_has_tainted_text` |
| R6 | Med | `maintain-memory` writes model output directly into `MEMORY.md` (persistent injection path). | `memory_maintenance.py` | Show diff + require approval; `--dry-run` default for unattended (P2) |
| R7 | Low | Deny list misses Keychains, Cookies, browser profiles, `~/.netrc`, `~/.docker`, `~/.kube`, `~/.config/gh`, `~/.git-credentials`, `~/.npmrc`, `~/.pypirc`, and Windows equivalents. | `config.py:22-34` | Per-platform default deny packs (P1) |
| R8 | Low | `TRASH_DIR = ~/.Trash` and a hand-rolled move — wrong on Windows, loses "Put Back" on macOS. | `tools/files.py:9-22` | `send2trash` (P1) |
| R9 | Info | A6 (shared runner across concurrent web/Telegram requests) — verify; if still shared, add per-conversation sessions (needed by cockpit v2 anyway). | `interfaces/web.py`, `telegram.py` | **Implemented P3a:** lazy per-session runners, idle LRU cap, serial runs per session |

---

## 1. Cross-platform architecture (Phase 1)

### 1.1 Platform layer

```
src/atlas/platform/
  __init__.py     # current() -> Platform  (cached; chosen by sys.platform; ATLAS_PLATFORM override for tests)
  base.py         # Platform Protocol + shared helpers
  macos.py
  windows.py
  linux.py        # best-effort
```

```python
class Platform(Protocol):
    name: Literal["darwin", "win32", "linux"]
    def config_dir(self) -> Path: ...          # XDG on macOS/Linux; platformdirs on Windows
    def state_dir(self) -> Path: ...
    def default_deny_paths(self) -> list[Path]: ...
    def shell_argv(self, command: str) -> list[str]: ...   # ["/bin/zsh","-lc",cmd] | ["powershell","-NoProfile","-Command",cmd]
    def dangerous_shell_patterns(self) -> list[tuple[re.Pattern, str]]: ...
    def trash(self, path: Path) -> str: ...      # send2trash
    def screenshot(self, path: Path, app: str | None) -> str: ...   # mss; peekaboo on mac when app given
    def list_apps(self) -> list[str]: ...        # psutil
    # --- Deferred to P4 (do not implement in P1) ---
    # speak / record_audio / notify / service_install and the faster-whisper,
    # sounddevice and soco dependencies are out of P1 scope; `atlas voice` keeps
    # shelling to `say`/`whisper` and `atlas service` is not shipped until P4.
```

Rule: **tools never call `subprocess` for OS features directly** — they call `platform.current()`.
`subprocess` stays only for third-party CLIs (imsg, nuclei…).

### 1.2 Tool availability

`Tool` gains `platforms: frozenset[str] = ALL` and optional `requires: tuple[str, ...]` (binaries).
`all_tools()` returns only tools available on this host; `atlas tools --all` shows the rest with the reason
("macOS only", "missing binary: imsg"). The model never sees unavailable tools.

| Tool group | macOS | Windows | Notes |
|---|---|---|---|
| fs_* | ✅ | ✅ | `send2trash`; new `normpath()` |
| shell_run | zsh | PowerShell 7 → Windows PowerShell fallback | per-platform deny packs |
| browser_*, web_* | ✅ | ✅ | Playwright already portable |
| voice_* / `atlas voice` | ✅ (macOS) | **P4** | P4: `faster-whisper` + `sounddevice` replace the whisper CLI + ffmpeg avfoundation. P1 keeps the macOS `say`/`whisper` path unchanged. |
| screenshot / list apps | ✅ | ✅ | rename `peekaboo_*` → `screen_capture`, `apps_list` (keep old names as aliases one release) |
| sonos_* | ✅ (macOS) | **P4** | P4: switch to the `soco` library. Not implemented in P1. |
| reminder_* | Reminders | Microsoft To Do (Graph, optional, off by default) — **P4** | |
| imessage_*, things_* | ✅ | ❌ hidden | |
| security_* | ✅ | ✅ | ProjectDiscovery tools ship Windows binaries |
| scheduler service | launchd | **P4** | P4: Task Scheduler backend + `atlas service install/uninstall/status`. Not shipped in P1. |

### 1.3 Paths — the part most likely to be wrong

One function, used by every policy check:

```python
def normpath(p: str | Path) -> Path:
    s = os.path.expandvars(os.path.expanduser(str(p)))
    if os.name == "nt":
        if s.startswith(("\\\\?\\", "\\\\.\\")): raise PolicyError("device/long-path prefix")
        if re.search(r"^[A-Za-z]:.*:", s):       raise PolicyError("alternate data stream")
        s = _expand_short_name(s)                # GetLongPathNameW
    path = Path(s).resolve(strict=False)         # follows symlinks + junctions
    return Path(os.path.normcase(str(path)))     # case-fold on Windows; also casefold on macOS (APFS default)
```

`_is_within` compares normalised parts, not strings. Tests run the same table on both OSes
(`tests/test_paths_matrix.py`, parametrised, skip per-OS rows with `pytest.mark.skipif`).

### 1.4 Shell on Windows

- Default deny pack adds: `Remove-Item … -Recurse`, `rm -r`/`rmdir /s`/`rd /s`/`del /s`, `format`, `diskpart`,
  `bcdedit`, `vssadmin delete`, `wbadmin delete`, `cipher /w`, `reg delete`, `Set-ExecutionPolicy`,
  `Invoke-Expression`/`iex`, `-EncodedCommand`/`-enc`, `Start-Process … -Verb RunAs`, `iwr … | iex`.
- Tokeniser: PowerShell-aware splitter (`;`, `|`, `&&`, `||`, backtick escapes, `$(...)` subexpressions).
- `shell_allowlist` applies to program basenames with `.exe/.cmd/.bat/.ps1` stripped, case-insensitive.
- Sandbox: macOS `sandbox-exec` profile (deny reads of deny_paths, optional no-network) behind
  `policy.shell_sandbox = true`. Windows: documented as **approval-only**; optional WSL backend later.

### 1.5 Secrets & config

- `keyring` for provider keys, Telegram token, web token. `.env` still read as a fallback; `atlas doctor`
  warns if `.env` is world-readable (POSIX) or not owner-only ACL (Windows).
- `atlas secrets set NAME` / `atlas secrets list` (names only).
- macOS/Linux keep the XDG-style paths Atlas has always used — config `~/.config/atlas`
  (`XDG_CONFIG_HOME`), state `~/.local/state/atlas` (`XDG_STATE_HOME`); an existing legacy
  directory wins when the XDG one is absent. On Windows, config and state are in
  `%LOCALAPPDATA%\atlas`. A legacy dir that holds config (or state) wins over an empty primary, checked
  in this order: `%LOCALAPPDATA%\atlas\atlas` (what `platformdirs.user_config_dir("atlas")` returned
  before P1, since it uses the appname as the author too), `%APPDATA%\atlas`, then the XDG dirs. All of
  them are in the deny pack.
- **Default workspace** (never inside a config/state dir, so never on the deny list; created lazily):

  | Platform | Default workspace |
  |---|---|
  | Windows | `%USERPROFILE%\Atlas\workspace` |
  | macOS | `~/Atlas/workspace` |
  | Linux | `$XDG_DATA_HOME/atlas/workspace` (default `~/.local/share/atlas/workspace`) |

  An existing `~/CommandCode/atlas/workspace` (pre-P1) still wins, unless `~/CommandCode/atlas` is an Atlas
  source checkout: its `workspace/` holds tracked templates, so notes and logs would land in the repo. An
  explicit `workspace = …` is used as is. Before this, the default was `<platformdirs.user_data_dir("atlas")>/workspace`, which on Windows
  and macOS is inside the denied config/state dir. If that old folder still holds files, Atlas prints a
  one-line notice (once per process, and in `atlas doctor`) and does not move anything.
  See `docs/reviews/P1_DEFAULT_WORKSPACE_PROPOSAL.md`.

### 1.6 Default deny packs

- **All:** `~/.ssh ~/.aws ~/.gnupg ~/.kube ~/.docker ~/.netrc ~/.git-credentials ~/.npmrc ~/.pypirc ~/.config/gh <config_dir> <state_dir>`
- **macOS:** `~/Library/Keychains ~/Library/Cookies ~/Library/Messages ~/Library/Mail ~/Library/Calendars ~/Library/Application Support/AddressBook ~/Library/Application Support/{Google/Chrome,Firefox,Arc,BraveSoftware} ~/Library/Safari`
- **Windows:** `%APPDATA%\Microsoft\Credentials %LOCALAPPDATA%\Microsoft\Credentials %APPDATA%\Microsoft\Protect %LOCALAPPDATA%\Google\Chrome\User Data %LOCALAPPDATA%\Microsoft\Edge\User Data %APPDATA%\Mozilla\Firefox C:\Windows\System32\config`
- **Invariant:** the default workspace is never inside a deny-pack or protected path and contains none of
  them; inside it, only the control files listed below are protected (`tests/test_default_workspace.py`).
  `atlas doctor` warns when a configured workspace is inside a deny path; the policy itself doesn't change.
- **Protected (internal, not user-removable):** `workspace/{IDENTITY,SOUL,USER,MEMORY}.md`, `workspace/skills/`, the scope file (state dir *and* legacy `workspace/scope.txt`), and the `approvals`/`security`/`jobs`/`heartbeat` logs. Readable by `fs_read`, writable only by dedicated code paths (memory maintenance, skill manager), each behind its own approval. Every tool that writes a path — including screenshots — is checked against this list; user `deny_paths` extend the platform pack (they never replace it).

### 1.7 CI

`.github/workflows/test.yml`: matrix `macos-latest`, `windows-latest`, `ubuntu-latest`; `uv sync && uv run pytest -q`.
Playwright tests marked `@pytest.mark.browser` and skipped in CI unless browsers are installed.

---

## 2. Teaching Atlas — Skills (Phase 2)

### 2.1 Three levels

| Level | You say | Atlas produces | Trust |
|---|---|---|---|
| **1. Recipe** | "Learn this: when I say *standup*, look at yesterday's git commits in ~/code and write 3 bullets." | `skills/standup/SKILL.md` (instructions) | Same as a chat message from you |
| **2. Demonstration** | Do a task in chat, then "save that as a skill called *invoice-filing*." | `SKILL.md` + deterministic `steps:` from the tool calls that succeeded; concrete values become `{{inputs}}` | Same, plus the steps were already approved once |
| **3. New capability** | "Teach yourself to dim my Hue lights." | `skills/hue/tool.py` + `manifest.toml` declaring hosts/programs/paths | Code — reviewed diff, permanently `confirm` until promoted |

### 2.2 SKILL.md format

```markdown
---
name: standup
description: Prepare my daily standup. Use when I say "standup" or "prep standup".
version: 3
platforms: [darwin, win32]
allowed_tools: [fs_search, fs_read, shell_run]    # can only NARROW the tool set
inputs:
  since: { type: string, default: "yesterday" }
steps:                                            # optional: deterministic, run without the model
  - tool: shell_run
    args: { command: "git -C ~/code/atlas log --since={{since}} --author=me --oneline" }
    save_as: commits
---
Write three bullets — Done / Doing / Blocked — from {{commits}} and today's note in workspace/memory/.
Under 80 words. No preamble.
```

### 2.3 Runtime

- **Discovery:** at prompt build, inject only `name: description` for enabled skills (progressive disclosure —
  keeps prompts small for local models).
- **Activation:** model calls `skill_use(name, inputs)` (safe) → body is loaded into context, tool set is
  narrowed to `allowed_tools ∩ policy`, `steps:` execute through the normal policy gate, remaining text goes to
  the model. Policy is never bypassed; a skill cannot widen anything.
- **Triggers (optional):** `triggers: ["standup"]` lets chat, Telegram and voice route an exact phrase
  without asking the model to choose. Matching (`SkillStore.match_trigger`) is case-insensitive on
  trimmed text; only enabled skills available on this platform match, anything else falls through to
  a normal model turn. Telegram runs the skill through `AgentRunner.run_triggered` (same lock and
  approval-button wiring as `run`) and prefixes the reply with `skill › <name>`; voice answers
  through the same `respond()` helper and speaks the reply as usual. (The web cockpit gets triggers
  in P3.)
- **Scheduling:** a job runs an instruction or a skill, exactly one
  (`[[jobs]] skill = "standup" cron = "0 9 * * 1-5"`, optional `inputs = {...}`; anything else is
  a config validation error). A skill job pre-checks availability and runs
  `run_triggered_skill(f"[job {name}]", skill, inputs)` with a fresh context. A missing, disabled,
  malformed, platform-unavailable skill (or invalid inputs) is logged and delivered as
  `[name] skill <x> unavailable: <reason>` without ever calling the model. Unattended rules are
  unchanged (`interactive=False`, confirm steps queue/decline, no teaching). `atlas jobs list`,
  `atlas doctor` and the web `/api/health` JSON all show each job's skill and inputs.

### 2.4 Teaching flow

1. `skill_propose(name, description, body, steps?, inputs?)` — confirm-risk tool. Atlas drafts; the approval card
   shows the full rendered SKILL.md (or a diff vs current version).
2. On approve, the **skill manager** (not `fs_write`) writes it under `workspace/skills/<name>/` and keeps history
   as plain version files: every save also writes `workspace/skills/.history/<name>/v<N>.md` (no git — git is not
   guaranteed on Windows, and this keeps one code path). Rollback = `atlas skills rollback standup`, which re-saves
   an older version as a new one, so history is append-only. Enabled/disabled state lives in
   `<state_dir>/skills.json`, not in the frontmatter, so toggling never creates a version.
3. Provenance gate: `skill_propose` is **denied** if the current turn's context contains output from an
   untrusted-content tool (`web_*`, `browser_*`, `imessage_history`, `fs_read` of a file not written by you)
   *after* the last user message, unless the user's last message explicitly says "save/learn/teach". This stops
   a web page from teaching Atlas.
After any non-skill tool in a turn, saving a skill needs one of save/learn/teach/remember/skill in the user's message; anything else is denied with a reason telling the model to ask the user to confirm first.
4. Demonstration: recording turns a session into a *proposal* via `skills/record.py`
   `build_from_session(messages, name, description, registry)`. Steps are the session's successful
   tool calls in order (failed/denied/declined calls, `skill_*` calls and unknown tools are
   skipped); `allowed_tools` is exactly the step tools; string arg values matching literals the
   user typed (whitespace tokens of 3+ chars, plus whole quoted strings) become `{{inputs}}`
   named after the arg key, with the literal as default — tool names, arg keys, short values and
   result-only text are never parametrised. Only tool *calls* are recorded, never results, so
   each step runs through `decide()` again every run. The result is validated with the P2a rules.
   Chat records through `skill_propose` with `record=true` (chosen over a new `skill_record` tool
   so the always-ask rule, the provenance gate and the unattended denial apply unchanged with no
   new approval surface): the loop fills steps/inputs/allowed_tools from the current session
   before building the Confirmation, so the preview shows the real steps. CLI:
   `atlas skills record <name> [--session ID] [--description TEXT] [--last N]` records the most
   recent session (or the last N user turns), shows the full SKILL.md and asks y/n/edit like
   `atlas teach`. Nothing is saved without the human approving that preview.

### 2.5 Level-3 tools (generated code)
Built in P4a (2026-11-28). The full reference, including limits, platforms and the known limits, is
`docs/skills/LEVEL3.md`.

```
skills/<name>/
  SKILL.md        # kind: tool, inputs, when to use
  manifest.toml   # [permissions] hosts, programs, read_paths, write_paths (all default empty)
  tool.py         # def run(ctx, **args) -> str ; effects only through ctx.http / ctx.fs / ctx.shell / ctx.log
```

- **The runner is the boundary, and human review is the main gate.** This replaced the earlier design, where
  "the diff review is the real gate" and the static checker was the only other defence. Three review rounds found
  ways around the checker (`Build_Learnings.md` §2.1b).
- **The runner:** a fresh `-I -S` interpreter with an environment built from scratch, an empty temp folder, an audit
  hook allowing no events, and a minimal builtins table. It has limits on time, CPU, memory, output and `ctx`
  calls, and runs under the OS sandbox where one exists (macOS `sandbox-exec`; Linux `bwrap`; Windows Job object
  limits only). A sandbox that fails to start fails closed.
- **`ctx` calls** must pass the manifest **and** `policy.decide`, exactly like model tool calls.
- **The static checker** (an import allowlist with per-module attribute limits; banned builtins, dunders and
  frame/code internals) is defence in depth.
- **`tool_propose`** always asks, is never session-grantable, is denied in readonly mode and unattended, and sits
  under the provenance gate. Tools are saved disabled.
- **Turning a tool on is deliberate:** a terminal confirmation that shows the code, or the versioned API call
  `{"confirm": true, "version": N}` used by the cockpit toggle. It's refused from Telegram.
- **Enabled tools appear as `learned_<name>`:** each call asks every time in every mode, results are untrusted, and
  jobs need `job_approvals`.
- **`skills/` and the enabled-state file are protected paths** for `fs_*`, `shell_run` and `ctx`, and manifests
  can't name protected places.

### 2.6 CLI

```
atlas teach                         # interactive: describe a skill in English, review, save
atlas skills list|show|edit|test|enable|disable|rollback|record <name>
```

Chat shortcuts: "learn this: …", "save that as a skill called …", "forget the X skill".

### 2.7 Memory hardening (R6)

`maintain-memory` never writes model output into MEMORY.md without a human approving the diff.
The distilled text is validated first (non-empty, starts with the header, at most 64 KB, no NUL
or Cc/Cf controls except `\n`/`\t`); anything invalid saves nothing and exits 1 with the reason.
Interactive use shows the unified diff and asks y/n (default no); `--yes` skips the question for
scripted use, `--dry-run` prints the diff and writes nothing, and an identical result prints
"no changes". Unattended use (`--unattended`, and any scheduler/heartbeat path via
`propose_unattended`) writes `MEMORY.proposed.md` next to MEMORY.md and raises a job approval
whose preview is the full diff, never touching MEMORY.md. Approving (CLI, Telegram) applies the
proposal only if its SHA-256 still matches and MEMORY.md hasn't changed since, otherwise it
refuses and says why; denying deletes the proposal. `MEMORY.proposed.md` is a protected path
(fs_*/shell can never write it), and all writes use `encoding="utf-8"`, `newline=""`.

---

## 3. Cockpit v2 (Phase 3)

### 3.1 Information architecture

```
┌ Sidebar ─────────┐┌ Conversation ──────────────────────────┐┌ Inspector ───────────┐
│ ◉ Atlas  ● live  ││  You: prep my standup                   ││ Approvals (2)        │
│                  ││  ▸ skill · standup v3                   ││  shell_run  [Allow]  │
│ + New session    ││  ▸ shell_run git log …   ✓ 0.4s         ││  web_fetch  [Deny]   │
│ Sessions         ││  Atlas: Done — …                        ││ Live activity        │
│ Skills           ││                                         ││ Policy: normal       │
│ Schedules        ││  ┌ Approval card (inline) ───────────┐  ││ Model: llama3.2      │
│ Memory           ││  │ shell_run  · CONFIRM · why        │  ││ Platform: macOS 26   │
│ Audit log        ││  │ $ git log --since=yesterday        │  ││                      │
│ Settings         ││  │ [Allow once] [Deny]   ⌘↵ / esc     │  ││                      │
│                  ││  └────────────────────────────────────┘  ││                      │
└──────────────────┘└ composer: "Ask Atlas…"  🎙  ⌘K ─────────┘└──────────────────────┘
```

Screens: **Chat** (default), **Skills** (list + editor + "Teach" wizard), **Approvals queue**, **Audit log**,
**Schedules**, **Settings/Policy** (read-only view of effective policy with "edit config" hint).

### 3.2 Visual language

- Dark-first, "instrument panel": near-black `#07080C` background, layered surfaces `#0E1017 / #151823`,
  1px hairlines `#232838`, accent electric blue `#5B8CFF` → violet `#8B5CF6` gradient for primary actions,
  status: safe `#34D399`, confirm `#FBBF24`, deny `#F87171`.
- Type: Inter (UI), JetBrains Mono (commands, args, paths). 13/14px body, 600 weight headings.
- Tool calls render as compact "chips" that expand to show args + output; streamed shell output in a mono pane.
- Approval cards: risk-coloured left rail, the **full** argument (URLs broken into host / path / query with the
  query highlighted when it contains text that came from a file or tool), keyboard shortcuts, countdown ring
  for the timeout.
- Light theme derived from the same tokens.

### 3.3 Cockpit implementation

P3a and P3b are implemented; the complete contract and route/guard table are in [web/API.md](web/API.md).

- SSE uses `StreamingResponse`: run/message/tool/skill/approval/done/error events, a 500-event
  replay ring, bounded subscribers, lag notifications, session filters and 15-second heartbeats.
  `tool_end` contains final output capped at 16 KiB; incremental shell output remains P4.
- Session CRUD and asynchronous runs use lazily loaded AgentRunners, with a configurable default
  cap of four and LRU eviction of idle runners only. Same-session overlap returns 409. The legacy
  `/api/run` and `/api/reset` operate on a default session.
- R2: token always required, even on loopback. First run persists a generated token when keyring
  works; env/.env fallback or an explicitly announced ephemeral token otherwise. Fragment login
  exchanges it for an HttpOnly, SameSite=Strict, server-side cookie with 12-hour idle expiry.
  Host and cookie Origin checks cover all routes centrally. No CORS. Security headers cover errors.
- R5: approvals retain full args and preview, URL components, expiry/session/risk metadata and
  bounded tool-result taint. Live, job and hash-checked memory approvals share one queue API.
- Agent-side rotated audit logs record decisions/outcomes and argument shapes, across surfaces;
  reasons are safe fixed categories because raw policy reasons can contain argument values.
- Read APIs provide skills/history, a non-executing policy dry run, memory, schedules/results,
  effective policy and a directory-constrained fieldtest summary. No direct tool/skill-write API.
- P3b replaces the inline page with Preact + TypeScript in `web/`. Vite builds into the committed
  `src/atlas/interfaces/web_ui/` package directory; Python serves HTML without caching and hashed
  assets with immutable caching. All responses use a self-only CSP without inline allowances.
- Hash routes cover Chat (`#chat/<session>`), Approvals (Live / Jobs / Memory), History, Skills,
  Schedules, Memory, Audit log and Settings. The sidebar contains navigation and recent sessions;
  the chat inspector shows session approvals, recent tool activity and policy/model/platform.
- One app-wide EventSource and an ordered reducer maintain live messages, paired tool outcomes,
  skill markers and approval decisions. Lag or reconnect triggers read-API resynchronization;
  reconnect uses capped exponential backoff and handles a restarted server's event IDs.
- Fragment credentials are removed before login and application loading; only the HttpOnly cookie
  remains. Every API 401 opens the password-token login screen. No token enters browser storage.
- Markdown is parsed into a small set of Preact elements, with literal HTML and http(s)-only links.
  Tool/approval arguments and previews are text. Approval cards show full wrapped args, URL query
  taint warnings, expiry rings and keyboard decisions. Taint is advisory, never a safety guarantee.
- Skill detail includes saved versions and JSON inputs for a non-executing dry run; teaching starts
  a fresh chat with a prefilled composer. Policy and secret sources are read-only. Audit filters
  and older-page reads expose argument shapes only. No new execution or direct skill-save route.
- Shared dark/light tokens, system fonts, keyboard focus and reduced-motion support cover all
  screens. Below 1000px the inspector becomes a toggle; below 700px the sidebar becomes a menu.
  Browser integration tests remain P3c.

---

## 4. Phases & acceptance criteria

| Phase | Scope | Done when |
|---|---|---|
| **P1 Platform + policy hardening** | §1 + R1, R3, R4, R7, R8 | `platform/` exists; no tool calls OS commands directly; path matrix tests pass; Windows deny pack tests pass (run on mac via `ATLAS_PLATFORM=win32` for pure-logic tests); protected files can't be written by `fs_write`/`shell_run`; CI matrix file added |
| **P2 Skills** | §2 + R6 | `skill_use`, `skill_propose`, skill manager with git history, provenance gate, `atlas teach`, `atlas skills …`, steps runner; tests for narrowing, provenance denial, rollback |
| **P2c Proving Ground + P0 fixes** | `atlas fieldtest` rig (sandboxed packs: unit, redteam with real-shell oracle, realos, skills, perf, soak, model, manual), JSONL/JUnit results, self-hosted runners on our Mac/Windows/Linux machines and VMs, `fieldtest-results` branch + summary; P0 shell fixes (nested interpreters, brace/escape, NTFS streams/8.3, shell writes outside allowed roots), `decide()` < 100 ms, skill-store dirfd writes. See `docs/fieldtest/README.md` (rig) and `docs/fieldtest/RUNNER_SETUP.md` (machines). | `fieldtest run` green on all four labels: redteam 0 fail with 0 allow-that-wrote (101 bases + ~250 seeded variants), unit/realos/skills ≥ 98%, every perf budget passes; 7 clean nightlies on `fieldtest-results` |
| **P2c.1 Polish** | tilde rule only at word start / after `=`/`:` (so `git diff HEAD~1` is simple); workflow: collect skips cancelled runs and empty results, dispatch inputs validated; decide-5k reports normaliser counts so the Windows timing can be profiled | the brief's tests pass; native/win32/linux match base by name; one manual `fieldtest` dispatch works end to end |
| **P3 Cockpit v2** (moved before Validation, 2026-11-26) — P3a backend + security (`docs/handoff/P3A_BACKEND_PROMPT.md`), P3b Preact screens, P3c browser tests | §3 + R2, R5, R9 | SSE, sessions, skills screens, Host/Origin checks with tests, approval card shows full URL with taint flag |
| **Validation** | the four self-hosted runners per `RUNNER_SETUP.md`; nightly `fieldtest` on real macOS, Windows and Linux; day-to-day use plus `atlas fieldtest manual`; a findings list | 7 clean nightlies; every finding triaged into P3 or the enhancements round |
| **Enhancements** | fixes and improvements from Validation, in small rounds like P2c.1. Already queued (2026-11-26): **custom model providers**: a `custom` provider entry with a base URL plus the name of its keyring key, covering OpenAI-compatible services (OpenRouter, Groq, Mistral, DeepSeek, Together, Fireworks, a local vLLM server), with Azure OpenAI's deployment name and API version handled separately; **a model per task**: e.g. a stronger model for research skills, plus a fallback when a provider is down. Proposed, not yet agreed: a ready-made `research` skill (summary, sources, FAQ) and PDF reading for `web_fetch`. See `docs/ENHANCEMENTS.md`. | findings list closed or deferred with a reason |
| **P2d Installers** (parked until after P3 + Validation, decided 2026-11-26) | macOS signed + notarized `.pkg` (and a Homebrew tap), Windows signed installer (`.msi` via WiX, plus winget manifest), Linux `.deb` + install script; `atlas service install` (launchd / Task Scheduler / systemd user unit) pulled forward from P4; installer tests in fresh VMs | clean install, upgrade and uninstall pass in fresh VMs of each OS; no SmartScreen/Gatekeeper warnings on signed builds |
| P4 (see `docs/handoff/P4_PLAN.md`) | **P4a, level-3 generated tools: built 2026-11-28** (§2.5). Still to come: Windows Graph To Do, WSL shell backend; **voice/audio/notification/service layer** (`platform.speak`/`record_audio`/`notify`/`service_install`, `faster-whisper`, `sounddevice`, `soco`, `atlas service`) — deferred out of P1 | — |

What's left of these phases is listed in `docs/handoff/LEFTOVERS.md`.

Order matters: P2 depends on P1's protected-path list; P3 depends on P2's skills API. Packaging (P2d) waits until the tool has been validated on real machines, so installers ship a version that has proven itself.

---

## 5. Figma

**Atlas Cockpit v2** — https://www.figma.com/design/0RN4PUvJ7CkVvji5nEosy7

- Tokens: `Atlas tokens` collection (Dark + Light modes: bg/*, line/*, text/*, accent/*, risk/*), `Atlas spacing`.
- Components: `Button` (primary/secondary/ghost/danger), `RiskBadge` (safe/confirm/deny), `NavItem`, `ToolChip` (done/running/denied), `ApprovalCard`.
- Screens: **Chat — approval pending** (sidebar · thread with tool chips · inline approval with tainted-query highlight · inspector), **Skills — teach a skill** (skill grid · Teach panel with SKILL.md diff and provenance checks).
