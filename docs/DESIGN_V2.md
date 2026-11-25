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
| R2 | High | Web cockpit has no Origin/Host check. Loopback without a token is reachable by any web page via CSRF / DNS rebinding (POST `/api/run`, POST `/api/approvals/{id}`). | `interfaces/web.py:182-260` | Always require a token (auto-generated into keychain on first run), reject bad `Host`, check `Origin` (P3) |
| R3 | Med | Path checks are POSIX-shaped. On Windows/APFS, case, `\\?\`, UNC, 8.3 short names, ADS (`file:stream`) and junctions are unhandled; `_shell_path_targets` only recognises `/`. | `safety/policy.py:39-75,170-181` | `normpath()` helper with `normcase` + rejections; Windows-aware shell tokeniser (P1) |
| R4 | Med | Shell deny patterns are POSIX-only. | `policy.py:18-33` | Per-platform pattern packs (P1) |
| R5 | Med | Exfil via URL: approval card truncates args at 300 chars; long query strings hide data. | `approvals.py:25-35` | Approval payload carries full URL + flags `query_has_tainted_text` (P3) |
| R6 | Med | `maintain-memory` writes model output directly into `MEMORY.md` (persistent injection path). | `memory_maintenance.py` | Show diff + require approval; `--dry-run` default for unattended (P2) |
| R7 | Low | Deny list misses Keychains, Cookies, browser profiles, `~/.netrc`, `~/.docker`, `~/.kube`, `~/.config/gh`, `~/.git-credentials`, `~/.npmrc`, `~/.pypirc`, and Windows equivalents. | `config.py:22-34` | Per-platform default deny packs (P1) |
| R8 | Low | `TRASH_DIR = ~/.Trash` and a hand-rolled move — wrong on Windows, loses "Put Back" on macOS. | `tools/files.py:9-22` | `send2trash` (P1) |
| R9 | Info | A6 (shared runner across concurrent web/Telegram requests) — verify; if still shared, add per-conversation sessions (needed by cockpit v2 anyway). | `interfaces/web.py`, `telegram.py` | Session manager (P3) |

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

  An existing `~/CommandCode/atlas/workspace` (pre-P1) still wins, and an explicit `workspace = …` is used
  as is. Before this, the default was `<platformdirs.user_data_dir("atlas")>/workspace`, which on Windows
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
- **Triggers (optional):** `triggers: ["standup"]` lets the CLI/Telegram/voice route an exact phrase without
  asking the model to choose.
- **Scheduling:** a job may reference a skill: `[[jobs]] skill = "standup" cron = "0 9 * * 1-5"`.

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
4. Demonstration: `atlas skills record <name>` (or "save that as a skill") takes the successful tool calls of the
   current session, parametrises literal values the user typed, and calls `skill_propose`.

### 2.5 Level-3 tools (generated code)

```
skills/hue/
  SKILL.md
  manifest.toml   # [permissions] hosts=["192.168.1.20"] programs=[] paths=[] risk="confirm"
  tool.py         # def run(ctx, **args) -> str ; uses ctx.http / ctx.fs / ctx.shell only
```

- `ctx.*` helpers route through `policy.decide` with the manifest as an *additional* allowlist (intersection).
- Imports checked by AST: only stdlib + `httpx`; `os.system`, `subprocess`, `ctypes`, `socket`, `eval/exec`
  → rejected at load. (Defence in depth, not a sandbox — the diff review is the real gate.)
- New tools load as `confirm`, can't be session-granted, and are disabled until `atlas skills enable hue`.

### 2.6 CLI

```
atlas teach                         # interactive: describe a skill in English, review, save
atlas skills list|show|edit|test|enable|disable|rollback|record <name>
```

Chat shortcuts: "learn this: …", "save that as a skill called …", "forget the X skill".

### 2.7 Memory hardening (R6)

`maintain-memory` produces a diff; CLI shows it and asks; unattended runs write `MEMORY.proposed.md` and
raise a job approval instead of overwriting.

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

### 3.3 Backend changes

- `GET /api/events` (SSE) replaces polling: `message`, `tool_start`, `tool_output`, `tool_end`, `approval`,
  `approval_resolved`, `done`.
- Sessions: `POST /api/sessions`, `GET /api/sessions`, `POST /api/sessions/{id}/run` — one agent per session (R9).
- Skills API: `GET/POST /api/skills`, `POST /api/skills/{name}/test`.
- Security (R2): token always required; first run generates one into keyring and prints a one-time login URL
  `http://127.0.0.1:8765/#token=…` (fragment, never sent to server logs); `Host` must be `127.0.0.1:<port>` or
  `localhost:<port>`; `Origin` must match on every POST and on the SSE request; `SameSite=Strict` cookie after login.
- Frontend: single-file build is fine, but move it out of the Python string into `src/atlas/interfaces/web_ui/`
  (Vite + vanilla TS or Preact, built assets committed so `uv run atlas web` needs no Node).

---

## 4. Phases & acceptance criteria

| Phase | Scope | Done when |
|---|---|---|
| **P1 Platform + policy hardening** | §1 + R1, R3, R4, R7, R8 | `platform/` exists; no tool calls OS commands directly; path matrix tests pass; Windows deny pack tests pass (run on mac via `ATLAS_PLATFORM=win32` for pure-logic tests); protected files can't be written by `fs_write`/`shell_run`; CI matrix file added |
| **P2 Skills** | §2 + R6 | `skill_use`, `skill_propose`, skill manager with git history, provenance gate, `atlas teach`, `atlas skills …`, steps runner; tests for narrowing, provenance denial, rollback |
| **P2c Proving Ground + P0 fixes** | `atlas fieldtest` rig (sandboxed packs: unit, redteam with real-shell oracle, realos, skills, perf, soak, model, manual), JSONL/JUnit results, self-hosted runners on our Mac/Windows/Linux machines and VMs, `fieldtest-results` branch + summary; P0 shell fixes (nested interpreters, brace/escape, NTFS streams/8.3, shell writes outside allowed roots), `decide()` < 100 ms, skill-store dirfd writes | redteam 100% on all machines for 7 nightlies with zero allow-that-wrote; other packs ≥ 98%; perf budgets pass |
| **P2d Installers** | macOS signed + notarized `.pkg` (and a Homebrew tap), Windows signed installer (`.msi` via WiX, plus winget manifest), Linux `.deb` + install script; `atlas service install` (launchd / Task Scheduler / systemd user unit) pulled forward from P4; installer tests in fresh VMs | clean install, upgrade and uninstall pass in fresh VMs of each OS; no SmartScreen/Gatekeeper warnings on signed builds |
| **P3 Cockpit v2** | §3 + R2, R5, R9 | SSE, sessions, skills screens, Host/Origin checks with tests, approval card shows full URL with taint flag |
| P4 (later) | Level-3 generated tools, Windows Graph To Do, WSL shell backend; **voice/audio/notification/service layer** (`platform.speak`/`record_audio`/`notify`/`service_install`, `faster-whisper`, `sounddevice`, `soco`, `atlas service`) — deferred out of P1 | — |

Order matters: P2 depends on P1's protected-path list; P3 depends on P2's skills API.

---

## 5. Figma

**Atlas Cockpit v2** — https://www.figma.com/design/0RN4PUvJ7CkVvji5nEosy7

- Tokens: `Atlas tokens` collection (Dark + Light modes: bg/*, line/*, text/*, accent/*, risk/*), `Atlas spacing`.
- Components: `Button` (primary/secondary/ghost/danger), `RiskBadge` (safe/confirm/deny), `NavItem`, `ToolChip` (done/running/denied), `ApprovalCard`.
- Screens: **Chat — approval pending** (sidebar · thread with tool chips · inline approval with tainted-query highlight · inspector), **Skills — teach a skill** (skill grid · Teach panel with SKILL.md diff and provenance checks).
