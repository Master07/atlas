# Atlas

A personal, LLM-agnostic computer-control agent. Give it plain instructions; it calls tools
to act on your machine. Built to start as a CLI and grow into Telegram / voice / web.

## What's in it
- **Provider-agnostic brain** — swap between Ollama, OpenAI, xAI/Grok, Gemini, or Claude by
  changing one config line. Same code path; only `base_url` + key differ.
- **Tools (35)** — files (`fs_list/read/write/mkdir/move/search/delete`), a policy-gated
  `shell_run`, browser automation (`browser_open/text/click/fill/screenshot/search`), web
  (`web_fetch`, `web_search`), macOS app CLIs (`imessage_*`, `reminder_*`, `things_*`, `sonos_*`,
  `peekaboo_*`), a **scope-gated security suite** (`security_subfinder/httpx/katana/gau/nuclei/ffuf`),
  and voice (`voice_transcribe`, `voice_speak`).
- **Safety gate** — every tool call is checked before it runs: destructive shell commands are
  hard-denied, paths outside the allow-list are refused, the deny-list always wins, risky actions
  ask for confirmation, and deletes go to the Trash.
- **Agent loop** — tool-calling with a max-turn guard, session persistence (SQLite), and a
  markdown memory/identity workspace (auto-notes each CLI session).
- **Interfaces & automation** — `atlas chat`, `atlas run`, a **Telegram bot** (`atlas telegram`),
  a **scheduler + heartbeat** (`atlas schedule`), a **voice loop** (`atlas voice`), a **local web
  cockpit** (`atlas web`), **memory distillation** (`atlas maintain-memory`), and **scheduled-job
  approvals** (`atlas approvals`).

## Setup
```bash
cd /Users/navneetkumar/CommandCode/atlas
uv python install 3.12
uv sync
uv run playwright install chromium          # browser engine for the browser_* tools

# optional: your own config + keys (Ollama needs none)
# macOS/Linux: ~/.config/atlas  (honours XDG_CONFIG_HOME)
# Windows:     %APPDATA%\atlas
mkdir -p ~/.config/atlas
cp .env.example ~/.config/atlas/.env        # then edit; chmod 600 ~/.config/atlas/.env
cp atlas.toml.example ~/.config/atlas/config.toml
```
The macOS app tools shell out to CLIs you already have (`imsg`, `remindctl`, `things`, `sonos`,
`peekaboo`); the security tools shell out to `subfinder`, `httpx`, `katana`, `gau`, `nuclei`,
`ffuf`; voice uses `ffmpeg` + `whisper` (+ `say`/`sag`). If one isn't installed, that tool returns
a clear "not installed" error.

## Use it
```bash
# zero-key local: make sure Ollama is running with a model pulled
ollama pull llama3.1
uv run atlas doctor
uv run atlas run "list the files in my workspace and summarize them"

# interactive
uv run atlas chat
```

## Config
`config.toml` lives in the platform config dir — `~/.config/atlas` on macOS/Linux
(`XDG_CONFIG_HOME` honoured) and `%APPDATA%\atlas` on Windows — or `./atlas.toml`. All optional:
```toml
provider = "ollama"        # ollama | openai | grok | gemini | anthropic | lmstudio
model = "llama3.1"
temperature = 0.2
max_turns = 12
memory_autolog = true      # append a short note per CLI session to memory/YYYY-MM-DD.md
approval_timeout = 300     # seconds to wait for approval before denying
job_approvals = false      # scheduled jobs may queue an approval instead of declining
log_max_bytes = 1000000    # rotate jobs/security/approvals logs at this size

[policy]
mode = "normal"            # normal | readonly | full-auto
allow_roots = ["~/Desktop", "~/Documents"]   # folders Atlas may touch (reads + writes)
deny_paths = [ "~/private-notes", "~/taxes" ]  # ADDED to the built-in deny pack
deny_paths_replace = false # true = use only deny_paths, dropping the built-in pack
auto_approve = []          # tool names to skip the confirm prompt for
include_cwd = true         # also allow the directory Atlas is launched from
shell_allowlist = []       # if non-empty, shell_run commands must start with one of these
allow_browser = true       # network tools (browser_*, web_*); false cuts that surface
browser_allowlist = []     # if non-empty, browser_open/web_fetch may only reach these hosts
app_allowlist = []         # if non-empty, app/scanner/voice tools may only run these binaries
paths = {}                 # per-folder: "~/scratch" = "auto" | "ask" | "deny" (longest prefix wins)
security_enabled = false   # security_* tooling; off until you opt in + set a scope file

[telegram]
enabled = false            # off by default — a remote-control surface
allow_users = []           # numeric Telegram user IDs allowed to talk to the bot
token_env = "TELEGRAM_BOT_TOKEN"

[voice]
input_device = "0"         # ffmpeg avfoundation audio device index
seconds = 10               # maximum recording length (VAD stops earlier on silence)
silence_seconds = 1.2      # trailing silence that ends a recording
noise_db = -35             # silence threshold for ffmpeg silencedetect
wake_word = ""             # optional; ignore transcripts that don't contain it
stt_model = "base"         # whisper model (first run downloads it)
tts_backend = "say"        # say | sag
tts_voice = ""

[web]
host = "127.0.0.1"         # loopback by default
port = 8765
token_env = "ATLAS_WEB_TOKEN"

[surfaces]
allow_mutations = ["web", "telegram"]   # surfaces allowed to approve non-security tools
allow_security = []                     # surfaces allowed to approve security scans
```

## Safety model
Rules come from `[policy]`: `allow_roots` is what Atlas **may** touch, and the deny set — the
built-in per-platform pack plus your `deny_paths` — is what it **must never** touch (deny always
wins). Reads are restricted to the allowed roots just like writes. The workspace is always allowed;
set `include_cwd = false` to stop the launch directory from being added too.

Per-folder modes: `[policy.paths]` maps a folder to `auto` (no confirm), `ask` (confirm), or
`deny` (block). The longest matching folder wins; `deny` always wins, `ask` overrides `full-auto`,
and `auto` applies only when every path argument is inside an auto folder (reads ignore auto/ask).

| Decision | When |
|---|---|
| `deny` | path on the **deny list** (reads or writes); network tools when `allow_browser = false`; a `browser_open`/`web_fetch` host not in `browser_allowlist`; an app/scanner/voice binary not in `app_allowlist`; security tools unless `security_enabled` + target in scope; read-only mode; `rm -rf`, `sudo`, `dd`, `mkfs`, pipe-to-shell, power commands; anything outside `allow_roots`; a `shell_run` program not in `shell_allowlist` |
| `ask` | any `confirm`-risk tool in normal mode (shell, writes, moves, deletes, browser, web, app tools incl. personal-data reads, security scans, voice) |
| `allow` | safe read-only tools inside allowed roots; everything in `full-auto` mode |

## Protecting your personal data
Atlas runs with your user permissions, so treat it like any local tool that can read files:
- **`deny_paths`** adds to the built-in deny pack; it never removes from it. Defaults guard
  `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.openclaw`, the current **and** legacy config/state dirs
  (including `~/.config/atlas` and `~/.local/state/atlas`), and the Messages / Mail / Calendars /
  AddressBook stores. Add anything else you consider private.
- **Personal-data tools are `confirm`** — `imessage_chats/history`, `things_search`, and
  `reminder_list` ask first (Telegram/web via approval cards; scheduled jobs can queue one with
  `job_approvals = true`).
- **`allow_roots`** is the only place the file tools work; keep it narrow (e.g. just the workspace).
- **macOS permissions (TCC):** grant Full Disk Access only if you want the message/Things tools, and
  Microphone only for voice. Revoke in System Settings → Privacy & Security when done.
- **Secrets:** keep API keys in `~/.config/atlas/.env` (chmod 600); the deny-list already covers it.
  `atlas secrets set` stores them in the OS keyring instead (preferred).
- **Memory/logs can contain personal content** (`workspace/memory`, and the state-dir logs
  `jobs.log`, `heartbeat.log`, `security-log.jsonl`). Keep the workspace out of cloud sync
  (iCloud/Dropbox) if that matters, and prune logs periodically.
- **Run a local model (Ollama)** if you don't want prompts leaving the machine — a hosted provider
  sees everything the agent reads.
- **Web cockpit** binds loopback only; don't expose it on `0.0.0.0` without a token.

## Approvals
Confirm-risk tools on **Telegram** and the **web cockpit** raise an approval card instead of being
declined; the agent run waits until you decide (default timeout 300 s → deny). Options are
**Allow** (once), **Allow session** (grants that *tool* for the rest of the session; never for
security scans), and **Deny**.

**Scheduled jobs** can opt into the same channel with `job_approvals = true`: a confirm-risk call is
queued instead of declined, the job blocks up to `approval_timeout`, and you resolve it with
`atlas approvals list` then `atlas approvals allow <id>` / `deny <id>`, or the Telegram bot's
`/pending`, `/approve <id>`, `/deny <id>`. With the default (`false`), jobs still decline.

Per-surface gating (`[surfaces]`): `allow_mutations` lists surfaces that may approve non-security
tools (default web + telegram); `allow_security` lists surfaces allowed to approve **security
scans** (default none — so scans are blocked on web/Telegram). Cards show the tool, each argument,
and the reason; every decision is appended to the state-dir `approvals.log`.

## Web cockpit
`atlas web` serves a small local UI (loopback only by default):
```bash
uv run atlas web                 # http://127.0.0.1:8765
uv run atlas web --port 9000
```
It exposes `/api/health`, `/api/tools`, `/api/run`, `/api/reset`, `/api/approvals`. Bound to
`127.0.0.1` unless you override `host`; binding to a **non-loopback** host **refuses to start**
unless `ATLAS_WEB_TOKEN` is set, in which case the API requires `Authorization: Bearer <token>`.
Confirm-risk tools raise an **approval card** — the run waits while you Allow/Deny; a timeout
denies. Decisions are logged to the state-dir `approvals.log`. Only one run executes at a time — a
concurrent `/api/run` returns **HTTP 409** (busy) rather than mixing into the shared conversation.

## Memory maintenance
`atlas maintain-memory --days 7` reads recent `workspace/memory/*.md` notes and asks the model to
distill durable facts into `workspace/MEMORY.md` (which is injected into future sessions). Use
`--dry-run` to preview. The command writes the file itself (no tools are granted to the model) and
instructs it never to include secrets. Run it periodically (e.g. a weekly cron/launchd job).

## Scheduled jobs & heartbeat
`atlas schedule` runs cron jobs plus an optional proactive heartbeat (it blocks — run it under
launchd/systemd for always-on). Jobs live in config:
```toml
[[jobs]]
name = "morning-brief"
cron = "0 8 * * *"          # standard 5-field crontab
instruction = "Summarize unread messages and today's reminders."

[heartbeat]
enabled = false
every_minutes = 30
prompt = ""                 # empty -> default: read workspace/HEARTBEAT.md, else HEARTBEAT_OK
```
Results go to `jobs.log` and `heartbeat.log` in the **state dir** (`~/.local/state/atlas` on
macOS/Linux, `%LOCALAPPDATA%\atlas` on Windows), and — if Telegram is enabled —
are also delivered to every `telegram.allow_users` chat (plain text, truncated to 4000 chars). A
heartbeat reply containing `HEARTBEAT_OK` (or an empty reply) is suppressed. Scheduled runs decline
confirm-risk tools by default; set `job_approvals = true` to queue a request and block the job until
you resolve it (see Approvals).

## Telegram bot
Off by default — it's a remote-control surface, so it needs explicit setup:

1. Create a bot with **@BotFather**. (Don't reuse the token another poller uses — e.g. your
   OpenClaw bot; two processes can't poll the same token.)
2. Add the token to the config dir's `.env` (`~/.config/atlas/.env` on macOS/Linux,
   `%APPDATA%\atlas\.env` on Windows) or run `atlas secrets set TELEGRAM_BOT_TOKEN`:
3. Get your **numeric** Telegram user id (message @userinfobot) and allowlist it:
   ```toml
   [telegram]
   enabled = true
   allow_users = [123456789]
   ```
4. Run `uv run atlas telegram`. For always-on, install `deploy/com.atlas.telegram.plist.example`
   as a LaunchAgent (see the file's header for the `launchctl` steps).

The bot ignores anyone not in `allow_users`. When a tool needs confirmation it sends an inline
**Allow / Deny** message and waits for your tap (timeout → deny). Decisions are logged to
the state-dir `approvals.log`.

In your private chat with the bot you can also check on background tasks: `/tasks` lists them,
`/task <goal>` suggests one (with **Start** and **Discard** buttons — nothing runs until you press
**Start**), and `/stop <id>` stops one. When a task ends you get a short message with its title and
how it ended; open the cockpit to read the report.

## Voice
`atlas voice` is a push-to-talk loop: press Enter → records until you pause for `silence_seconds`
(or `seconds` max) via `ffmpeg`'s silencedetect → transcribes (`whisper`) → runs the instruction →
speaks the reply (`say`, or `sag`/ElevenLabs). Set `wake_word = "atlas"` to ignore transcripts that
don't contain it. It needs `ffmpeg` and `whisper` on PATH; TTS uses macOS `say` by default (zero
config). Set `tts_backend = "sag"` (with `ELEVENLABS_API_KEY`) for ElevenLabs voices. Grant your
terminal **Microphone** access in System Settings → Privacy, or ffmpeg records silence. The agent
also has `voice_transcribe(path)` / `voice_speak(text)` tools for file- and text-based use.

## Security tools (bug bounty / pentest)
Off by default. To use them:

```toml
[policy]
security_enabled = true
```
```
# <state_dir>/scope.txt — one authorized target per line, '#' comments
example.com          # this host and its subdomains
*.other.example      # subdomains (and the base)
203.0.113.10         # a single IP
203.0.113.0/24       # a CIDR range
```
Only targets matching that file are allowed — anything else is refused, and every run is appended
to the state-dir `security-log.jsonl`. The old `workspace/scope.txt` is still read for one release
with a loud stderr warning; `atlas doctor` flags it. **Only list assets you are authorized to test.**

## Bug-bounty triage
`atlas triage --file report.md` (or pipe a report on stdin, or pass text inline) asks the configured
model to triage it using the `bug-bounty-triage` playbook's gates: intake, evidence/reproducibility,
submission readiness, severity justification, escalation paths, and a **GREEN / YELLOW / RED**
verdict. It runs with **no tools** — it cannot scan or test — and separates observed evidence,
inferred impact, and untested possibilities. `--target` sets/overrides the target.

## Known risks
- ⚠️ **`shell_allowlist` governs only `shell_run`.** Use `app_allowlist` to restrict the
  app/scanner/voice binaries (imsg, things, nuclei, whisper, …); empty = any.
- ⚠️ **Shell denylist is best-effort.** `full-auto` refuses unconstrained shell (set
  `shell_allowlist`), and deny/protected paths are scanned inside shell command text (tokenised,
  cwd-resolved, glob-expanded) — but shell remains the highest-risk tool; keep it confirmed.
  Shell path scanning is best-effort — command substitution can hide paths; `cd`/`pushd` targets are
  tracked across segments (an unresolvable one fails closed: later relative paths cap at ask, protected
  names deny); set `shell_allowlist` (which denies `$(…)`) for full-auto.
- ⚠️ **Paths are case-folded on macOS (L2).** The default APFS volume is case-insensitive, so
  `normpath` lowercases on darwin. On a case-sensitive volume an allow-root could match a
  differently-cased folder; keep `allow_roots` specific.
- ⚠️ **Browsing can reach any host by default.** Set `browser_allowlist` to restrict
  `browser_open`/`web_fetch` (blocks localhost/SSRF); empty = any. `web_fetch` checks every redirect
  hop and `browser_open`/click/fill re-check the final URL, but **sub-resources** of a page still
  load from their own origins.
- ⚠️ **Telegram and web ask via approval cards (timeout → deny); scheduled runs decline unless
  `job_approvals = true` (then they queue and wait).**
  "Allow session" grants the exact call (tool + args; `shell_run` and security scans are never
  granted for a session); grants are in-memory, reset on restart. The state-dir `approvals.log` records
  the tool/decision plus redacted arg shapes (type + length, no values) and an args hash.
- ⚠️ **Never share a bot token between pollers** (e.g. OpenClaw) — they will conflict.
- ⚠️ **Memory/persona files are agent-writable and injected into the prompt.** A poisoned
  `MEMORY.md` or `memory/` note could persist instructions across sessions — review them if the
  workspace is shared or synced.
- ⚠️ **Voice recording needs Microphone permission**, uses silence-based VAD (tune `noise_db` /
  `silence_seconds` if it cuts off or never stops), and the first Whisper run downloads the model.
- ⚠️ **The web server binds loopback by default**; a non-loopback bind requires a token.

## Tests
```bash
uv run pytest
```

## Status
All planned phases (v1, P2–P8) are complete, plus a safety-hardening pass (personal-data tools
require confirmation; browser domain allow-list; stronger default deny paths).

The **unified approval channel** is in place — Telegram inline Approve/Deny, a web approval card,
and opt-in scheduled-job approvals (`job_approvals`) — with **per-surface gated security** (e.g.
Telegram may edit files but never run security scans), while the personal-data safeguards above stay
in force.
