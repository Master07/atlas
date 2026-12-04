# Atlas — User Guide

Atlas is a local personal agent that acts on your Mac. You give it an instruction in plain English,
and it uses a fixed set of **tools** to inspect files, run commands, drive a browser, work with macOS
apps, run authorized security scans, talk over Telegram, listen/speak, or answer through a local web
cockpit. Every risky action passes through a policy gate and (usually) your approval.

Atlas runs with **your user permissions** — it is not a sandbox. Keep its permissions narrow.

---

## 1. Quick start

```bash
cd ~/CommandCode/atlas

uv sync                      # install deps
uv run atlas doctor          # check config, provider, model, paths
uv run atlas run "List the files in the workspace"
uv run atlas chat            # interactive session (approvals prompt in the terminal)
uv run atlas web             # local cockpit at http://127.0.0.1:8765
```

First-time config lives in `~/.config/atlas/config.toml` (or `./atlas.toml`). API keys go in
`~/.config/atlas/.env` (keep it `chmod 600`; it is gitignored).

---

## 2. Commands

| Command | What it does |
|---|---|
| `atlas chat` | Interactive chat; confirm prompts appear in the terminal. |
| `atlas run "…"` | Run one instruction and exit. |
| `atlas tools` | List the tools with their risk level. |
| `atlas web` | Serve the local cockpit (loopback only by default). |
| `atlas service install` | Make Atlas start when you log in and keep running in the background. |
| `atlas service status` | Whether Atlas starts at login, whether it's running, and where its log is. |
| `atlas service uninstall` | Stop the background service and remove everything install wrote. |
| `atlas telegram` | Run the Telegram bot (needs a token + allowed user IDs). |
| `atlas schedule` | Run cron jobs + heartbeat (blocks; run under launchd for always-on). |
| `atlas voice` | Push-to-talk loop: record → transcribe → act → speak. |
| `atlas maintain-memory` | Distill recent daily notes into `MEMORY.md` (`--dry-run` to preview). |
| `atlas approvals list` / `allow <id>` / `deny <id>` | Resolve approvals requested by scheduled jobs. |
| `atlas triage --file report.md` | Bug-bounty report triage (GREEN/YELLOW/RED + escalation). |
| `atlas doctor` | Config/provider/path health check. |

---

## 3. Tools

**Risk levels:** `safe` runs without prompting; `confirm` asks for approval (in the terminal, as a
web card, or as Telegram buttons). Unattended runs decline `confirm` tools unless
`job_approvals = true` for the scheduler.

### Files
| Tool | Risk | Purpose |
|---|---|---|
| `fs_list` | safe | List files/folders at a path. |
| `fs_read` | safe | Read a text file. |
| `fs_search` | safe | Find files by glob under a root. |
| `fs_write` | confirm | Write a file (refuses overwrite unless `overwrite=true`). |
| `fs_mkdir` | confirm | Create a directory (and parents). |
| `fs_move` | confirm | Move/rename (both paths checked). |
| `fs_delete` | confirm | Delete to the Trash (recoverable). |

### Shell
| Tool | Risk | Purpose |
|---|---|---|
| `shell_run` | confirm | Run a command; output streams live. Dangerous patterns and deny paths are blocked. |

**Watching a command, and stopping it.** In the cockpit, a running command's card shows its output
as it arrives, with how long it has been running. The newest 16 KB stay on screen, secrets are
hidden as everywhere else, and lines from the command's error output are red. **Hide output**
folds the pane away. **Stop** (on the card, or next to Send) stops the command together with
everything it started, declines anything still waiting for your OK, and ends the run with
"Stopped at your request." The next message carries on in the same conversation. In the terminal
(`atlas chat`, `atlas run`), output prints as it arrives; Ctrl-C stops the command and leaves the chat, as
before.

### Browser & web
| Tool | Risk | Purpose |
|---|---|---|
| `browser_open` | site you allowed | Open a page in Atlas's own browser; title, address and content with element references. |
| `browser_read` | site you allowed | Read the current page again. |
| `browser_click` | asks every time | Click an element, after a card with a screenshot. |
| `browser_type` | asks every time | Type into a field (never passwords, codes or card details). |
| `browser_select` | asks every time | Choose an option in a list. |
| `browser_screenshot` | confirm | Save a picture of the page. |
| `browser_allow_site` | asks every time | Ask you to let Atlas use a site (Read, or Read and act). |
| `web_fetch` | confirm | Fetch a URL and strip HTML to text. |
| `web_search` | confirm | DuckDuckGo results. |

**Atlas's own browser** is a separate, visible Chrome window that only uses sites you've allowed. You sign in to
sites yourself (**Take over** in the cockpit, then **Hand back**), and Atlas asks before every click and every bit of
typing, with a screenshot of what it's about to touch. It never types passwords, one-time codes or card details.
See `docs/browser/REAL_BROWSER.md`. Remove a site in **Settings → Sites Atlas can use in its browser**.

### macOS apps (require the respective tools/permissions)
| Tool | Risk | Purpose |
|---|---|---|
| `imessage_chats` | confirm | Recent iMessage/SMS conversations (Full Disk Access). |
| `imessage_history` | confirm | Messages in one chat (Full Disk Access). |
| `imessage_send` | confirm | Send a message — contacts another person. |
| `reminder_list` | confirm | List Reminders lists/items. |
| `reminder_add` | confirm | Create a reminder. |
| `things_search` | confirm | Search Things 3 (Full Disk Access). |
| `things_add` | confirm | Create a Things 3 todo. |
| `sonos_status` | safe | Sonos playback status. |
| `sonos_volume` | confirm | Get/set Sonos volume. |
| `apps_list` | safe | List running apps (`peekaboo_list_apps` is an old name for it). |
| `screen_capture` | confirm | Save a screenshot, and read the text on it with macOS's own text recognition (`peekaboo_screenshot` is an old name for it). See [macOS permissions](#macos-permissions). |
| `privacy_settings_open` | confirm | Open System Settings at Accessibility, Automation, Screen Recording or Full Disk Access, and say which app to allow. |

### Security scans (off by default; every target must be in `workspace/scope.txt`)
| Tool | Risk | Purpose |
|---|---|---|
| `security_subfinder` | confirm | Subdomain enumeration. |
| `security_httpx` | confirm | Probe in-scope hosts (status/title). |
| `security_katana` | confirm | Crawl in-scope URLs for endpoints. |
| `security_gau` | confirm | Known URLs for a domain. |
| `security_nuclei` | confirm | Run nuclei templates. |
| `security_ffuf` | confirm | Fuzz a URL containing `FUZZ`. |

Only list assets you are authorized to test. Every run is appended to
`workspace/security-log.jsonl`.

### Voice
| Tool | Risk | Purpose |
|---|---|---|
| `voice_transcribe` | confirm | Whisper STT on an audio file. |
| `voice_speak` | confirm | Speak text (`say`, or `sag`/ElevenLabs). |

### Tools Atlas writes for itself
Teach Atlas something no built-in tool covers ("teach yourself to sum up my monthly spending from statements/
into reports/"), and it proposes a small tool.
1. **Review it.** The card shows what the tool may touch (the websites, programs, and folders it may read and
   write), then its full code. Choose **Save this tool** or **Don't save**. It's saved switched off.
2. **Turn it on** from **Routines → the tool → Turn on**, which shows what it may touch once more. You can also
   run `atlas skills enable <name>` in a terminal. Telegram can't turn tools on.
3. **Use it.** Ask as usual. Every use asks first, with **Allow this time** only. When the tool itself reads or
   writes a file or contacts a site, that asks too.

### Teaching a routine in the cockpit
**Routines → Teach Atlas a routine** opens a new chat that starts with "Teach me a skill:". Atlas then works in three steps:
1. **It asks first.** On that first turn it doesn't save anything. It asks what it needs to know, such as what an
   app or site is and what "done" looks like, instead of guessing.
2. **You do it together once.** Atlas runs the routine with you, step by step, with the usual approvals.
3. **It saves what worked.** When it worked, say "save it as a skill". Atlas then proposes the routine from the
   steps that worked, and you review it on the approval card before anything is saved. A plain "yes" isn't
   enough here: the routine read text from tools, so saving needs your own words.

Tools run locked away in a separate process. They can only reach what you approved, with time and memory limits,
and on macOS (and Linux with `bwrap`) under the operating system's sandbox. Turn a tool off at any time from
Routines. The full reference, including what is weaker on Windows, is `docs/skills/LEVEL3.md`.

### Background tasks
Ask Atlas to do something "in the background", or add a task yourself on **Background tasks**. Each task waits for
your **Start**, with limits you can change first (time, steps, spending cap, extra folders). It writes freely only
in its own folder (`workspace/tasks/<id>/`); anywhere else it asks, and its requests show in **Waiting for you**
with the task's name. Its last reply is its report. Full guide: `docs/tasks/TASKS.md`.

### Background tasks from Telegram
In your private chat with the bot — the chat that's just you and Atlas — you can also keep an eye on tasks. In a
group chat these commands only ask you to use your private chat instead.

- `/tasks` lists your tasks: each one's short id, title and how it's getting on, with its last step while it's
  running. A task Atlas suggested in a conversation is listed too, and says to start it from the cockpit.
- `/task <goal>` suggests a task from your goal. The reply shows its title, its limits and its folder, with
  **Start** and **Discard** buttons. Nothing runs until you press **Start**, and starting works the same way as
  on **Background tasks**: it won't start while Atlas is suspended, and only a task you suggested here can be
  started here.
- `/stop <id>` stops a task, using its full id or just the first few characters of it, as long as they match
  only one task. A task waiting in line stops straight away; one that's working stops a moment later.

Tasks run while the cockpit is open, so a task you start from Telegram waits in line and runs when the cockpit
is open. When a task finishes, stops or fails, you get a short message with its title and how it ended — open
the cockpit to read the report.

### Starting at login, and desktop notifications
`atlas service install` makes Atlas start when you log in and keep running in the background: the cockpit
(with its background tasks), the scheduler when you have jobs or the heartbeat on, and the Telegram bot when
it's set up — all in one Atlas process. It tells you what it wrote and how to open the cockpit. It runs as
you, never as root, and the cockpit stays on this computer (loopback only), so install refuses if
`web.host` points anywhere else. If Atlas's Python lives on an external drive, install says so: Atlas won't
start at login while that drive isn't connected.

`atlas service status` says, in plain English, whether it's installed, whether it's running, the cockpit's
address, whether Atlas is suspended, and where the log is. The log never holds the login token. While Atlas
runs in the background, starting `atlas web`, `atlas schedule` or `atlas telegram` yourself refuses with a
pointer to `atlas service status` — there's only ever one Atlas at a time. If part of Atlas stops working,
the whole process stops and the service manager starts it again. `atlas service uninstall` stops it and
removes everything install wrote, and lists what it removed.

While Atlas runs in the background you get short desktop notifications — a title and one short line, like a
phone notification — when a background task finishes, stops or fails, when a task or a scheduled job is
waiting for your OK, when this month's spending gets close to the budget, and when Atlas is suspended. They
never carry a report or anything secret. Turn them off with `notifications.desktop = false` under
`[notifications]` in `config.toml`. On macOS whether a notification is *shown* also depends on your
notification settings for the program that displays it, which Atlas can't read; on Windows desktop
notifications aren't there yet.

### Atlas on your phone
With Tailscale on the computer and the phone, `atlas phone on` lets the phone reach the cockpit at this
computer's private name — nothing is open to the internet, and Atlas checks that stays true. Add a phone in
Settings → **Phone access** with a one-time code, add the cockpit to the home screen, and waiting items send
a notification that says only "Atlas has something for you". From the phone you can chat, read, approve or
deny, stop a task and suspend; reviewing tools Atlas wrote, resuming and changing settings stay on the
computer. Full guide: [docs/web/PHONE.md](web/PHONE.md). Turn it all off with `atlas phone off`.

### Suspending Atlas
One switch stops everything Atlas is doing: **Suspend Atlas** at the bottom of the cockpit's menu,
`atlas suspend --reason "…"` in a terminal, or `/suspend <reason>` on Telegram. Running commands end at once, waiting
requests are withdrawn, background tasks stop, and scheduled jobs don't run. Nothing is deleted, and you can still
read everything in the cockpit.

Resuming needs you at this computer, with a reason: the banner's **Resume Atlas** in the cockpit, or
`atlas resume --reason "…"`. It can't be resumed from Telegram, or by anything Atlas reads. `atlas status` shows
which it is, and this month's spend.

Atlas also suspends itself when:
- **this month's estimated spend reaches the budget** (`[lifecycle] monthly_budget_usd`, $20 by default; a warning
  shows at 80%). After you resume, it carries on until the spend grows by another quarter of the budget;
- **5 actions are blocked within 10 minutes** by the policy or the shell sandbox, which suggests something is
  steering it.

A background task also stops on its own if you press **Don't allow** 5 times within 10 minutes for it.

---

## 4. Safety model

Rules come from `[policy]` in the config:

- **`allow_roots`** — the only folders file tools may touch (reads *and* writes).
- **`deny_paths`** — never touched, even inside allowed roots; **deny always wins**.
- **`[policy.paths]`** — per-folder override: `"~/scratch" = "auto"`, `"~/Documents" = "ask"`,
  `"~/Documents/taxes" = "deny"`. Longest prefix wins; `ask` beats `full-auto`; `auto` applies only
  when every path argument is inside an auto folder.
- **`shell_allowlist`** — if set, each pipeline segment's program must be listed.
- **`app_allowlist`** — restricts app/scanner/voice binaries (separate from shell).
- **`browser_allowlist`** — if set, `browser_open`/`web_fetch` may only reach those hosts (each
  redirect hop is checked).
- **`security_enabled` + `scope.txt`** — scans stay off until you opt in and authorize targets.
- **Deletes** go to the Trash. Hard-denied shell includes `rm -rf`, `sudo`, `dd`, `mkfs`,
  pipe-to-shell, and power commands.

### Approvals
`confirm` tools on the web cockpit and Telegram raise an approval card: **Allow** (once),
**Allow session** (same exact call for this run), or **Deny**. A timeout denies. `shell_run` and
security scans can never be session-granted. Decisions are logged to `workspace/approvals.log`
(tool, decision, redacted argument shapes — no values).

Scheduled jobs can opt in with `job_approvals = true`: the job queues the request and blocks up to
`approval_timeout`. Resolve with `atlas approvals allow <id>` / `deny <id>`, or Telegram
`/pending`, `/approve <id>`, `/deny <id>`.

### macOS permissions
Some tasks need a macOS permission: **Accessibility** to type and click in other apps, **Automation** to send
commands to other apps, **Screen Recording** (called **Screen & System Audio Recording** on macOS 15 and later) to
take screenshots of other apps' windows, and **Full Disk Access** for Messages and Things.

**Which app to allow.** macOS doesn't ask about Atlas. It asks about the app Atlas runs under: the app at the top
of the chain that started it.
- Atlas started from the terminal panel in the **Claude** app runs under **Claude**, not Terminal. Allowing
  Terminal changes nothing there.
- Started from Terminal, it runs under **Terminal**; from iTerm, **iTerm**; from VS Code, **Visual Studio Code**.

Atlas works out which app that is and names it in its messages. Ask it "which app do you run under?" if you're
not sure.

**What allowing it means.** The permission goes to the whole app. Allowing Claude or Terminal lets *everything*
started from that app use the permission, not just Atlas. Atlas only asks when a task needs it, explains first,
and offers a way to do the task by hand. To keep the risk small, start Atlas from an app you use for nothing else.

**It lasts until you switch it off.** macOS has no "this session only" option: a permission stays on until you
turn it off. Atlas can open the right page for you (it asks first). To turn a permission off later:
1. Open **System Settings → Privacy & Security**.
2. Open **Accessibility** (or **Automation**, **Screen & System Audio Recording**, or **Full Disk Access**).
3. Switch the app off, or select it and click **−** to remove it. Under **Automation**, open the app to see each
   app it may control.

If a permission still doesn't work after you switch it on, quit that app and open it again.

**Screenshots.** Atlas can't see pictures: the model only gets text. On a Mac, `screen_capture` reads the text on
the screenshot with macOS's own text recognition, on your Mac, and only that text goes into the conversation. Like
any tool result, it's sent to the AI model, so close anything private before you approve a screenshot. Without
Screen Recording permission, a screenshot shows only the desktop and the menu bar, and Atlas says so. You can't
send Atlas an image; describe what you see instead.

---

## 5. Configuration (minimal)

```toml
provider = "ollama"
approval_timeout = 300
job_approvals = false

[policy]
mode = "normal"                     # normal | readonly | full-auto
allow_roots = ["~/CommandCode/atlas/workspace"]
include_cwd = false
deny_paths = ["~/.ssh", "~/.aws", "~/.gnupg", "~/.config/atlas", "~/.openclaw",
              "~/Library/Messages", "~/Library/Mail", "~/Library/Calendars"]
shell_allowlist = []                # empty = any program, still confirmed
shell_sandbox = "standard"          # the system refuses commands' access to Atlas's own data and protected
                                    # files; "strict" adds ~/.ssh, ~/.aws, gh, keychains (git push over SSH,
                                    # gh and aws then fail through Atlas); "off" turns it off
app_allowlist = []
browser_allowlist = []              # empty = any host
security_enabled = false

[web]
host = "127.0.0.1"
port = 8765

[usage]
enabled = true                      # token counts per model call; never content
[usage.prices."gpt-5-mini"]         # US dollars per million tokens, for estimated cost
input = 0.25
cached_input = 0.025
output = 2.0
cache_write = 0.3125                  # optional: cache-write price per million tokens (default 1.25x input)

[model]                               # older files may say model = "llama3.2" at the top instead; that still works,
                                      # but a file can't have both
name = "llama3.2"
reasoning_effort = "low"              # optional: low | medium | high; leave out to use the model's default.
                                      # OpenAI sends it as reasoning_effort, Claude as output_config.effort;
                                      # other providers ignore it (atlas doctor says so).
keep_full_turns = 2                   # tool results older than this many user messages are shortened
old_output_chars = 1000               # in the request only (0 for either turns shortening off)

[tools]
on_demand = ["imessage", "things", "sonos", "screen", "security", "voice"]
                                      # tool groups offered only when asked for (via tools_more);
                                      # an empty list offers every tool from the start

[memory]
max_chars = 8000                      # MEMORY.md
note_chars = 4000                     # each daily note
note_days = 2                         # today and yesterday; 0 leaves daily notes out

[persona]
max_chars = 6000                      # per persona file (SOUL.md, IDENTITY.md, USER.md)

[voice]
input_device = "0"
seconds = 10                        # max length
silence_seconds = 1.2               # stop after this much silence
noise_db = -35
wake_word = ""                      # optional, e.g. "atlas"
cockpit = false                     # the cockpit's microphone button; off until speech is accurate enough
tts_backend = "say"
```

Provider keys (`OPENAI_API_KEY`, `XAI_API_KEY`, `GEMINI_API_KEY`, `ANTHROPIC_API_KEY`), plus
`TELEGRAM_BOT_TOKEN`, `ELEVENLABS_API_KEY`, and `ATLAS_WEB_TOKEN`, belong in
`~/.config/atlas/.env`.

---

## 6. Interfaces

- **CLI** — `atlas chat` / `atlas run`. Confirmation prompts require a real terminal.
- **Web cockpit** — `atlas web` → `http://127.0.0.1:8765`. Approval cards, live log, new session.
  A non-loopback bind requires `ATLAS_WEB_TOKEN`.
  - **Settings** names the workspace folder, says whether programs run in a sandbox on this computer, and shows
    the monthly warning level when a spending cap is set. Places and keys are listed in plain groups.
  - **Activity** can be filtered by the kind of action. On the computer, Export downloads a spreadsheet of when,
    what kind, which tool, the decision, how it was decided, where from and how long. It does not include what
    was in the action. A phone cannot download it.
  - **Scheduled jobs** name the job on its approval card. A job's line says Waiting for you while you haven't
    answered.
- **Telegram** — off by default. Needs `telegram.enabled = true`, a bot token, and numeric
  `allow_users`. Do not share a token with another poller (e.g. OpenClaw). In your private chat you can
  also list, suggest and stop background tasks (`/tasks`, `/task`, `/stop`); see **Background tasks from
  Telegram** above.
- **Voice** — press Enter, speak, pause: it stops on silence, transcribes with Whisper, acts, and
  speaks the reply. Optional `wake_word` drops transcripts that don't contain it. In the cockpit
  (switched off for now; `cockpit = true` under `[voice]` turns it on), the microphone button beside the message box records a spoken message, turns it into text on
  this computer, and drops the text in the box unsent for you to edit and send; setup, limits and
  every message are in [docs/web/VOICE.md](web/VOICE.md).
- **Scheduler** — cron jobs + heartbeat from config; output is logged and (if Telegram is enabled)
  delivered to allowed users.

---

## 7. Memory & persona

`workspace/` holds `IDENTITY.md`, `SOUL.md`, `USER.md`, and `MEMORY.md`. These are injected into the
prompt. Each CLI session appends a short note to `workspace/memory/YYYY-MM-DD.md`. Run
`atlas maintain-memory` to distill recent notes into `MEMORY.md` (the model gets no tools; it only
returns text that Atlas writes). In the cockpit, a suggestion shows the change. You can save it, turn it
down, or tick lines and choose Never suggest this so those exact lines are left out next time. The Memory
page lists those lines and, on the computer, can remove one. A line already in memory is not removed by this.

Because memory files are injected and agent-writable, review them if the workspace is shared or
synced — a poisoned note can persist instructions across sessions.

---

## 8. Bug-bounty triage

```bash
uv run atlas triage --file report.md
cat report.md | uv run atlas triage --target app.example.com
uv run atlas triage "IDOR at https://app.example.com/api/users/1 …"
```

It applies the `bug-bounty-triage` gates: intake, evidence/reproducibility, submission blockers,
reproduction completeness, severity justification, escalation paths, and a **GREEN / YELLOW / RED**
verdict. It runs with **no tools**, so it cannot scan or test; it labels observed vs inferred vs
untested and tells you what evidence is missing.

---

## 9. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `no terminal to confirm — skipping` | `atlas run` had no TTY. Use `atlas chat`, the web cockpit, Telegram, or set a folder to `auto` in `[policy.paths]`. |
| `path is on the deny list` | Expected: `deny_paths` wins. Pick a path under `allow_roots` and outside denied folders. |
| `path outside allowed roots` | Add the folder to `allow_roots`, or use the workspace. Relative `.` resolves to the launch directory, which may not be allowed. |
| `program not in app_allowlist` | Add the binary to `app_allowlist` or clear it. |
| `target not in scope` | Add the authorized host to `workspace/scope.txt`; keep `security_enabled = true`. |
| iMessage/Things tools fail | Grant Full Disk Access to the app Atlas runs under (see [macOS permissions](#macos-permissions)). |
| "not allowed to send keystrokes (1002)" | Accessibility is off for the app Atlas runs under. Atlas names that app; see [macOS permissions](#macos-permissions). |
| A screenshot shows only the desktop | Screen Recording is off for the app Atlas runs under. |
| Voice records silence | Grant Microphone permission to the app Atlas runs under; tune `noise_db` / `silence_seconds`. |
| Provider errors | Set the provider key in `~/.config/atlas/.env`; run `atlas doctor`. |
| Telegram doesn't start | Enable it, set the token, add numeric `allow_users`; never reuse another bot's token. |
| Web page says “unauthorized” | `ATLAS_WEB_TOKEN` is set; paste it into the token box and press Connect. |

### Limitations
- Atlas runs with your permissions and is **not** a sandbox.
- Shell filtering is best-effort, not a security boundary.
- Browser sub-resources of an allowed page can load from their own origins.
- Only Ollama has been verified live here; hosted providers need keys and a live test.
- A small local model can be imprecise about tool use; approval gating still enforces policy.
