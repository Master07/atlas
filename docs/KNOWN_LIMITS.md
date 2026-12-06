# Known limits

What Atlas doesn't do yet, does weakly, or hasn't been verified on. Each entry says where it came from and what
would close it. Lessons about *how* Atlas was built live in `Build_Learnings.md`; this file is about the product.
Last updated 2026-12-04.

## Verification gaps
- **The "file can't be read" tests skip on Linux** in the local check, which runs as root in a container: root can
  read a file with no read permission. The "damaged file" tests cover the same paths there. (P6.)
- **Merged without hosted CI.** GitHub Actions minutes ran out on 2026-11-28 and return on 2026-12-04. #13 to #17
  were merged on local checks (`scripts/local_ci.sh`: macOS, Linux in Docker, browser and frontend tests).
  **Windows hasn't run them.** Closes when: CI re-runs on `main` after 2026-12-04.
- **The security harness** (the separate `corbet-security` repo) **hasn't been run against #13 to #17.** That
  covers the redesigned cockpit, the new `/api/usage` route and the `atlas usage` command. Closes when: its
  Atlas suites run against `main`.
- **No Validation runners yet.** The nightly field test on real macOS, Windows and Linux machines needs
  self-hosted runners, and none are registered.
- **Speed checks can still fail on a very loaded machine.** Each one now keeps the fastest of up to three runs
  (fresh processes where it matters), so one slow run on a busy machine passes, while a real slowdown, slow every
  time, still fails. A machine loaded for the whole check can still fail it. See `Build_Learnings.md` §3.6.

## Cost and tokens (updated 2026-12-02 by the token-saving phase; the first request is measured in `tests/test_t1_token_saving.py`)
- **The tool list now goes out once:** as tool definitions only. The system prompt names the tools that need
  your OK in one line, with no descriptions.
- **Rarely used groups are offered on request**, through `tools_more`: iMessage, Things, Sonos, screen capture,
  security and voice start hidden and load for the rest of a conversation when asked for. Set
  `[tools] on_demand = []` to offer everything from the start as before.
- **Old tool output is shortened in the request only:** a result older than the last two user messages and
  longer than 2,000 characters is cut to 1,000 characters plus a note. What is stored, shown and audited stays
  full. Tune with `[model] keep_full_turns` / `old_output_chars` (`0` turns it off).
- **Claude calls now set automatic prompt caching** (`cache_control`), and cache writes are counted separately
  at 1.25x the input price unless `[usage.prices]` sets `cache_write`. OpenAI caches automatically.
- **The reasoning effort can be set** with `[model] reasoning_effort` (`low`, `medium` or `high`; unset by
  default, so nothing is sent). OpenAI and Claude use it; other providers ignore it, and `atlas doctor` says so.
- **Memory and persona sizes are settings now:** `[memory] max_chars` (8,000), `note_chars` (4,000),
  `note_days` (2) and `[persona] max_chars` (6,000 per file). `atlas doctor` shows the fixed part of the first
  request, part by part.
- **The first request is about a third smaller, not 40%:** on macOS with every tool available it is 16,012
  characters (about 4,000 tokens), down from 25,540. The goal was 60%; it is 62.7%. Most of what is left is the
  core tools' own definitions (proposing a skill and proposing a task are about 2,800 characters together). The
  size test fails above 65%.
- **The Claude cache starts again from the changed point** when a group of tools is loaded (the tool list comes
  first in the cached part) and when an older result is shortened as a new message arrives. Both happen at most
  once per message; the rest of the conversation is cached as before.

## Usage tracking
- **Costs are estimates,** from a price table you can edit (`[usage.prices]`). Only gpt-5-mini has a built-in
  price, checked 2026-11-28. Any other model shows "no price set" until you add one.
- **Only calls whose provider reports usage are counted.** "Local" means the model's address is on this machine
  (loopback). A model served from another machine on your network counts as remote.

## Browser and web
- **`web_fetch`'s `browser_allowlist` empty means any site.** `web_fetch` asks every time, and the list is checked
  before the request. Atlas's own browser uses site grants instead (below).
- **PDFs come back as raw bytes from `web_fetch`.** Proposed fix: text extraction (`docs/ENHANCEMENTS.md`).
- **Search scrapes DuckDuckGo's HTML page,** which can change without notice.

## Atlas's own browser (P4e)
- **Downloads are refused** for now. A download would need its own always-ask card and a place to save.
- **Sign-in links sent by email open in your everyday browser,** not Atlas's. Copy the link into Atlas's window
  while you've taken over.
- **One tab, shared.** Cockpit sessions take turns in Atlas's one tab. Two conversations using the browser at once
  will see each other's pages.
- **Telegram approvals show the card as text,** without the screenshot (the path is in the text).
- **"Never type" fields are recognised from the page's own hints** (type, `autocomplete`, name, label and
  placeholder). A secret field with no hints at all would be treated as ordinary, but the card still shows
  exactly what Atlas will type, and where, before it types.
- **Other sites' embeds load** (third-party frames inside a page you allowed); Atlas reads and acts only on the
  page itself.
- **A page you allowed can still make its own requests elsewhere:** images, scripts, analytics beacons
  (`sendBeacon`), link pings and prefetches. The guard stops Atlas's tab from *going* to a site you haven't
  allowed, not the site's own code from making requests. That was a decision after the P4e review: narrow blocking
  would break real sites and add little, since the site already has its page and what you approved typing.
  `test_a_granted_sites_own_background_requests_are_its_own_business` pins it down.
- **The "came from a page" warning on a site card looks for the site's whole name** in what tools returned during
  the conversation. A name broken up in the page text ("evil", then ".test" further on) isn't noticed. The card
  still needs your OK, and names the site plainly.
- **A Python one-liner naming the browser folder** still gets an approval card from the policy (the shell scanner
  can't fully read scripts inside a command), but since the shell sandbox, macOS (or bubblewrap on Linux)
  refuses the read itself. See "Shell sandbox".
- **A hostile page can make Atlas's click do nothing:** a navigation the page starts at the same moment cancels
  the click's own, then the guard stops the page's. Atlas's next read shows the page unchanged; nothing leaks.
- **Long pages are cut** at 12,000 characters of snapshot.
- **Not run on Windows or Linux desktops yet.** It's built on Playwright's Chromium, which runs on all three, but
  only macOS has been tested.
- **Installed desktop apps aren't driven.** Web apps (such as lovable.dev) work in Atlas's browser. Native apps
  need macOS's Accessibility permission and are planned separately (P4f).

## macOS permissions and desktop apps (from the Lovable conversation, 2026-11-29)
- **Driving a desktop app still needs Accessibility** for the app Atlas runs under, and that grant covers
  everything started from that app. Atlas has no desktop-control tool of its own: keystrokes go through
  `osascript` in `shell_run`. Web apps such as Lovable (its desktop app wraps the website) now go through Atlas's
  own browser (P4e) on sites you grant. Closes for native apps when: P4f (a small helper app holding the
  permission) is built.
- **Finding the app Atlas runs under** uses an undocumented macOS call (the process macOS holds responsible),
  with the parent-process chain as a fallback. Checked live on macOS 27.0.1 for Atlas under ChatGPT's Codex and
  for a shell under Claude Code. The Claude app's terminal panel (Claude → Claude Helper → zsh → uv → python) is
  covered by a test built from `ps` output, not by a live run. Closes when: a cockpit started from that panel
  names Claude.
- **The permission checks only reported "off" here.** Accessibility and Screen Recording status come from
  `AXIsProcessTrusted` and `CGPreflightScreenCaptureAccess`. Nothing was switched on during testing, so the "on"
  answer is unverified. The system prompt records the status when a conversation starts; a later change shows up
  only in tool results.
- **The Settings links for macOS 13 and later** were checked against the anchors in
  `SecurityPrivacyExtension.appex` on macOS 27.0.1. None was opened during testing, because that opens System
  Settings on your screen. macOS 13 to 26 haven't been checked at all. Closes when: each link is opened once
  on a real Mac.
- **Screen text is fast-mode text recognition.** It can misread a lone character (a 0 as an O) and missed a row
  at the image edge in a test. The accurate mode took 20 to 46 s to load on macOS 27 and then often failed
  (`CRImageReaderError` 1, and a neural-engine error from a compiled Swift probe). Alternatives tried or ruled
  out: JavaScript for Automation (crashed in Vision), a compiled Swift helper (needs the Xcode tools; 65 s to
  build; same accurate-mode failure), and Shortcuts' Extract Text (needs a shortcut you make yourself).
- **Screen text goes to the model,** like any tool result. Only Atlas's own secrets are masked, so anything
  private on screen is sent. The screenshot approval card says so.
- **The teach flow is enforced only on its first turn.** A "Teach me a skill:" message can't save a skill or a
  tool on that turn. "Do it once together, then save the steps that worked" is a system-prompt rule after that,
  not a gate. Recording takes every successful tool call in the conversation, including exploratory ones; you
  review them on the card. Saving after the demonstration needs your own words ("save it as a skill"): the
  routine's tools read untrusted text, so the provenance gate refuses a plain "yes". Atlas is told to ask for
  those words.
- **When no app is found** (over SSH, or the Telegram bot under launchd), Atlas says it couldn't tell, and that a
  background service is checked as the Atlas program itself. It doesn't name that program. Closes when: the
  program's path is reported for background services.
- **The approval card's Screen Recording label** doesn't follow the macOS version (macOS 15 and later say
  "Screen & System Audio Recording"). Atlas's own messages do.

## Cockpit
- **Restarting `atlas web` straight after stopping it can say the port is in use** for up to about 30 seconds on
  macOS, while old connections close. Wait, or use `--port`.
- **This computer only (until you turn phone access on).** The cockpit binds loopback only; with
  `atlas phone on` it also answers at this computer's private name, to phone sessions only (P5b).
- **The keyboard-shortcut hint was removed from approval cards** in the redesign. The shortcuts (Ctrl or Cmd+Enter
  to allow, Esc to deny) still work, and are tested.
- **A sandbox that fails to start** (Atlas running inside another sandbox) shows only when a program runs.
  Settings can't know that in advance.
- **"Never suggest this" matches a whole line exactly.** A line that is worded differently can still be suggested.
- **The activity export** says what kind of action happened and how it was decided. It never includes what was
  in the action, so it can't show what a command or a file change was.
- **A job's approval names that job.** Approvals from Telegram and from background tasks don't name a job,
  because they aren't jobs.
- **A scheduled job's approval keeps a secret that slashes cut into short pieces, if it sits in a file path or in
  the path part of a web address.** A folder name and a secret cut that way look the same, so Atlas doesn't
  guess. A password in the address, and anything after the first `?` or `#`, is still hidden, and so is a
  secret Atlas already knows. (P6 reviews.) Closes when: approvals store where a value came from, not the text.
- **A short secret under an ordinary name is stored as written on a scheduled job's approval.** For example, a
  10-character password inside the text of a file to be saved, with no label like `password=`. Values under
  credential names (`password`, `refresh_token`, `clientSecret`…), key shapes and secrets Atlas knows are hidden.
  The approval is kept owner-only on this computer and reduced to shapes once decided. (P6 reviews.)
- **Approval cards for a live conversation use the lighter masking** that was there before P6; only scheduled
  jobs' approvals, which are saved to disk, use the stronger one. The owner chose to keep it that way for P6.
- **When the saved scheduled-job approvals can't be read** (a damaged file), the cockpit, Telegram and the
  terminal say so in one sentence and carry on; nothing can be approved from that list until the file is fixed
  or removed by hand. Atlas never overwrites it.

## Background tasks (P5a)
- **Tasks run only while the cockpit runs** — `atlas web`, or the background service (`atlas service install`).
  After a restart, working tasks show "Stopped by restart" and wait for you to resume them.
- **Every shell command in a task asks,** even one that names only files in the task's own folder: the policy can't
  confirm what a command will write, so a task never runs one unasked (and auto-approve doesn't apply in a task).
- **A move to another disk isn't all-at-once:** it's a copy, then a delete, so a reader could see a half-copied file.
- **Shell writes aren't locked.** File-tool writes take a lock on the file; a command's writes aren't known in
  advance, so two tasks running commands on the same file can still clash.
- **The spending cap is an estimate,** from token counts and the price table, checked before each model call: one
  model call can take a task a little past its cap. A model with no price isn't counted.
- **Moving or deleting a whole folder** locks the folder, not every file inside it, so a task writing a file inside
  it at that moment isn't held back.
- **A task's own folder is under the workspace,** so a chat (not a task) can still write there with your OK.
- **A task's requests need your OK in the cockpit's Waiting for you,** on the computer or, with phone access on,
  on your phone (P5b). Telegram (P5c) can list, suggest and stop tasks but doesn't answer their requests.
- **Telegram and background tasks (P5c):** a task started from Telegram runs only while the cockpit
  (`atlas web`) is open; until then it waits in the queue. Telegram can start only a task it proposed itself;
  a task Atlas suggested in a chat is started from the cockpit, where its folders are shown. A running task
  stops a moment after `/stop` (the next check of the queue), not at once. End messages are sent while
  `atlas telegram` runs; one missed while it was off is sent when it starts again. Resume, clear and changing
  folders or limits stay in the cockpit.

## Starting at login and desktop notifications (phase 4c)
- **Whether a macOS notification is shown depends on your notification settings** for the program that
  displays it (Script Editor / osascript), which Atlas can't read. Atlas hands the notification to macOS;
  it can't tell whether it appeared.
- **Windows desktop notifications aren't there yet:** the background service runs, but its notifications are
  skipped with one line in the log. Closes when: Windows toast notifications are built.
- **Unified single-install approvals store (E2a):** the cockpit, background tasks, scheduler, Telegram bot
  and CLI share one unified SQLite store (`state/approvals.db`) within the supervised service; `atlas service run`
  also exposes the supervised connector-check hook, while per-employee multi-user daemons (`atlas emp ...`) and
  full connector runtime wiring remain E2b/E3b work.
- **A notification that fails to show isn't retried:** each event is recorded before it's handed to the
  system, so a restart never repeats one, and a failed hand-off is skipped with one line in the log.
- **Notifications come only from the background service** (`atlas service run`), not from a hand-started
  `atlas web`.
- **Linux and Windows start-at-login are checked only as generated files with a stand-in service manager;**
  they haven't run on a real Linux or Windows login yet. Closes when: the testing pause's real-machine checks.
- **Atlas on an external drive won't start at login while the drive is disconnected:** install warns about
  this in plain English, because the service entry names the Python on that drive by its full path.

## Atlas on your phone (P5b)
- **Phone access needs Tailscale on the computer and the phone;** nothing else is supported.
- **Phone notifications say only "Atlas has something for you";** the details are in the cockpit.
- **On iPhone, notifications need the cockpit added to the home screen.**
- **If the computer sleeps or Atlas isn't running in the background, the phone can't reach it.**
- **Tried for real on a Mac and an iPad only (2026-12-04, Tailscale 1.104.7):** turning on, pairing by QR
  code, the cockpit from the iPad's home screen, an empty push from Apple's service, tapping it to open Waiting
  for you, and turning off (which removed the serving entry) all worked. Not yet tried for real: an Android
  phone (Google's and Mozilla's push services), an iPhone, and Atlas refusing to turn on while internet sharing
  (funnel) is switched on, which is checked only against the documented status shape. Closes when: someone
  pairs an Android phone and an iPhone, and the refusal is seen with funnel on.

## Voice in the cockpit (phase 8)
- **Voice needs Whisper and ffmpeg installed on the computer,** and the first transcription downloads the speech
  model (`voice.stt_model`, `base` by default, about 140 MB) into Whisper's own cache. Atlas doesn't install either
  program, and doesn't manage the model. Closes when: installers ship both, or `atlas doctor` checks them.
- **Transcription runs on the computer's processor:** a long recording can take a while with a larger model.
- **A recording is at most 60 seconds and 2 MB, and one is transcribed at a time.** A second tap while one runs is
  refused in a sentence.
- **Not accurate enough yet, so it ships switched off (the owner, 2026-12-04).** In the owner's real check the
  recording, upload and transcription all worked, but the `base` Whisper model on the processor misheard everyday
  speech: "Hey Atlas" came out as "Hey, at least", and with `voice.stt_hint` ("Atlas") as "Hey Bless". The button
  ships switched off (`voice.cockpit = false`; a tap only says so) while the owner researches the speech engine,
  with Atlas's planned Raspberry Pi device in mind (an engine that runs well on small hardware without sending
  audio out). Closes when: a speech engine is chosen, the real check passes, and the switch defaults to on.
- **Stopping the cockpit during a transcription waits for it** (up to the 2-minute transcription limit) instead of
  stopping ffmpeg or Whisper at once. If the cockpit is killed instead, the recording's temp folder is removed at
  the next cockpit start.
- **Built, not yet tried on a real phone (2026-12-04):** the cockpit's voice button works from a paired phone over
  the private name, but it hasn't been recorded from a real iOS or Android browser yet. The real check (Safari's
  recording type on iOS and macOS, the microphone prompt in an installed app, how long `base` takes for 60 seconds
  on this Mac) is still to be run. Closes when: the real check records from a Mac and a phone.

## Suspend (lifecycle L1)
- **A model reply already being written isn't cut off at the provider.** The run ends at once and the reply is
  dropped when it arrives, but the provider still finishes (and charges for) that one reply.
- **Another process notices within about half a second.** `atlas suspend` in a terminal is seen by a running cockpit,
  Telegram bot or scheduler through a watcher that checks the record twice a second.
- **The budget is an estimate** from token counts and the price table; models with no price aren't counted.
- **Shell sandbox refusals are recognised by their message** ("Operation not permitted" on macOS, and also
  "Read-only file system" from bubblewrap on Linux), so a program that prints that for another reason counts as
  blocked too.
- **With the shell sandbox off** (`policy.shell_sandbox = "off"`), a command you approve could delete the suspension
  record, which ends the suspension. In standard and strict modes the state folder is hidden from commands. A
  command Atlas runs can't resume it through `atlas resume` or the Python API (it has no terminal, and it's marked).
- **The budget trigger doesn't count models with no price,** so a model missing from the price table can't trip it;
  `atlas status` and the cockpit say when the month's estimate is incomplete.
- **Programs a finished command left running in the background** (`server &`) aren't stopped by a suspension:
  only commands still running are. Stopping their whole process group later could hit an unrelated program that
  reused the number.
- **With the shell sandbox off or unavailable,** a command you approve can call Atlas's own Python code directly
  (resume, or start a task). The shell sandbox is what keeps commands away from Atlas's state.
- **A running command gets about 2 seconds to end** after Stop or a suspension; then its whole process group is
  killed.
- **An abandoned model call can still retry once with the provider** (some providers are retried without the
  temperature setting); the reply is dropped either way.
- **Shell commands inside Atlas's own learned tools** aren't counted by the blocked-actions trigger when the sandbox
  refuses them (policy refusals there are counted).
- **No connectors to revoke yet.** When Atlas gets work-tool connectors (Jira, Slack), a suspension will revoke their
  tokens too.

## Shell sandbox (`policy.shell_sandbox`)
- **Standard mode leaves your other credential folders to the approval policy.** `~/.ssh`, `~/.aws`, `gh`'s login
  and the keychains are refused by the system only in **strict** mode, because macOS's sandbox can't make an
  exception per program: strict would also stop `git push` over SSH, `gh`, `aws` and `docker` when Atlas runs
  them. In standard mode a disguised read of those still gets an approval card, which shows the command.
- **The network is open in every mode.** A command you approve can still send what it can read.
- **Windows has no shell sandbox yet.** Linux needs bubblewrap installed (`apt install bubblewrap`, used only from
  `/usr/bin` or `/bin`); without it, commands run unsandboxed in standard mode, and don't run at all in strict
  mode. Linux was checked in a privileged container, not on a real Linux desktop.
- **Linux is weaker than macOS.** bubblewrap hides a protected place by mounting over it, so: a protected file
  that doesn't exist yet (`MEMORY.proposed.md`, `HEARTBEAT.md`) can be created by a command, and moving a folder
  above a protected place can carry it out from under the mount. macOS refuses both. The approval policy still
  reads each command. Closes with a read-only root and only the workspace writable (planned).
- **A command can ask a program outside the sandbox to act for it** (a launchd job, `open`, AppleScript to another
  app, a server already running). Those programs aren't sandboxed. A test job through `launchctl submit` didn't
  run in our checks, but this isn't proven closed. The approval policy still asks for these commands.
- **Atlas's keys in the keychain** (`atlas secrets set`) can be read with the `security` program in standard
  mode; strict mode blocks the keychain folders, but not the keychain service, which reads them for any program.
  Keys in `.env` files are refused in every mode.
- **A hard link to a protected file made before the sandbox existed** (or by you) still changes the file when
  written through. New hard links to protected files are refused.
- **If Atlas itself runs inside another sandbox,** macOS won't nest them: every command then stops with a plain
  message, until `shell_sandbox = "off"`.
- **Helper tools run in the same sandbox** (speech, the security scans, Reminders, Things, iMessage, Sonos), with
  the same environment as shell commands. The screenshot tool (`peekaboo`) isn't wrapped yet: it takes an app name
  and a checked save path, nothing else.
- **Programs that keep their own data under Atlas's folders** can't reach it through Atlas (for example `atlas`
  commands run from inside Atlas, which read its config and state).

## Secrets in command output
Registered secrets (your API keys and tokens Atlas knows) are masked everywhere, even when printed in pieces. Two
gaps remain for **unregistered** values that merely look like keys (`sk-…`, `ghp_…`). Both affect the final output
Atlas has always shown, which the model also receives, and P4b's live output shows the same text, no more. Found by
the P4b review (2026-11-29); closes with a fix in the shared masker (`providers/errors.py`):
- **A key printed half on the error output and half on normal output** isn't recognised: each half is checked
  on its own (`echo sk-proj-AbCd… 1>&2; echo IjKl…`).
- **A key glued to letters or digits before it** (`xxxxsk-proj-…` on one line) isn't recognised: the rule needs
  a word boundary before the prefix, so that words like "risk-" or "task-" aren't masked as keys.

## Live output and Stop (P4b)
- **Some programs hold their output until they finish** when it isn't going to a screen, so it arrives in bursts.
  Python programs are handled (Atlas sets `PYTHONUNBUFFERED=1` unless you set it yourself); others, such as some
  build tools, may still wait.
- **Progress bars that redraw one line** (with a carriage return) show only when the line ends.
- **After a reload, earlier live output isn't shown.** New output appears in its own pane, and the full result
  shows when the command ends. Live output is never kept for replay, so it can't push approvals out.
- **A model's answer that is already being written can't be interrupted.** Stop drops it when it arrives, and
  nothing it asked for runs.
- **A program that deliberately detaches itself** (`setsid`, `nohup` with its own session, a daemon) leaves the
  command's process group, so Stop and the time limit don't reach it.
- **If Atlas is killed outright** (`kill -9`, a crash), a command it was running keeps going until it ends on its
  own. A normal stop (Ctrl-C, `kill`, closing its terminal) stops running commands first.
- **Windows:** stopping a command tree (`taskkill /T`) is written but hasn't run on Windows yet.
- **Telegram and scheduled jobs have no Stop.** In the terminal, Ctrl-C stops the command.

## Tools Atlas writes for itself (P4a, merged in #19)
The full list, with background, is in `docs/skills/LEVEL3.md`. In short:
- **macOS:** names in the interpreter's parent folders (the home folder included) can be listed at the OS
  level. The audit hook still refuses `os.listdir`.
- **Unaudited `object.__getattribute__` dunder access** (class enumeration). No route from it to files or
  processes was found.
- **A tool can forge its own result line.** That adds nothing beyond `return`.
- **`runner_fetch` keeps POST on a 303 redirect,** with permissions re-checked at every hop.
- **Linux:** the `bwrap` sandbox hasn't been tested on a real host.
- **Windows:** no file sandbox; the Job object only sets limits. Not run on Windows at all yet.
- **Look-alike Unicode in manifest paths** (fullwidth or U+2044 slashes) passes the save check. It names different
  paths, so nothing protected is reachable.
- **Disguised dynamic shell commands** (applies to `shell_run` generally). A protected name deliberately split
  apart inside `eval "$(printf …)"` gets "ask", not "deny", from the policy. Since the shell sandbox, the system
  refuses the access itself for Atlas's own config and state and for protected files (and, in strict mode, for
  the whole deny list). See "Shell sandbox".
