# Phase 4 brief: start at login and notifications (part of P4c)

Plan: [LEFTOVERS_BUILD_PLAN.md](LEFTOVERS_BUILD_PLAN.md), phase 4. Design: [P4_PLAN.md](P4_PLAN.md), "P4c", and
[EMPLOYEE_IMPLEMENTATION_PLAN.md](EMPLOYEE_IMPLEMENTATION_PLAN.md), A2 and E2a (one supervised Atlas process, run
as a service). Read `Build_Learnings.md` §1 (§1.16 to §1.21 are recent), §2.1 to §2.4, §2.6, §3.4, §3.6 to §3.9
and §4.3 before starting: this brief assumes them.

## What the user gets
- `atlas service install` makes Atlas start when they log in and keeps it running in the background: the cockpit
  (with its background tasks), the scheduler when jobs or the heartbeat are on, and the Telegram bot when it's set
  up. All in **one** Atlas process. It says what it wrote and how to open the cockpit.
- `atlas service status` says, in plain English: installed or not, running or not, since when, the cockpit's
  address, whether Atlas is suspended, and where the log is. It never prints the login token.
- `atlas service uninstall` stops it and removes everything install wrote, and lists what it removed.
- While Atlas runs in the background, short desktop notifications for: a background task that finished (done,
  stopped or failed), a task or job waiting for their OK, the monthly budget warning, and Atlas being suspended.
  Like a phone notification: a title and one short line, no report text, no secret.
- macOS first (a launchd agent), then Linux (a systemd user unit) and Windows (a Task Scheduler entry at logon).

## How it fits today (probed on this Mac, macOS 27.0.1, 2026-12-03)
- Three long-running commands, three processes: `atlas web` (the cockpit; its `TaskRunner` runs background tasks,
  `interfaces/web.py`), `atlas schedule` (`scheduler.run_scheduler`, a blocking APScheduler) and `atlas telegram`
  (`interfaces/telegram.run_telegram`, `Application.run_polling()`, which installs signal handlers and so wants the
  main thread unless given `stop_signals=None`). They share the task database and the suspension record; phase 3
  added cross-process tables (`task_stop_requests`, `task_announced`, `task_end_deliveries`) so this keeps working.
- `run_web` **prints the login URL with the token to stdout** (`Login: http://127.0.0.1:<port>/#token=…`). Under a
  service, stdout goes to a log file, so as it stands the token would be written to disk.
- The bind host comes from `settings.web.host` (default `127.0.0.1`), which config or `--host` can change.
- The web token can come from the environment (`web.token_env`, default `ATLAS_WEB_TOKEN`); keys come from the
  keyring (`secrets.get_secret`), which in a logged-in session is unlocked for a launchd *agent*.
- launchd: per-user agents live in `~/Library/LaunchAgents` (mode `drwx------` here). The user's GUI domain is
  `gui/<uid>` (`launchctl print gui/501` works without root). `launchctl bootout gui/501/<label>` for a label that
  isn't loaded exits 3 ("No such process"); `launchctl print gui/501/<label>` for one that isn't loaded exits 113;
  `launchctl bootstrap gui/501 <missing plist>` exits 5 ("Input/output error"). `plutil` is at `/usr/bin/plutil`.
  A launchd agent gets a minimal `PATH`, so the program must be named by absolute path.
- Notifications: `osascript` (`/usr/bin/osascript`) with the text passed as **arguments**, not inside the script
  (`on run argv … display notification (item 2 of argv) with title (item 1 of argv)`), exits 0 and needs no new
  permission prompt here; text holding quotes, `&` and backslashes is shown literally. Whether it is *seen* depends
  on the user's notification settings for the script host, which Atlas can't read. `terminal-notifier` and
  `notify-send` are not installed on this Mac.
- Suspension: `lifecycle.suspension` (`status`, `is_suspended`, `on_change`, `watch`). Budget:
  `lifecycle.triggers.budget_status(settings)` returns `warn` at `lifecycle.budget_warn_at` of the budget.

## Decisions (the lead; the owner can reopen them at review)
- **One process, built for E2a.** The service runs one new command, `atlas service run`: the cockpit in the main
  thread (with its task runner), the scheduler as a background scheduler in the same process when jobs or the
  heartbeat are on, the Telegram bot on its own thread and event loop (`stop_signals=None`) when Telegram is set
  up, and the notifier. This is E2a's process for today's single install; E2b later runs the same entry per
  employee. Approvals stay per component as today (one approval store is E2a's remaining work, not this phase).
- **If a component dies, the process exits non-zero** with a plain-English line in the log, and the service
  manager restarts it (launchd `KeepAlive` on unsuccessful exit, `ThrottleInterval` 30; systemd
  `Restart=on-failure`, `RestartSec=30`; Task Scheduler restart-on-failure). No half-running Atlas.
- **One Atlas at a time.** `atlas service run` takes an exclusive lock in the state folder (`_filelock`). While it
  holds it, a hand-started `atlas web`, `atlas schedule` or `atlas telegram` refuses with "Atlas is already
  running in the background. See `atlas service status`." (two schedulers would run jobs twice; two bots would
  fight over Telegram updates).
- **A launchd agent, never a daemon:** `~/Library/LaunchAgents/<label>.plist`, label `dev.atlas.agent`, loaded into
  `gui/<uid>` with `launchctl bootstrap`, removed with `launchctl bootout`. Linux: `~/.config/systemd/user/atlas.service`
  with `systemctl --user`. Windows: a Task Scheduler task at the user's logon, run as that user with limited rights.
  Every call to `launchctl`, `systemctl` or `schtasks` goes through one injectable runner, so tests never touch the
  real service manager.
- **Notifications** go through `platform.notify(title, body)`: macOS `osascript` with arguments as above; Linux
  `notify-send` when present, otherwise skipped with one log line; Windows skipped with one log line for now
  (KNOWN_LIMITS). The notifier is a loop in the service process, like phase 3's poller, with its own "notified"
  table so a restart never repeats one. Notifications are only sent by `atlas service run` (not by a hand-started
  `atlas web`); `notifications.desktop = false` in config turns them off.
- **What's notified:** a task reaching done, stopped or failed; a task entering waiting, or a job approval waiting;
  the budget warning (once per month, when `warn` first becomes true); a suspension (once per suspension). Events
  from before the service started are not notified.

## Rules (each needs a failing test first, run against the base commit)
1. **The user only, never root.** `install` refuses to run as root (`os.geteuid() == 0` on POSIX) with a plain
   message, writes only a per-user agent/unit/task, never `/Library/LaunchDaemons`, `/etc/systemd` or a SYSTEM
   task, and the launchd plist has no `UserName`/`GroupName`; the systemd unit is a `--user` unit. Tests: install
   as a faked root refuses and writes nothing; the plist and unit contents; the Windows task XML names the current
   user with `LeastPrivilege`.
2. **Loopback only.** `install` and `service run` refuse when `web.host` isn't a loopback address (`127.0.0.1`,
   `::1`, `localhost`), naming the setting. The plist/unit never passes `--host`. Tests: `web.host = "0.0.0.0"`
   refuses install and run; `"::1"` is allowed.
3. **No secrets in what install writes or the service logs.** The plist/unit/task holds the absolute Python
   (`sys.executable`), `-m atlas service run`, the working folder, log paths and at most `PATH`; never an
   environment variable named in config as a secret source (`*_env`, `ATLAS_WEB_TOKEN`), never a token or key.
   `service run` never prints the login URL with the token; the log goes through the existing log redaction; the
   log file is created `0600` (POSIX). Tests: with `ATLAS_WEB_TOKEN` and a fake key set in the environment, the
   written file holds neither; a run's log holds no token; the guard test of §2.3b (switch off the token
   suppression and the log test fails).
4. **Uninstall removes everything install wrote.** Install records what it wrote (a small JSON manifest in the
   state folder, written last) and uninstall boots out/stops the service, then removes each recorded file and the
   manifest, only those, and reports each. It works when the service isn't loaded (launchctl exit 3 is fine), when
   the file is already gone, and refuses to remove a path outside the expected folders even if the manifest names
   one. Tests: install then uninstall into a temp HOME leaves the agent folder as it was; a tampered manifest
   naming `~/.ssh/x` removes nothing outside; uninstall twice is fine.
5. **Install is safe to repeat.** A second install replaces the agent (bootout, write, bootstrap) rather than
   stacking a second one; the plist is written atomically (temp file in the same folder, then rename) with mode
   `0644` and checked with `plutil -lint` where present. Tests: install twice, one file, the runner saw bootout
   before the second bootstrap.
6. **Status tells the truth in plain English.** Installed/not installed from the file, running/not from the
   service manager (`launchctl print` exit 113 means "not running"), the cockpit address from config, suspended
   or not, the log path. Never the token, never raw `launchctl` output. Tests: each state with a fake runner.
7. **Notifications carry no secret and no outside text.** Each notification is built from Atlas's own words plus,
   at most, a task title: redacted (`redact_secrets`) first, then cut (title line 60, body 120), never a report,
   goal, step output, approval command text or a job's output. The text reaches `osascript` only as arguments.
   Tests: a title holding a secret-shaped token comes out masked; a 10 000-character title is cut; a title with
   `" & do shell script "…` is passed as one argument and the script text is constant; the §2.3b guard (switch off
   the redaction and the test fails).
8. **One notification per event, never a repeat after restart, none for the past.** Tests: a task ends, two notifier
   ticks, one notification; a new notifier on the same store sends none; a task ended before the notifier started,
   none; the budget warning once per month; a suspension once, and again only after a resume and a new suspension.
9. **One Atlas at a time.** With the service lock held, `atlas web`, `atlas schedule` and `atlas telegram` exit
   non-zero with the plain-English message and start nothing. Test: hold the lock, call each command through the
   CLI runner.
10. **A dead component stops the process.** If the scheduler or the Telegram thread raises, `service run` exits
    non-zero within a few seconds with a plain-English log line. Test: a component that raises; the process (a
    subprocess or the run function with fakes) ends non-zero.

## Sections (one commit each, with tests)
1. **`platform.notify` and the notifier:** per-OS notify (macOS argv-only `osascript`, Linux `notify-send`,
   Windows skip), the notified table in the task database, the notifier loop over tasks, job approvals, budget and
   suspension (rules 7, 8), and the `notifications.desktop` setting.
2. **`atlas service run`:** the one-process entry (cockpit, scheduler, Telegram, notifier), the instance lock and
   the refusal in `web`/`schedule`/`telegram`, loopback check, no token on stdout, `0600` log, exit on a dead
   component (rules 2, 3, 9, 10).
3. **`atlas service install|uninstall|status` for macOS:** plist, bootstrap/bootout through the injectable runner,
   manifest, atomic write, status (rules 1 to 6).
4. **Linux and Windows:** systemd user unit (`systemctl --user daemon-reload`, `enable --now`, `disable --now`) and
   Task Scheduler (`schtasks /Create /XML`, `/Delete /F`), same manifest and rules, tested with the fake runner on
   every OS (the generated file is checked as text).
5. **Docs:** the user guide for starting at login and notifications (find where `atlas web` is described; plain
   English), and `docs/KNOWN_LIMITS.md` lines (macOS notification visibility depends on settings; Windows
   notifications not yet; approvals still per component; the external-drive case below).

## Tests that must exist
- For every rule: a failing-first test, run against the base commit and shown failing in the builder's report.
- Security guards shown to fail with the guard switched off (§2.3b): root refusal, loopback check, token kept out
  of the log, notification redaction, uninstall's folder check.
- A whole-path test (§1.13): in a temp HOME with a fake service runner, `install` writes the plist and calls
  bootstrap; `status` says installed and running (faked); `service run` with fakes for the cockpit server and a
  scripted task ends a task and the fake notifier gets exactly one notification; `uninstall` removes every file.
- Cross-platform (§3.4): path handling through `pathlib`; `os.geteuid`/`chmod` checks guarded for Windows; tests for
  each OS's unit file run on every OS. No test depends on wall-clock speed (§3.6): drive notifier ticks directly.
- No test runs the real `launchctl`, `systemctl`, `schtasks`, `osascript` or `notify-send`.

## Not in this phase
- Merging the approval stores (E2a's remaining work), per-employee services and the owner control process (E2b,
  E3b), a launch *daemon* or anything as root, starting without a login.
- The cockpit leaving loopback and phone notifications (phase 5, P5b). Voice and speech-to-text (rest of P4c).
- Notification click actions, sounds, Windows toast notifications.

## Run notes
- **Never install a real service on this Mac (owner's rule).** Every test and demo uses a temp HOME (so the agent
  folder is under it) and a fake service runner. The real `launchctl bootstrap` is never called by a test.
- **Isolation, always (§1.6):** a temp HOME and XDG folders under the clone's `.build/` folder, a null keyring,
  local fakes only. Never a real model API, Telegram bot or token. Never read `~/.config/atlas`,
  `~/.local/state/atlas`, `~/.ssh`, `~/Library/LaunchAgents` or keychains.
- **The external drive:** the owner's Atlas venv may live on an external drive. If `sys.executable` is under
  `/Volumes/`, `install` warns in plain English that Atlas won't start at login while the drive isn't connected.
- **Where to write:** only inside your full clone on the external drive (§1.18). Commit each section there on
  branch `build/p4c-service`. No push, nothing on `main`.
- **Headless runs (§1.17):** input closed, trust flags passed; the lead reads the first lines a minute in.
- **Tests:** `.venv/bin/python -m pytest -q -p no:cacheprovider <files>`; the full suite once at the end. The lead
  runs the full local gate.
- **Self-review before handing over:** reread the brief rule by rule against the diff; list each rule with the
  test that covers it and whether it failed first.
- **Report:** each section's commit, the exact test commands and their summary lines, what couldn't be run and
  why. The lead re-runs everything.
- **Commit messages** describe the change in plain English and name roles, not products or models (§5).
- **Adversarial input (§2.4):** a task title of any length or content can't slow the notifier or break the
  `osascript` call; a manifest that isn't valid JSON or names odd paths is refused, not followed.
- **Time cap:** three hours. **Fallbacks:** if the builder stops, the lead finishes from its commits (a cheaper
  coding agent may help in a throwaway clone); if a reviewer's quota runs out, the other reviewer covers.
