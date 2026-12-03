# Atlas in the background (`atlas service …`)

## What it's for

One Atlas process that starts when the user logs in and keeps running:
the cockpit (with its background tasks), the scheduler when jobs or the
heartbeat are on, the Telegram bot when it's set up, and desktop
notifications. `atlas service install` writes the per-user login entry,
`status` says in plain English whether it's installed and running, and
`uninstall` stops it and removes everything install wrote.

## The pieces (one job each)

| File | Its one job |
|---|---|
| [__init__.py](__init__.py) | The package's stated interface: what it offers, nothing else |
| [run.py](run.py) | The one background process (`service run`) and its parts ending together |
| [manage.py](manage.py) | The three commands, choosing the system |
| [macos.py](macos.py) | The macOS launchd agent file and manager calls |
| [linux.py](linux.py) | The Linux systemd user unit and manager calls |
| [windows.py](windows.py) | The Windows logon task file and manager calls |
| [common.py](common.py) | What the systems share: names, checks, the lock, file writing, the record, the runner |

`common.py` (321 lines) is just over 300 on purpose: the record of what
install wrote, and the check that uninstall follows it exactly, stay in
one auditable place. `run.py` (304) is just over for the same kind of
reason: how every part of the one process ends, and how the process
stops with it, stays in one place. Everything else is well under.

## Rules it keeps

- **The user only, never root.** Install and the background process
  refuse to run as root; the login entry is per-user on every system
  (a launchd agent, a `--user` unit, a task with limited rights).
- **Loopback only.** Install and the process refuse when the cockpit
  address is not on this computer (`127.0.0.1`, `::1`, `localhost`).
- **No secrets in files or the log.** Login files hold the program, the
  work folder, log paths and at most a search path — never a token, a
  key, or the name that supplies one. The background log never prints
  the login link, goes through secret redaction, and is owner-only
  where the system has file modes.
- **Uninstall removes only what install wrote.** Install records its
  files; uninstall checks that record before stopping anything, removes
  only those exact files, and never follows a link — not the file, not
  its folder.
- **One Atlas at a time.** The background process holds a lock for its
  whole run, hand-started cockpit/scheduler/bot commands hold the same
  lock, and whoever holds it is the one Atlas; a second one refuses
  instead of doubling jobs and bots. While it holds the lock, the
  holder records its role (`service` or `hand`) beside it. A repeat
  install may replace the managed service — only when that record
  says `service` and the service manager says it is running — and
  refuses while a hand-started Atlas holds the lock.

Every outside effect has one injected seam, so tests touch nothing real:
the service-manager runner, the program finder, the clock, who is
installing (ids and user name), the process's parts, and how a
notification is handed to the system.

## How to run its tests

From the clone, with the usual isolation (a temp home and the null
keyring, so no real service manager or notification program ever runs):

```
HOME=$PWD/.build/home TMPDIR=$PWD/.build/tmp \
PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring \
.venv/bin/python -m pytest -q -p no:cacheprovider \
  tests/test_p4c_notify.py tests/test_p4c_service_run.py \
  tests/test_p4c_service_macos.py tests/test_p4c_service_platforms.py \
  tests/test_p4c_docs.py
```

Tests are named after the behaviour they check; the ones guarding a
security rule say `# security guard` above them.

## Known limits

- Windows desktop notifications aren't there yet (one log line says a
  notification was skipped); macOS shows a notification only as the
  user's own notification settings allow, which Atlas can't read.
- A bot's own polling can't be asked to stop from outside; the process
  gives its parts a short while to finish when it stops, and the bot's
  thread is a daemon so the process still exits.
- Running as the Windows system account isn't detected the POSIX way
  (there is no effective user id there), so the never-root refusal is a
  POSIX refusal; the Windows entry still runs only as its user.
- If Atlas lives on an external drive, install warns that it won't
  start at login while the drive isn't connected.
- Approvals are still per component (the cockpit, the scheduler and
  the bot each keep their own), until a later phase merges them.

## Where it's used

The command line (`atlas service install|uninstall|status|run`, plus
the one-Atlas lock in the hand-started cockpit, scheduler and bot
commands), and by the service managers themselves, which start
`python -m atlas service run` at login. Desktop notifications come from
the notifier that runs only inside this process.
