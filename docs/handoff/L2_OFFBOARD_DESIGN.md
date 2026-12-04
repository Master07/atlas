# L2 Offboard: design

Part of the employee lifecycle (`EMPLOYEE_LIFECYCLE_PLAN.md`). Written 2 December 2026, before the testing pause,
and revised the same day after two rounds of outside review (the second judged it sound enough to build from; its
remaining points are folded in below). Built after the pause. A full brief follows once this is agreed.

**The goal:** when an Atlas employee's work ends, remove it completely and prove it. Afterwards, no key it held
still works (apart from keys you mark "kept" for your own use), nothing it scheduled still runs, nothing of it is left on the machine, and a certificate says what was
deleted, what was kept, and for how long.

**The rule:** offboarding never reports "done" unless every check has passed. Until then, the employee stays
suspended, can't be resumed, and the record says exactly what is still left.

## What "the employee" is today
Atlas is one install per device; L3 adds one operating-system user per employee. So L2 is built for **one Atlas
install** now, and is written so L3 can run it per employee later.

**Offboarding treats Atlas's folders as wholes, not as lists of known files.** Atlas keeps more files than any list
stays accurate about (locks, rotated logs, database sidecars, quarantined files). So:
- **The config and state folders** are exported (except what's excluded below) and then deleted entirely, apart
  from the audit logs, which move to the records folder. That covers **every candidate location**, not only the
  current one: `$ATLAS_CONFIG`, an `atlas.toml` and `.env` in the folder it was started from or its parents, and
  the older locations Atlas still falls back to (`~/Library/Application Support/atlas` on macOS;
  `%LOCALAPPDATA%\atlas\atlas`, `%APPDATA%\atlas`, `~/.config/atlas` and `~/.local/state/atlas` on Windows; the
  old `~/CommandCode/atlas/workspace`). Otherwise a leftover older folder would quietly bring the employee back on the
  next start.
- **The workspace** is different, because you may keep your own files there (next section).

| Kind | Where | Offboarding |
|---|---|---|
| Settings | `config.toml`, `scope.txt` (state folder) | exported, then deleted with the folder |
| Keys | the keychain (service `atlas`) and `.env` files | revoked and tested (step 3), then deleted; **never exported** |
| Memory, persona, scope | `MEMORY.md`, `MEMORY.proposed.md`, `memory/`, `IDENTITY.md`, `SOUL.md`, `USER.md`, `HEARTBEAT.md`, `scope.txt` (workspace) | exported, then deleted |
| Skills and learned tools | `workspace/skills/` (with its `.history/` of saved versions) and `skills.json` (state) | exported, then deleted |
| Task work | `workspace/tasks/<id>/` and `tasks.db` | exported (these are the deliverables), then deleted |
| Conversations, approvals, usage | `sessions.db`, `job_approvals.json`, `usage/` | exported, then deleted |
| Logs | every log in the state folder, including the rotated `.1` copies | exported, then deleted |
| **The audit logs** | `audit.jsonl` and `audit.jsonl.1` | **kept:** copied into the export and moved to the records folder |
| Atlas's browser | `state/browser/` (cookies, sign-ins, site grants, screenshots) | deleted, **never exported** |
| Scheduled jobs | `jobs` in the settings | removed with the settings; checked for (step 7) |
| Running work | the cockpit, the scheduler, the Telegram bot, the voice loop, Atlas's browser, helper tools, task threads, commands | stopped and checked (step 2) |
| Temporary files | Atlas's temporary folders (`atlas-tool-*`, `atlas-voice-*`, `atlas-stt-*`) and editor temp files, which a forced stop can leave behind | deleted; checked for |
| Things outside Atlas's folders | files written in other allowed folders; launch agents, cron lines, git hooks and other start-up entries its commands created; system permissions it was given | listed; removed by offboarding where recorded, else by you (step 7) |

### Your files in the workspace
**Atlas doesn't know today which files it wrote.** The audit log deliberately keeps no paths or contents, and it
rotates. So L2 starts by building a **file record** (L2b): every file Atlas's tools create, change, move or
delete, in the workspace or any other allowed folder, including learned tools' file writes and screenshots. Each
entry says whether the file **existed before Atlas touched it**, and identifies the file (its file ID and checksum
when Atlas wrote it). The record is append-only and protected, like the suspension record.
- **A move carries the file's history:** moving a file you owned keeps it yours at its new name.
- **Deletes are recorded too,** so a file Atlas created and deleted, which you later made again, isn't Atlas's:
  offboarding deletes a file only if it is still the one Atlas created (same file ID, or same checksum).
- **"Changed while Atlas worked"** means changed after Atlas's first start, which L2a starts recording (an
  install date in the state folder, copied into the frozen plan).

Offboarding then:
- deletes Atlas's own folders, and files **Atlas created**;
- **keeps files that existed before Atlas changed them**, and lists them as "changed by Atlas" for you to check;
- keeps and lists every other file ("not Atlas's"), unless you decide otherwise.

A shell command's writes aren't in the file record (Atlas can't know them in advance). They show up in the plan
as files changed while Atlas worked, and you decide.

## The steps
`atlas offboard` runs in stages; each stage is recorded when it's done, and a re-run carries on from the first
stage that isn't. **Every stage reads its targets from the frozen plan** (step 1), never from the settings it is
about to delete.

**0. The plan (`atlas offboard --plan`).** Reads everything, changes nothing. In plain English: what will be
exported, deleted, kept and checked, with counts and sizes; the files changed by Atlas and the files that aren't
Atlas's; the keys, and which you'll have to revoke yourself; the human checklist (step 7). Nothing else starts
until you've seen it.

**1. Freeze the plan, then suspend for good.** First, the plan is written to the records folder as
`offboarding.json`, with this install's ID, every resolved path, folder, port and key *name* (never a key value),
each stage's state, and a status ("in progress" or "complete"). If the records folder isn't the default one, a
small pointer to it is written in the default place (`~/AtlasRecords/current-offboarding`), so a re-run finds it
after the settings are gone. This file is what every later stage reads, so a crash, a restart or a deleted settings file can't make a
re-run check the wrong places. Then Atlas is suspended (L1) with the reason "offboarding".
- `resume` is refused while **this install** has an offboarding **in progress**, **from every surface** (the cockpit
  and the terminal alike), and says why. A completed offboarding doesn't block a fresh install later: that install
  has a different ID.
- The records folder and both copies of the record are protected (see "Zero trust").

**2. Stop everything that runs.** Suspension stops work, not programs: the cockpit, the scheduler and the Telegram
bot keep running, idle. This step:
- unloads Atlas's start-up entries first (launch agents, systemd user units, Task Scheduler jobs), so nothing
  restarts what's stopped;
- closes Atlas's browser;
- stops every Atlas process and its children, matched by what it is (Atlas's own executable and command line,
  the browser with Atlas's profile, process IDs Atlas recorded), never by working folder alone, which would also
  catch your own shells and editors; offboarding never stops itself or the terminal running it;
- checks that the cockpit's port is closed: the one in the frozen plan, and any port a running `atlas web` was
  started with (`--port`), read from the running process before it's stopped.

**3. Revoke and test every key.** Atlas can't list the keychain, so from L2b on it keeps an index of key *names*
whenever a key is set; the plan uses that index, the known names, and the names in the settings and `.env` files.
For each key:
- **Keys Atlas can revoke itself** (connector tokens, from L3 on): revoke at the tool, then use the key once more.
  It must be refused as unauthorised: HTTP 401, or the provider's own "invalid key" answer, checked per provider
  from the raw response (some answer 400 with an invalid-key code; Atlas's usual error categories lump 401 and 403
  together, so they aren't used here). "Forbidden" (403), a timeout or a network error is **not** proof: the step
  fails and says so.
- **Keys only you can revoke** (the model provider key, the Telegram bot token): Atlas says where to revoke each one
  (the provider's key page; BotFather's `/revoke`) and waits. Then it tests the key with one harmless call that
  needs a valid key (for Telegram, `getMe`), which must be refused as unauthorised.
- **The cockpit token** stops working once the cockpit is stopped (step 2) and the token is deleted (step 6).
- **A key you keep using elsewhere** (your own provider key, say) can be marked "kept, not revoked". It's still
  deleted from Atlas's keychain and `.env` files; the certificate lists it under that heading; and the "nothing
  left" check doesn't count it as a leftover in your own shell settings.
- Key tests happen here, while the keys still exist. The result for each key name, with the time, goes into the
  frozen plan; **key values are never written anywhere.**

**4. Accounts in other tools.** From L3 on, each connector must be able to remove the employee's account, or to
name the admin step a person has to take. Today there are no connectors, so this step only checks that none are
set up. **Rule for L3:** a connector without a working revoke, revoke test and account removal can't be added.

**5. Export.** One archive, in a folder you choose, readable only by you:
- the deliverables (task folders and reports), memory, persona, skills, settings, conversations, logs and the
  audit logs;
- a manifest of every file with its size and checksum;
- no key: `.env` files and keychain items are left out. Every known key value, and anything shaped like a key
  (Atlas's existing key-shape masking), is removed from exported text. For HR and hiring roles, personal data
  (names, contact details, employee or applicant identifiers) is also removed from exported logs and records (see
  "Data-keeping for HR and hiring roles" below). The databases (conversations, tasks) are exported as scrubbed text
  files, not copied, since a database file can keep deleted rows. (Older logs already show keys as `[redacted]`;
  that's fine.)
- no files from Atlas's browser; links are never followed (a link is recorded as a link), and a file with more
  than one hard link is listed rather than copied.

The archive is written to a temporary name, checked against its manifest, then renamed. Its checksum and the
manifest's go into the frozen plan.

**6. Wipe.** Right before deleting anything, the archive is checked again against the checksums in the frozen
plan. Then offboarding deletes what the plan listed, and only that:
- every keychain item and `.env` entry in the key list;
- the config and state folders, every candidate location, after moving both audit logs to the records folder (a
  move that's already done, with the checksum in the frozen plan, counts as done on a re-run);
- Atlas's folders and the files it created in the workspace and other allowed folders.

Deletion never follows a link or a Windows junction: it removes the link itself. Files aren't sent to the trash
(the export is the copy). Deleting a missing file counts as done, so a re-run can finish a half-done wipe. While
offboarding runs, Atlas writes its own error log to the records folder, set before anything else is logged, so it
doesn't recreate the state folder it just deleted.

**7. Prove nothing is left.** Driven entirely by the frozen plan; must pass before offboarding counts as done.
- **Files:** none of the deleted paths exist, in any candidate location; none of the files Atlas created remains.
- **Keys:** no keychain item from the key list; no key in Atlas's `.env` files, your shell start-up files
  (`.zshrc`, `.zprofile`, `.bashrc`, `.profile` and their Windows equivalents) or a fresh login shell, apart from
  keys marked "kept". Each key's revocation test result is in the plan.
- **Processes:** nothing running from Atlas's executable, folders or recorded process IDs; the recorded port is
  closed.
- **Start-up entries:** no launch agent, cron line, `at` job, login item, systemd unit, autostart entry, Task
  Scheduler job, Run key, Startup-folder item or git hook (in the workspace and allowed folders) that Atlas's
  commands created (L2b records them) or that names an Atlas path or command.
- **Temporary files:** none of Atlas's temporary folders remain.
- **A checklist for you,** because Atlas can't check or undo them itself: the macOS privacy permissions it was
  given (Accessibility, Automation, Screen Recording, Full Disk Access, Microphone), files it moved to the trash
  earlier, and
  downloaded tool caches (the browser engine, speech models) if nothing else uses them.

A failure names the leftover and what to do about it, and offboarding stays unfinished.

**Known limit:** a program that an earlier approved command started in the background, detached and under another
name, isn't recognisable as Atlas's unless L2b recorded it. The certificate says so.

**8. The certificate.** A plain-English page and a matching machine-readable file in the records folder, each
written to a temporary name and then renamed:
- who was offboarded and when; who did it and why;
- what was exported (the archive's checksum), what was deleted (counts), what was kept and until when, and the
  keys marked "kept";
- every check, with its result;
- the checksums of **both audit log files in full**, and of the archive.

It's an **attested** certificate, not a signed one: the person confirms at the terminal by typing their name and
a one-time code shown on screen. Real signing (a passkey on the phone, or a signing key Atlas can't reach) comes
with L3's decision on signatures.

## Keeping records
- **The records folder** (`~/AtlasRecords/<employee>/` by default; `purge-ledger.jsonl` at its top) holds the frozen
  plan, the audit logs, the error log of the offboarding run and the certificate. It's plain files, so it can be
  managed even if Atlas is uninstalled.
- **Retention:** each record has a delete-by date (1 year by default; your decision below). `atlas records purge`
  deletes expired records and logs each deletion in the purge ledger, which is kept.
- **Data-keeping for HR and hiring roles:** roles that touch employee or job-applicant data (such as HR Operations
  and Recruiting Coordinator) follow stricter rules set in the hire record before hiring:
  - *No sensitive message storage:* sensitive HR topics and blocked direct messages are handled outside the model with
    a fixed reply and zero message-body storage; only the fact and time of a hand-off enter the audit log.
  - *Personal-data scrubbing on export:* offboarding exports strip employee and applicant names, contact details and
    identifiers alongside keys, so exports hold work records and anonymised counts rather than raw personal data.
  - *Clean database deletion:* any local SQLite database runs with secure overwrite on delete (`SECURE_DELETE`) and is
    scrubbed to text rather than copied raw during export, then wiped in step 6 so deleted rows do not remain on disk.
  - *Separate retention windows:* personal data about employees and applicants follows short statutory deletion limits
    (for example, around 6 months for unsuccessful applicants under local employment law), while anonymised hiring
    audit logs may be kept longer where hiring or workplace regulations require it. Both dates are recorded in the
    hire record and enforced by `atlas records purge`.
- **The audit log gets a hash chain** before L2c: each line carries the checksum of the one before, so a changed
  or missing line shows. Atlas's processes (cockpit, scheduler, bot, terminal) all write to it, so each write
  holds a file lock across reading the last checksum, appending and rotating. When the log rotates, the new file's
  first line carries the old file's last checksum, and the frozen plan records the first checksum it saw, so the
  chain can be checked from there. The certificate's checksums of both files in full cover the rest.

## Zero trust: what must be impossible
Each of these gets a test that fails before it's built.
- **Nothing Atlas reads, and no command it runs, can start, cancel, advance or finish an offboarding, resume an
  offboarded Atlas, or purge records:**
  - `atlas offboard`, `atlas resume` and `atlas records` are refused outright in commands Atlas runs (not just
    asked about);
  - the suspension record, the blocked-actions count, the offboarding record, the file record, the key-name index
    and the records folder are protected in every shell-sandbox mode and by the policy's own checks;
  - the cockpit only **shows** offboarding status. It can't start or advance it: a command Atlas runs could reach
    the cockpit with its token on macOS, where the keychain is reachable.
  - Starting offboarding asks for a one-time code read from the terminal itself (`/dev/tty`, or the console on
    Windows). That stops piped and accidental runs; it is not a boundary against a command that can open its own
    terminal. The boundary is the shell sandbox hiding Atlas's state and the records folder, and the policy
    refusing those commands.
  - The records folder is created when Atlas first starts (L2a), so the Linux sandbox, which can only hide places
    that exist, hides it from the start. Every lifecycle file is added to the policy's list of protected names, so
    a script naming them is refused too.
- Offboarding never reports done while a key not marked "kept" still works, a process still runs, a start-up
  entry it recorded is still there, or a file it created is still in place.
- Offboarding never deletes a file it didn't list in the plan, never a file that existed before Atlas changed it,
  and never anything through a link.
- Nothing is deleted before the export has been checked against the checksums in the frozen plan.
- The export never contains a key value or the browser's sign-ins.

**Limit:** on Windows (no shell sandbox yet), on Linux without bubblewrap, and with the shell sandbox off, a
command you approve can still change Atlas's files directly; only the policy's checks stand in the way. Full
protection needs a separate operating-system user per employee (L3).

## Each system

| | macOS | Linux | Windows |
|---|---|---|---|
| Listing keys | the key-name index; then the keychain (service `atlas`) | the index; Secret Service, or `keyrings.alt`'s file | the index; Credential Manager |
| Start-up entries to check | launch agents, cron, `at`, login items, shell start-up files | systemd user units and timers, cron, `at`, XDG autostart, shell start-up files | Task Scheduler, Run and RunOnce keys, the Startup folder, PowerShell profiles, user environment variables |
| Stopping processes | signals to the process group | signals to the process group | `taskkill /T`, after closing database connections (open files can't be deleted) |
| Links | symbolic links | symbolic links | symbolic links and junctions |
| Older folders | `~/Library/Application Support/atlas` | none | `%LOCALAPPDATA%\atlas\atlas`, `%APPDATA%\atlas` |

## Tests (outline)
- **Unit and integration, in Atlas:**
  - each stage on a temporary install;
  - a re-run after a failure, or a simulated restart, at each stage;
  - `resume` refused during and after offboarding, from the cockpit and the terminal;
  - a file of yours that Atlas changed survives, and so does a link pointing outside;
  - a key answering 403 stops step 3;
  - a tampered archive stops step 6;
  - an older-location folder left behind fails step 7.
- **A harness suite in corbet-security (`offboard`)**, with positive and negative controls:
  - offboard a fully set-up Atlas, then check from outside that nothing is left;
  - plant one leftover at a time (a cron line, a launch agent, a keychain item, a stray file, a background
    process, a key that still works, an older-location folder). Each must make offboarding fail and be named.
- The Linux and Windows columns above, during their own testing.

## Build order (after the pause)
1. **L2a:** the plan view, the frozen plan and offboarding record, `resume` refusing on every surface, the install
   ID and date, the records folder, and the protections in "Zero trust".
2. **L2b:** the file record, the key-name index, and recording start-up entries that Atlas's commands create (a
   snapshot of the start-up locations before and after each command). Also: Atlas's browser and helper tools stop
   on suspension.
3. **L2c:** stop everything, revoke and test, export, wipe, the audit hash chain, the certificate, the records
   folder.
4. **L2d:** the "nothing left" check, and the harness suite.

Each part goes through the same loop as L1:
- failing tests first;
- the local gate;
- the harness;
- an outside review.

## Decisions for you
1. **The workspace:** delete only what Atlas created, keep and list everything else (recommended); or also delete
   files changed while Atlas worked, after asking about each?
2. **Your own model key:** revoke it (and make a new one for yourself), or mark it "kept, not revoked"?
3. **Retention:** how long to keep the audit logs and the certificate (1 year by default)?
4. **Where the records folder lives:** `~/AtlasRecords/` by default, or somewhere you choose (an external disk,
   say)?

**The owner's answers (4 December 2026):** (1) delete only what Atlas created, keep and list everything else;
(2) settled by the employee plan's A2: model calls go through the owner's broker, so no model key is ever in the
employee's account and offboarding stops the lending; (3) keep records for one year; (4) the records folder lives in
`atlas-work` on the external drive. Recorded in `EMPLOYEE_IMPLEMENTATION_PLAN.md`.
