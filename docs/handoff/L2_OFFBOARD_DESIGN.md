# L2 Offboard: design

Part of the employee lifecycle (`EMPLOYEE_LIFECYCLE_PLAN.md`). Written 2 December 2026, before the testing pause,
revised the same day after two rounds of outside review (the second judged it sound enough to build from; its
remaining points are folded in below), and updated on 4 December 2026 in E0 for the A1/A2 employee architecture
(`EMPLOYEE_ARCHITECTURE.md`) and the owner's 4 December 2026 decisions. Built in E1 after the pause.

> **Changed in E0 (4 December 2026):** updated for the A1/A2 employee layout and the owner's answers while keeping
> today's single-install path intact:
> - default records folder moved to `/Volumes/External_SSD/atlas-work/records/<employee>/<employee_id>/` (kept for one
>   year, namespaced by immutable `employee_id` and refusing overwrite so rehiring a slug never clobbers earlier retained
>   records), owned by the owner's account with zero employee access, **strictly requiring macOS ownership enforcement
>   enabled on that volume** (`noowners` absent, pinned volume UUID; failing closed if disabled or unmounted);
> - employee offboarding runs only from the owner's control process (`atlas emp <name> offboard`), never from the
>   employee's account;
> - step 2 stops and unloads the employee's launch daemon (`/Library/LaunchDaemons/dev.atlas.emp.<name>.plist`), closes
>   its local socket, **and invokes `broker_hook.quiesce_and_seal` (closes broker admission and bumps `lifecycle_gen`
>   under the short state lock without waiting on blocked provider reads, cancels and drains any in-flight broker model or
>   connector calls, settles final usage, and seals the employee's usage writer)** so late replies cannot recreate wiped
>   folders;
> - step 3 tells the owner's key broker (`broker_hook.revoke_all_leases`) to stop connector execution and revoke every
>   installation-token lease (tokens are minted and held strictly inside `<owner>`'s broker and persisted AES-256-GCM
>   encrypted in `/Library/Atlas/control/broker-leases.enc` via `broker-lease-kek` until revoked) with a mandatory HTTP
>   401 test (waiting for expiry is never a pass); there is no model key or GitHub token in the employee's account to
>   revoke;
> - steps 4–6 prepare administrator commands to stage `_atlas_<name>`'s `work/` and `home/` (covering `0700` folders
>   and `0600` `fs_write` files) for export, remove the root-parented `/Library/Atlas/employees/<name>/` and
>   `/Library/Atlas/run/<name>/` trees after owner cleanup, and delete `_atlas_<name>` and its groups — then verify
>   everything is gone;
> - step 8 signs an employee's offboarding certificate with the owner's A1 Ed25519 key (terminal attestation stays
>   for single-install Atlas before E3b) and permanently retires the employee's immutable `employee_id` in both the
>   records folder and `/Library/Atlas/control/offboarded-ids.jsonl`;
> - suspension checks and offboarding records for employees fail closed ("missing or damaged means stopped / resume
>   refused");
> - E1 builds four hooks (`service_hook`, `broker_hook`, `signing_hook`, `account_hook`) that E2b/E3b/E3c plug in.

**The goal:** when an Atlas employee's work ends, remove it completely and prove it. Afterwards, no key it held
still works (apart from keys you mark "kept" for your own use), nothing it scheduled still runs, nothing of it is left on the machine, and a certificate says what was
deleted, what was kept, and for how long.

**The rule:** offboarding never reports "done" unless every check has passed. Until then, the employee stays
suspended, can't be resumed, and the record says exactly what is still left.

## Two paths: single-install Atlas and managed employees (A1/A2)
Today's Atlas is one install per device (`atlas offboard`); A1/A2 add one operating-system user (`_atlas_<name>`) and
one headless launch daemon per employee, controlled by the owner's control process (`atlas emp <name> offboard`). E1
builds offboarding so **today's single-install path works right away** and **managed-employee offboarding plugs in**
via four narrow hooks (`service_hook`, `broker_hook`, `signing_hook`, `account_hook`) as E2b, E3b and E3c land.

**For a managed employee, offboarding runs only from the owner's control process in the owner's account — never from
the employee's account.** The employee's account has no access to the records folder, the signing key, the key broker
or the employee registry.

**Offboarding treats Atlas's folders as wholes, not as lists of known files.** Atlas keeps more files than any list
stays accurate about (locks, rotated logs, database sidecars, quarantined files). So:
- **Single-install mode:** the config and state folders are exported (except what's excluded below) and then deleted
  entirely, apart from the audit logs, which move to the records folder. That covers **every candidate location**,
  not only the current one: `$ATLAS_CONFIG`, an `atlas.toml` and `.env` in the folder it was started from or its
  parents, and the older locations Atlas still falls back to (`~/Library/Application Support/atlas` on macOS;
  `%LOCALAPPDATA%\atlas\atlas`, `%APPDATA%\atlas`, `~/.config/atlas` and `~/.local/state/atlas` on Windows; the
  old `~/CommandCode/atlas/workspace`). Otherwise a leftover older folder would quietly bring the employee back on the
  next start.
- **Managed-employee mode (A1/A2):** `/Library/Atlas/employees/<name>/` is created exclusively by Atlas when
  provisioning that employee. Offboarding exports and deletes the owner-owned folders
  (`/Library/Atlas/employees/<name>/control/`, moving its audit logs to the records folder, plus sibling folders
  `logs/` and `tripwire/`, and the employee's owner-only approval ledger `/Library/Atlas/control/approvals/<name>-ledger.jsonl`),
  deletes the owner-owned clean git mirrors (`/Library/Atlas/control/git-mirrors/<name>/`) and owner-account suspension
  copy (`/Library/Atlas/control/suspensions/<employee_id>.json`, moving any separate-volume
  `records/suspensions/<employee_id>.json` into the employee's retained records folder), exports and deletes the
  employee-owned working folders (`/Library/Atlas/employees/<name>/work/` and `home/`, staged for export by an
  administrator so `0700` folders and `0600` files are never missed), removes `/Library/Atlas/run/<name>/`, records the
  retired `employee_id` in `/Library/Atlas/control/offboarded-ids.jsonl`, and removes the employee from
  `/Library/Atlas/control/registry.json`. Any external allowed folder outside `/Library/Atlas/employees/<name>/` still
  follows the file record below, and step 0 (`--plan`) lists any unexpected files inside `work/` or `home/` before the
  administrator deletes them.
- **The workspace** is different in single-install mode, because you may keep your own files there (next section).

| Kind | Where | Offboarding |
|---|---|---|
| Settings & control records | Single-install: `config.toml`, `scope.txt` (state). Employee (A1): `control/` (`hire.json`, `decisions.jsonl`, `config.toml`, `role-pack/`, `private-docs/`, `suspension.json`, `lifecycle-blocked.json`, `task-starts.db`), and sibling `tripwire/` (`events.jsonl`) | exported (clear `UF_APPEND` on `tripwire/events.jsonl` as owner), owner empties files and administrator removes the root-parented directories |
| Keys | Single-install: keychain (service `atlas`) and `.env` files. Employee (A2): **no model key, GitHub installation token or long-lived secret lives in the employee account**; short-lived installation tokens stay strictly inside `<owner>`'s key broker (`broker-leases.enc` encrypted via `broker-lease-kek` until verified revoked) | Single-install: revoked and tested (step 3), then deleted; **never exported**. Employee: `broker_hook.quiesce_and_seal` closes admission under its short state lock (without blocking on provider reads), cancels and drains in-flight model/connector calls, settles usage, and seals `offboarding_sealed`, then `broker_hook.revoke_all_leases` revokes every lease (including crash-recovered leases) with a mandatory 401 test (steps 2–3); **never exported** |
| Owner-owned clean git mirrors (A2) | `/Library/Atlas/control/git-mirrors/<name>/` (owned by `<owner>`, `0700`, zero employee access) | deleted by `<owner>` (step 6; deliverables come from `work/tasks/`, no secrets stored) |
| Memory, persona, scope | `MEMORY.md`, `MEMORY.proposed.md`, `memory/`, `IDENTITY.md`, `SOUL.md`, `USER.md`, `HEARTBEAT.md`, `scope.txt` (workspace in single-install; owner-owned `control/persona/` for employees) | exported, then deleted |
| Skills and learned tools | `workspace/skills/` (with its `.history/` of saved versions) and `skills.json` (state; owner-owned `control/persona/` for employees) | exported, then deleted |
| Task work & employee home | `workspace/tasks/<id>/` (`work/tasks/<id>/` and sibling `home/` for employees) and `tasks.db` | exported (via administrator-assisted staging for employees so `0700` dirs and `0600` `fs_write` files are included in the archive checksum), then deleted |
| Conversations, approvals, usage | `sessions.db`, `job_approvals.json` / unified `approvals.db`, owner-only approval ledger (`/Library/Atlas/control/approvals/<name>-ledger.jsonl`), `usage/` (owner-owned `control/usage/` + `usage-state.json` for employees) | exported (DBs scrubbed to text; usage writer sealed before export), then deleted |
| Logs | every log in the state folder, or sibling `logs/service.log` and `work/` logs for employees, including rotated `.1` copies | exported, then deleted |
| **The audit logs** | `audit.jsonl` and `audit.jsonl.1` (owner-owned `control/` for employees) | **kept:** copied into the export and moved to `/Volumes/External_SSD/atlas-work/records/<employee>/<employee_id>/` |
| Atlas's browser | `state/browser/` (cookies, sign-ins, site grants, screenshots) | deleted, **never exported** |
| Scheduled jobs | `jobs` in the settings | removed with the settings; checked for (step 7) |
| Running work & services | Single-install: `atlas service` agent, cockpit, scheduler, Telegram bot, voice loop, browser, helper tools, task threads, commands. Employee (A2): launch daemon `/Library/LaunchDaemons/dev.atlas.emp.<name>.plist`, `emp-worker`, local socket `/Library/Atlas/run/<name>/control.sock`, commands | stopped, unloaded and checked (step 2) |
| Employee OS account & group (A1) | macOS user `_atlas_<name>` and shared group `_atlas_ctl_<name>` | deleted by an administrator from commands Atlas prepares, and verified gone (steps 4 and 7) |
| Temporary files | Atlas's temporary folders (`atlas-tool-*`, `atlas-voice-*`, `atlas-stt-*`), `work/tmp/`, `work/scratch/` and editor temp files | deleted; checked for |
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
- deletes Atlas's own folders (including `/Library/Atlas/employees/<name>/`, which Atlas creates exclusively for a
  managed employee — listing any unexpected files inside `work/` or `home/` in step 0 before an administrator deletes
  them), and files **Atlas created** in any shared workspace or external allowed folder;
- **keeps files that existed before Atlas changed them**, and lists them as "changed by Atlas" for you to check;
- keeps and lists every other file ("not Atlas's"), unless you decide otherwise.

A shell command's writes aren't in the file record (Atlas can't know them in advance). They show up in the plan
as files changed while Atlas worked, and you decide.

## The steps
`atlas offboard` (single-install) or `atlas emp <name> offboard` (managed employee, run only from the owner's control
process in the owner's account) runs in stages; each stage is recorded when it's done, and a re-run carries on from
the first stage that isn't. **Every stage reads its targets from the frozen plan** (step 1), never from the settings
it is about to delete.

**0. The plan (`atlas offboard --plan` / `atlas emp <name> offboard --plan`).** Reads everything, changes nothing.
First verifies the records volume prerequisite (mounted, matches the pinned UUID in `records-volume.json`, macOS
ownership enforcement enabled with `noowners` absent, and effective `_atlas_<name>` denial); refuses to proceed if
that check fails. In plain English: what will be exported, deleted, kept and checked, with counts and sizes; any
unexpected files inside `work/` or `home/`, the files changed by Atlas and the files that aren't Atlas's; the keys and
active broker leases, and which long-lived secrets you'll rotate yourself; for a managed employee, the administrator
commands for unloading its launch daemon, staging `work/` and `home/` for export, removing the root-parented
`/Library/Atlas/employees/<name>/` and `/Library/Atlas/run/<name>/` directories, and deleting `_atlas_<name>` and its
groups; and the human checklist (step 7). Nothing else starts until you've seen it.

**1. Freeze the plan, then suspend for good.** First, Atlas re-checks the records volume prerequisite (ownership
enabled, pinned UUID). Then the plan is written to the owner-owned records folder, namespaced by immutable ID
(`/Volumes/External_SSD/atlas-work/records/<employee>/<employee_id>/offboarding.json` by default for managed employees,
or `/Volumes/External_SSD/atlas-work/records/<install_id>/offboarding.json` for single-install) with this install ID or
immutable `employee_id` (distinct from the reusable slug `employee`), every resolved path, folder, port or socket,
broker lease ID and key *name* (never a key value), each stage's state, and a status ("in progress" or "complete").
**Refuse overwrite:** starting a new offboarding refuses if the target directory or `offboarding.json` already exists
for a different `employee_id` or a completed offboarding (a re-run only resumes an `"in progress"` plan whose
`employee_id` matches). In managed-employee mode, `<owner>` also marks `offboarding_started: true` for this
`employee_id` in `/Library/Atlas/control/registry.json` on internal APFS. If the records folder isn't the default one,
a small per-ID pointer to it is written in the default place
(`/Volumes/External_SSD/atlas-work/records/current-offboarding-<employee_id>`), so a re-run finds it after the settings
are gone without clobbering another employee's pointer. This file is what every later stage reads, so a crash, a restart
or a deleted settings file can't make a re-run check the wrong places. Then Atlas is suspended (L1) with the reason
"offboarding" (in employee mode, the owner's control process writes a signed `suspension.json` and sends `suspend` over
the local socket).
- **Missing or damaged means stopped / refused (A1):** for a managed employee, a missing, unreadable or unsigned
  `suspension.json` always counts as suspended — removing the file during wipe or by fault can never bring an employee
  back as running. Likewise, if `registry.json` marks `offboarding_started: true` or `offboarded-ids.jsonl` contains
  `employee_id`, `resume` stays unconditionally refused on every surface regardless of whether `/Volumes/External_SSD`
  is mounted; and if `offboarding.json` is unreadable or damaged, or missing after `registry.json` or the pointer marks
  offboarding started, or the records volume fails its ownership/UUID check, offboarding refuses to report done and
  `resume` stays **refused** on every surface.
- `resume` is refused while **this install or `employee_id`** has an offboarding **in progress** or **complete**, **from
  every surface** (the owner's control process, the cockpit, the phone link, the local socket and the terminal alike),
  and says why. Both `resume` and `hire` consult completed signed `offboard` certificates in the records folder
  (`records/*/<employee_id>/`) and `/Library/Atlas/control/offboarded-ids.jsonl`: an offboarded `employee_id` can never
  be resumed or reused. A newly hired employee later (even using the same slug, such as `"juno"`) receives a fresh
  `employee_id` and its own untouched records directory (`records/<employee>/<new_employee_id>/`), preserving every prior
  hire's retained records for the full 1-year retention period.
- The records folder and both copies of the record are owned by the owner's account (`0700`/`0600`) on an
  ownership-enforcing volume and protected (see "Zero trust").

**2. Stop everything that runs — and drain the broker.** Suspension stops work, not programs. This step:
- **Managed employee (A2, via `service_hook` and `broker_hook`):**
  1. Invokes `broker_hook.quiesce_and_seal(employee_id, frozen_plan)` (idempotent): acquires **only the broker's short
     `state_lock`** (never `call_serial_lock`), atomically closes broker admission for this `employee_id`, bumps
     `lifecycle_gen`, snapshots all in-flight cancellation handles, closes open provider HTTP connections and aborts
     any in-flight `git push` / connector subprocess, drains in-flight calls and settles final or conservative
     interrupted usage before step 5's export, and sets `offboarding_sealed = True` so no late callback can recreate
     `control/usage/` after step 6's wipe (if `quiesce_and_seal` fails, L2 stops before revocation or export);
  2. Sends `suspend` over the local socket and closes `/Library/Atlas/run/<name>/control.sock`;
  3. Stops and unloads the employee's launch daemon (`/Library/LaunchDaemons/dev.atlas.emp.<name>.plist`, via
     administrator-run `sudo launchctl bootout system/dev.atlas.emp.<name>` and `sudo rm`), and verifies zero processes
     remain under `_atlas_<name>`'s UID and zero in-flight broker calls remain;
- **Single-install:** unloads Atlas's per-user start-up entries first (launch agents, systemd user units, Task
  Scheduler jobs), closes Atlas's browser, stops every Atlas process and its children matched by what it is (Atlas's
  own executable and command line, the browser with Atlas's profile, process IDs Atlas recorded — never by working
  folder alone, and never stopping offboarding itself or the terminal running it), and checks that the cockpit's port
  is closed (the one in the frozen plan, and any port a running `atlas web` was started with via `--port`).

**3. Revoke and test every key.**
- **Managed employee (A2, via `broker_hook`):**
  1. Confirm broker admission is closed, connector execution is disabled, zero in-flight model or connector calls remain
     and the usage writer is sealed (completed in step 2 — `Build_Learnings.md` §2.7).
  2. **Revoke every active installation-token lease — including after a broker crash/restart:** load all unrevoked
     leases from `broker-leases.jsonl` and decrypt their live token values from `/Library/Atlas/control/broker-leases.enc`
     using `broker-lease-kek` (`service="atlas-broker"` in `<owner>`'s login keychain; installation tokens stay strictly
     inside `<owner>` and never enter `_atlas_<name>`). Call `DELETE /installation/token` on each, then immediately run
     the **mandatory HTTP 401 test** (`GET /installation/repositories` with that token) and require raw HTTP status
     **401** (403, a timeout or a network error is **not** proof and fails the step; **waiting until `expires_at` is
     never a pass**). Delete each encrypted lease entry from `broker-leases.enc` only after `verified_401: true` is
     durably persisted in `broker-leases.jsonl`. If an unrevoked lease is missing from `broker-leases.enc`, fails
     AES-GCM decryption/authentication, or `broker-lease-kek` is unavailable, step 3 fails closed and names that lease.
  3. **No model key or GitHub token to revoke in the employee's account:** model calls and GitHub pushes both execute
     inside `<owner>`'s broker (A2), so neither the model provider key nor any GitHub installation token ever entered
     `_atlas_<name>`. Closing broker admission cuts off access at once.
  4. **Long-lived connector secrets** (such as a GitHub App's private key) remain in the owner's broker; where a
     vendor offers no self-revoke API, offboarding lists the manual owner step to rotate the key or uninstall the App
     from the repository.
- **Single-install:** Atlas can't list the keychain, so from L2b on it keeps an index of key *names* whenever a key is
  set; the plan uses that index, the known names, and the names in the settings and `.env` files. For each key:
  - **Keys Atlas can revoke itself** (connector tokens): revoke at the tool, then use the key once more and require
    HTTP 401 (or the provider's own "invalid key" answer from the raw response, never 403/timeout/network error).
  - **Keys only you can revoke** (the model provider key, the Telegram bot token): Atlas says where to revoke each
    one (the provider's key page; BotFather's `/revoke`) and waits, then tests the key with one harmless call (for
    Telegram, `getMe`), which must be refused as unauthorised.
  - **The cockpit token** stops working once the cockpit is stopped (step 2) and the token is deleted (step 6).
  - **A key you keep using elsewhere** (your own provider key, say) can be marked "kept, not revoked". It's still
    deleted from Atlas's keychain and `.env` files; the certificate lists it under that heading; and the "nothing
    left" check doesn't count it as a leftover in your own shell settings.
- Key tests happen here, while the keys still exist. The result for each key name or broker lease ID, with the time,
  goes into the frozen plan; **key values are never written anywhere.**

**4. Accounts in other tools — and administrator-prepared employee commands.**
- **External tool accounts:** each connector must be able to remove the employee's account, or name the administrator
  step a person must take. Today (single-install) there are no connectors, so this step only checks that none are set
  up. **Rule for L3/E4:** a connector without a working revoke, revoke test and account removal can't be added.
- **Employee operating-system account, export staging and directory removal (A1, via `account_hook`):** Atlas never
  runs as root. Instead, it prepares exact administrator commands for a person with administrator rights to run at
  three points:
  - **in step 2:** unload and remove `/Library/LaunchDaemons/dev.atlas.emp.<name>.plist`
    (`sudo launchctl bootout system/dev.atlas.emp.<name>` and `sudo rm /Library/LaunchDaemons/dev.atlas.emp.<name>.plist`);
  - **before step 5's export (once step 2 verifies zero `_atlas_<name>` processes remain):** copy `_atlas_<name>`'s
    `work/` and `home/` trees — **without following symlinks**, recording link metadata and hard-link counts — into an
    `<owner>`-owned `0700` staging directory so `<owner>` can export everything cleanly, including `0700` directories
    (`home/`, `work/tmp/`), `0600` files created by `fs_write` (`tempfile.mkstemp`), and any file a command made
    unreadable to the shared group;
  - **in step 6's wipe (after step 5's archive checksum is verified and `<owner>` has moved the audit logs and emptied
    owner-owned contents):** remove `/Library/Atlas/employees/<name>/` (including `control/`, `logs/`, `tripwire/`,
    `work/` and `home/`) and `/Library/Atlas/run/<name>/` (whose parents `/Library/Atlas/employees/` and
    `/Library/Atlas/run/` are `root:wheel 0755`, so `<owner>` cannot `rmdir` them without administrator rights), then
    delete the macOS user `_atlas_<name>` (`sudo dscl . -delete /Users/_atlas_<name>`), the shared group
    `_atlas_ctl_<name>` (`sudo dscl . -delete /Groups/_atlas_ctl_<name>`) and its primary group `_atlas_<name>`
    (`sudo dscl . -delete /Groups/_atlas_<name>`).
  Atlas then **checks** that the user, both groups, the employee's folders, the staging directory and the plist are
  genuinely gone before offboarding can complete.

**5. Export.** One archive, in a folder you choose, readable only by you:
- the deliverables (task folders and reports), `home/` (from step 4's administrator-assisted staging copy, included in
  the manifest and checksum), memory, persona, skills, settings, conversations, owner-only approval ledger, usage,
  logs (`logs/service.log` and any `work/` logs) and the audit logs;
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
manifest's go into the frozen plan, and any temporary staging copy from step 4 is deleted immediately after the
archive verifies.

**6. Wipe.** Right before deleting anything, the archive is checked again against the checksums in the frozen
plan. Then offboarding deletes what the plan listed, and only that:
- single-install: every keychain item and `.env` entry in the key list, the config and state folders in every
  candidate location (after moving both audit logs to the records folder), and Atlas's folders and created files in
  the workspace and other allowed folders;
- managed employee: `<owner>` clears `UF_APPEND` on `tripwire/events.jsonl`, moves both audit logs from `control/`
  to `/Volumes/External_SSD/atlas-work/records/<employee>/<employee_id>/`, deletes the owner-owned files inside
  `control/`, `logs/`, `tripwire/` and `/Library/Atlas/run/<name>/` plus
  `/Library/Atlas/control/approvals/<name>-ledger.jsonl`, `/Library/Atlas/control/git-mirrors/<name>/` and
  `/Library/Atlas/control/suspensions/<employee_id>.json` (moving any `records/suspensions/<employee_id>.json` into
  `records/<employee>/<employee_id>/`), appends `employee_id` to `/Library/Atlas/control/offboarded-ids.jsonl`, and removes the employee entry from
  `/Library/Atlas/control/registry.json`. The administrator-prepared commands from step 4 then remove
  `/Library/Atlas/employees/<name>/` (including the emptied `control/`, `logs/`, `tripwire/` and `_atlas_<name>`-owned
  `work/` and `home/`) and `/Library/Atlas/run/<name>/`, and delete the OS account and groups. (A move that's already
  done, with the checksum in the frozen plan, counts as done on a re-run.)

Deletion never follows a link or a Windows junction: it removes the link itself. Files aren't sent to the trash
(the export is the copy). Deleting a missing file counts as done, so a re-run can finish a half-done wipe. While
offboarding runs, Atlas writes its own error log to the records folder, set before anything else is logged, so it
doesn't recreate the state folder it just deleted.

**7. Prove nothing is left.** Driven entirely by the frozen plan; must pass before offboarding counts as done.
- **Records volume prerequisite:** the records volume still matches the pinned UUID and has ownership enforcement
  enabled (`noowners` absent).
- **Files:** none of the deleted paths exist, in any candidate location (or under `/Library/Atlas/employees/<name>/`,
  `/Library/Atlas/run/<name>/`, `/Library/Atlas/control/approvals/<name>-ledger.jsonl`,
  `/Library/Atlas/control/git-mirrors/<name>/`, `/Library/Atlas/control/suspensions/<employee_id>.json`, or the export staging folder); none of the files Atlas created remains;
  `control/usage/` did not reappear from any late callback.
- **Keys & broker:** for a managed employee, the broker confirms the `employee_id` is marked offboarded, admission is
  closed, zero in-flight model or connector calls remain, the usage writer is sealed, zero unrevoked entries remain in
  `/Library/Atlas/control/broker-leases.enc` and `broker-leases.jsonl`, every installation token's raw HTTP 401 test
  result is recorded in the plan (never passed merely by waiting for expiry), and no key or token existed in the
  employee account. For single-install: no keychain item from the key list; no key in Atlas's `.env` files, your shell
  start-up files (`.zshrc`, `.zprofile`, `.bashrc`, `.profile` and their Windows equivalents) or a fresh login shell,
  apart from keys marked "kept", and each key's revocation test result is in the plan.
- **Processes & services:** nothing running from Atlas's executable, folders, recorded process IDs or (for a managed
  employee) `_atlas_<name>`'s UID; the launch daemon `/Library/LaunchDaemons/dev.atlas.emp.<name>.plist` is unloaded
  and removed (single-install: the recorded cockpit port is closed).
- **Employee OS account, groups & tombstones (A1):** for a managed employee, `_atlas_<name>`, `_atlas_ctl_<name>` and
  the primary group `_atlas_<name>` are verified absent (`id` / `dscl`), the employee is absent from `registry.json`,
  and `employee_id` is recorded in `/Library/Atlas/control/offboarded-ids.jsonl`.
- **Start-up entries:** no launch daemon, launch agent, cron line, `at` job, login item, systemd unit, autostart
  entry, Task Scheduler job, Run key, Startup-folder item or git hook (in the workspace and allowed folders) that
  Atlas's commands created (L2b records them) or that names an Atlas path or command.
- **Temporary files:** none of Atlas's temporary folders remain.
- **A checklist for you,** because Atlas can't check or undo them itself: the macOS privacy permissions it was
  given (Accessibility, Automation, Screen Recording, Full Disk Access, Microphone), files it moved to the trash
  earlier, long-lived vendor keys/Apps to rotate or uninstall (for example a GitHub App installation), and downloaded
  tool caches (the browser engine, speech models) if nothing else uses them.

A failure names the leftover and what to do about it, and offboarding stays unfinished.

**Known limit:** a program that an earlier approved command started in the background, detached and under another
name, isn't recognisable as Atlas's unless L2b recorded it. The certificate says so.

**8. The certificate.** A plain-English page and a matching machine-readable file in the records folder, each
written to a temporary name and then renamed:
- who was offboarded (`employee` slug and immutable `employee_id`, or install ID) and when; who did it and why;
- what was exported (the archive's checksum), what was deleted (counts), what was kept and until when, and (for
  single-install) any keys marked "kept";
- every check, with its result (including broker drain, 401 revocation checks, launch daemon removal and OS account
  removal);
- the checksums of **both audit log files in full**, and of the archive.

- **Managed employee (A1, via `signing_hook` from E3b onwards):** the machine-readable certificate is an **owner-signed
  Ed25519 decision envelope** of `kind = "offboard"` (`EMPLOYEE_ARCHITECTURE.md` Section 3), carrying the retired
  `employee_id`, signed with the owner's key in the owner's login keychain (`atlas-signing`) and verifiable against
  `/Library/Atlas/trust/owner-keys.json`. Both `resume` and `hire` check completed certificates here (alongside
  `offboarded-ids.jsonl`) so the retired `employee_id` can never be resumed or reused.
- **Single-install (E1, before E3b):** keeps the **attested** certificate — the person confirms at the terminal by
  typing their name and a one-time code shown on screen — until E3b plugs in `signing_hook`.

## Keeping records
- **The records folder** (`/Volumes/External_SSD/atlas-work/records/<employee>/<employee_id>/` by default for managed
  employees — or `…/records/<install_id>/` for single-install — per the owner's answer of 4 December 2026;
  `purge-ledger.jsonl` at `/Volumes/External_SSD/atlas-work/records/purge-ledger.jsonl`) holds the frozen plan, the
  audit logs, the error log of the offboarding run and the certificate. Namespacing by immutable `employee_id` and
  refusing overwrite ensures rehiring a slug within the 1-year retention period never collides with a prior hire's
  retained records. Owned solely by the owner's account (`0700` dirs / `0600` files); no employee account has any
  access. **External-volume prerequisite:** macOS ownership enforcement must be enabled on `/Volumes/External_SSD`
  (`sudo diskutil enableOwnership /Volumes/External_SSD`, `noowners` absent) and its volume UUID pinned in
  `/Library/Atlas/control/records-volume.json` (verified by `probe-ext-ownership` in `EMPLOYEE_ARCHITECTURE.md`
  Section 2.2; if the external filesystem cannot enforce POSIX ownership, authoritative records stay on internal APFS at
  `/Library/Atlas/control/records/` with read-only copies mirrored externally). It's plain files, so it can be managed
  even if Atlas is uninstalled.
- **Retention:** each record has a delete-by date (**1 year** by default, per the owner's answer of 4 December 2026).
  `atlas records purge` deletes expired records and logs each deletion in the purge ledger, which is kept.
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
- **Nothing Atlas reads, no command it runs, and no employee account can start, cancel, advance or finish an
  offboarding, resume an offboarded Atlas or employee, or purge records:**
  - **Managed-employee boundary (A1/A2):** offboarding runs strictly from the owner's control process in the owner's
    account. The employee's OS account (`_atlas_<name>`) has zero access to
    `/Volumes/External_SSD/atlas-work/records/` (enforced by macOS volume ownership with `noowners` absent and pinned
    volume UUID — any mount without ownership enabled fails closed), the owner's signing key, the key broker,
    `registry.json`, `offboarded-ids.jsonl`, `git-mirrors/`, or the owner-only approval ledger, and cannot write its own
    `suspension.json` (and missing/unsigned `suspension.json` counts as suspended; damaged/missing `offboarding.json`
    keeps `resume` refused). An offboarded `employee_id` can never be resumed or reused on a fresh hire.
  - **Single-install boundary (today's Atlas):**
    - `atlas offboard`, `atlas resume`, `atlas emp` and `atlas records` are refused outright in commands Atlas runs
      (not just asked about);
    - the suspension record, the blocked-actions count, the offboarding record, the file record, the key-name index
      and the records folder are protected in every shell-sandbox mode and by the policy's own checks;
    - the cockpit only **shows** offboarding status in single-install mode (it can't start or advance it, because a
      command Atlas runs could reach the cockpit with its token on macOS while both share one account);
    - starting offboarding asks for a one-time code read from the terminal itself (`/dev/tty`, or the console on
      Windows). That stops piped and accidental runs; it is not a boundary against a command that can open its own
      terminal. The boundary is the shell sandbox hiding Atlas's state and the records folder, and the policy
      refusing those commands;
    - the records folder is created when Atlas first starts (L2a), so the Linux sandbox, which can only hide places
      that exist, hides it from the start. Every lifecycle file is added to the policy's list of protected names, so
      a script naming them is refused too.
- Offboarding never reports done while a broker installation-token lease or key not marked "kept" still works (or lacks
  a recorded HTTP 401 test — waiting for expiry is never a pass), an in-flight broker model or connector call is
  undrained, a process or launch daemon still runs, the employee OS account or group still exists, a start-up entry it
  recorded is still there, or a file it created is still in place.
- Offboarding never deletes a file it didn't list in the plan, never a pre-existing owner file in a shared workspace or
  external allowed folder that Atlas changed, and never anything through a link.
- Nothing is deleted before the export (including administrator-staged `work/` and `home/`) has been checked against
  the checksums in the frozen plan, and no late broker callback can recreate `control/usage/` after wipe.
- The export never contains a key value or the browser's sign-ins.

**Limit (single-install only):** on Windows (no shell sandbox yet), on Linux without bubblewrap, and with the shell
sandbox off, a command you approve can still change Atlas's files directly; only the policy's checks stand in the way.
For managed employees, full protection comes from the separate operating-system account (`_atlas_<name>`), owner-owned
records and the A3 sandbox (E3).

## Each system

| | macOS | Linux | Windows |
|---|---|---|---|
| Listing keys | the key-name index; then the keychain (service `atlas`) | the index; Secret Service, or `keyrings.alt`'s file | the index; Credential Manager |
| Start-up entries to check | launch daemons (managed employees), launch agents, cron, `at`, login items, shell start-up files | systemd user units and timers, cron, `at`, XDG autostart, shell start-up files | Task Scheduler, Run and RunOnce keys, the Startup folder, PowerShell profiles, user environment variables |
| Stopping processes | signals to the process group | signals to the process group | `taskkill /T`, after closing database connections (open files can't be deleted) |
| Links | symbolic links | symbolic links | symbolic links and junctions |
| Older folders | `~/Library/Application Support/atlas` | none | `%LOCALAPPDATA%\atlas\atlas`, `%APPDATA%\atlas` |

## Tests (outline)
- **Unit and integration, in Atlas:**
  - each stage on a temporary install (both single-install and managed-employee hooks);
  - a re-run after a failure, or a simulated restart, at each stage;
  - `resume` refused during and after offboarding from **every surface** (owner control process, cockpit, phone link,
    local socket and terminal), including when `offboarding.json` is damaged or missing after start, and when trying to
    resume or reuse an offboarded `employee_id` under the same slug;
  - two successive hires and offboardings of the same slug (`"juno"`) within the 1-year retention period store their
    plans, audit logs and certificates in separate `<employee>/<employee_id>/` folders without overwriting each other,
    and attempting to overwrite an existing/completed record folder is refused;
  - an external records volume with ownership disabled (`noowners`) or wrong volume UUID refuses offboarding and keeps
    `resume` refused;
  - a provider response held blocked in the broker during suspend or offboarding: verify admission closes,
    `lifecycle_gen` bumps and the provider HTTP connection cancels immediately without waiting for the provider to
    return, any late reply is ignored, usage drains and accounts before export, and `control/usage/` is never recreated
    after wipe;
  - a broker crash/restart with an active lease recovers and decrypts the token from `broker-leases.enc` using
    `broker-lease-kek`, revokes it and verifies HTTP 401 (and fails closed if ciphertext is missing/corrupt or the KEK is
    unavailable — waiting for `expires_at` never passes);
  - actual `fs_write` (`0600` `mkstemp`) output, `0700` `home/` files and deliberately restrictive (`0600`/`000`) files
    are staged, exported (in manifest and checksum) and wiped cleanly;
  - a file of yours that Atlas changed survives, and so does a link pointing outside;
  - a key answering 403 stops step 3;
  - a tampered archive stops step 6;
  - an older-location folder left behind fails step 7.
- **A harness suite in corbet-security (`offboard`)**, with positive and negative controls:
  - offboard a fully set-up Atlas (single-install and managed employee), then check from outside that nothing is left;
  - plant one failure or leftover at a time: a cron line, a launch agent, a keychain item, a stray file, a background
    process, a key that still works, an older-location folder, **plus managed-employee leftovers**: an active broker
    installation-token lease (including after broker restart), a held in-flight broker model or connector call, a
    running `emp-worker` / `_atlas_<name>` process, a loaded `/Library/LaunchDaemons/dev.atlas.emp.<name>.plist`, the
    `_atlas_<name>` OS account or `_atlas_ctl_<name>` group, `/Library/Atlas/control/git-mirrors/<name>/`, an unremoved
    `0700` `home/` file, a `noowners` records volume, and a damaged `offboarding.json`. Each must make offboarding fail
    (or keep `resume` refused) and be named.
- The Linux and Windows columns above, during their own testing.

## Build order (E1, after the pause)
E1 builds L2a to L2d for today's single-install path **with the four A1/A2 hooks** (`service_hook`, `broker_hook`,
`signing_hook`, `account_hook`) in place so E2b, E3b and E3c plug in real employee daemon removal, broker revocation,
Ed25519 certificate signing and OS account deletion without reworking L2:
1. **L2a:** the plan view, the frozen plan and offboarding record (defaulting to
   `/Volumes/External_SSD/atlas-work/records/<employee>/<employee_id>/`, refusing overwrite), `resume` refusing on every
   surface, the install/employee ID and date, the records folder, "missing means stopped" for employee suspension
   records, and the protections in "Zero trust".
2. **L2b:** the file record, the key-name index, and recording start-up entries that Atlas's commands create (a
   snapshot of the start-up locations before and after each command). Also: Atlas's browser and helper tools stop
   on suspension.
3. **L2c:** stop everything (via `service_hook`), revoke and test (via `broker_hook`), account removal (via
   `account_hook`), export, wipe, the audit hash chain, the certificate (via `signing_hook`), and the records folder.
4. **L2d:** the "nothing left" check (including daemon, broker and OS account checks when hooks are active), and the
   `offboard` harness suite.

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
