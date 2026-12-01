# L2 Offboard: design

Part of the employee lifecycle (`EMPLOYEE_LIFECYCLE_PLAN.md`). Written 2 December 2026, before the testing pause;
built after it. This is the design to review; a full brief follows once it's agreed.

**The goal:** when an Atlas employee's work ends, remove it completely and prove it. Afterwards, no key it held
still works, nothing it scheduled still runs, nothing of it is left on the machine, and a signed certificate says
what was deleted, what was kept, and for how long.

**The rule:** offboarding never reports "done" unless every check has passed. Until then, the employee stays
suspended and the record says exactly what is still left.

## What "the employee" is today
Atlas is one install per device; L3 adds one operating-system user per employee. So L2 is built for **one Atlas
install** now, and is written so L3 can run it per employee later. Today's employee is:

| Kind | Where | What offboarding does |
|---|---|---|
| Settings | the config folder (`config.toml`, and a `.env` file if you use one) | export a copy, then delete |
| Keys | the keychain, service `atlas`: the model provider key, the Telegram bot token, the cockpit token, anything set with `atlas secrets set` | revoke where Atlas can, then delete; test each one (below) |
| Memory, persona and scope | `MEMORY.md`, `memory/`, `IDENTITY.md`, `SOUL.md`, `USER.md`, `HEARTBEAT.md` and `scope.txt` in the workspace | export, then delete |
| Skills and learned tools | `workspace/skills/` and their approval history | export, then delete |
| Task work | `workspace/tasks/<id>/` and `tasks.db` | export (these are the deliverables), then delete |
| Conversations | `sessions.db` | export, then delete |
| Atlas's browser | `state/browser/` (cookies, sign-ins, site grants, screenshots) | delete, never exported (it holds sign-ins) |
| Logs | jobs, heartbeat, approvals, errors, security and usage logs | export, then delete |
| The audit log | `state/audit.jsonl` | **kept**, moved into the records folder (below) |
| Scheduled jobs | `jobs` in the settings | removed with the settings; checked for (below) |
| Running work | `atlas web`, the scheduler, the Telegram bot, task threads, commands | stopped by the suspension; checked for |
| Things its commands created outside Atlas | launch agents, cron lines, `at` jobs, login items, other programs' files | found and listed (below); removed by the person |

**Files you put in the workspace yourself are not the employee's.** Atlas knows the files it wrote with its file
tools (each write is in the audit log), but not the ones a shell command wrote. So offboarding deletes Atlas's own
folders and the files its file tools wrote. Every other file in the workspace is listed in the plan, split into
"changed while Atlas worked" and "older", and stays unless you say otherwise.

## The steps
`atlas offboard` runs in a terminal at this computer only, like `atlas resume`: never from a tool, a command Atlas
runs, Telegram or the cockpit. It runs in stages and can be re-run: each stage is recorded as done, and a re-run
carries on from the first stage that isn't.

**0. The plan (`atlas offboard --plan`).** Reads everything, changes nothing. It shows in plain English what will be
exported, deleted, kept and checked, with counts and sizes, and which keys you'll have to revoke yourself. Nothing
else starts until you've seen it.

**1. Suspend, for good.** A suspension (L1) with the reason "offboarding", and an offboarding record next to the
suspension record. While that record exists, `atlas resume` refuses, and says why. The record is a protected file:
commands can't change or delete it.

**2. Revoke and test every key.** For each key:
- **Keys Atlas can revoke itself** (connector tokens, from L3 on): revoke at the tool, then use the key once more. It
  must be refused ("unauthorised"). A key that still works stops offboarding at this step.
- **Keys only you can revoke** (the model provider key, the Telegram bot token): Atlas says where to revoke each one
  (the provider's key page; BotFather's `/revoke`) and waits for you to confirm. Then it tests the key: one harmless
  call, which must be refused. For the provider key, that's a call that costs nothing where the provider has one
  (listing its models).
- **Keys that only work on this machine** (the cockpit token): deleted, then a login with it must be refused.
- If you choose to keep using a key elsewhere (your own provider key, say), you can mark it "kept, not revoked".
  The certificate then says so, in those words.

**3. Accounts in other tools.** From L3 on, each connector must be able to remove the employee's account, or to
name the admin step a person has to take. Today there are no connectors, so this step only checks that none are set
up. **Rule for L3:** a connector without a working revoke, revoke test and account removal can't be added.

**4. Export.** One archive in a folder you choose, with:
- the deliverables (task folders and reports), memory, persona, skills, settings, conversations and logs;
- a manifest listing every file with its size and checksum;
- nothing from Atlas's browser, and no key, even masked.

Atlas checks the archive against the manifest before deleting anything.

**5. Wipe.** Delete what step 0 listed, and only that:
- the keychain items under service `atlas`;
- the config folder;
- the state folder, except the audit log;
- the Atlas-written files and Atlas folders in the workspace.

Deleted files aren't sent to the trash, so nothing stays recoverable from there (the export is the copy). The
audit log and the offboarding record move to the records folder.

**6. Prove nothing is left.** A check that has to pass before offboarding counts as done:
- **Files:** none of the deleted paths exist; none of the files Atlas's file tools wrote is still there.
- **Keys:** no keychain item under service `atlas`; none of the employee's keys in Atlas's `.env` file or in the
  shell environment of a fresh terminal.
- **Processes:** no Atlas process running (`atlas web`, the scheduler, the Telegram bot), and no child of one.
- **Scheduled things:** no launch agent, cron line, `at` job or login item that names an Atlas path or command, or
  that was created by a command Atlas ran. (Atlas records what its commands create outside the workspace: see
  "What this needs first".)
- **Network:** the cockpit's port is closed; every tested key is still refused.

Each result goes into the certificate. A failure names the exact leftover and what to do about it, and offboarding
stays unfinished.

**7. The certificate.** A plain-English page and a matching machine-readable file in the records folder:
- who was offboarded, and when;
- who did it and why (the person types their name and the reason at the terminal);
- what was exported (with the archive's checksum), what was deleted (counts), and what was kept and until when;
- every check, with its result;
- the checksum of the last line of the audit log, so the certificate and the log vouch for each other.

Today the person "signs" by typing their name at the terminal. A passkey on the phone is the stronger option, and
L3 decides it.

## Keeping records
- **The records folder** (`~/AtlasRecords/<employee name>/` by default) holds the audit log, the offboarding record and the certificate.
  It's outside every folder Atlas can reach, and nothing in it is deleted by offboarding.
- **Retention:** each record has a delete-by date (by default 1 year; your decision below). `atlas records purge`
  deletes expired records and logs each deletion in a small ledger that is itself kept.

## Zero trust: what must be impossible
Each of these gets a test that fails before it's built:
- Nothing Atlas reads (a page, a file, a ticket, a message) can start, cancel, pause or finish an offboarding.
- No tool and no command Atlas runs can call `atlas offboard`, change the offboarding record, or resume an
  offboarded Atlas.
- Offboarding never reports done while a key still works, a process still runs, something it scheduled is still
  there, or a file it wrote is still in place.
- Offboarding never deletes a file it didn't list in step 0, and never deletes anything outside Atlas's folders and
  the files Atlas wrote.
- Nothing is deleted before the export has been checked against its manifest.
- The export never contains a key or the browser's sign-ins.

## Tests (outline)
- **Unit and integration, in Atlas:**
  - each stage on a temporary install;
  - a re-run after a failure at each stage;
  - `resume` refused during and after offboarding;
  - a planted file of the person's in the workspace survives;
  - a key that still works stops step 2;
  - a tampered archive stops step 5.
- **A harness suite in corbet-security (`offboard`)**, with positive and negative controls:
  - offboard a fully set-up Atlas, then run the "nothing left" check from outside;
  - plant one leftover at a time (a cron line, a launch agent, a keychain item, a stray file, a background process,
    a token that still works). Each must make offboarding fail and be named.
- Linux and Windows versions of the "scheduled things" and "keys" checks (systemd user timers, Task Scheduler,
  Credential Manager), run during their own testing.

## What this needs first
- **Recording what Atlas's commands create outside Atlas** (the "track and undo what Atlas installs or schedules"
  item). Without it, step 6 can only search for things that name Atlas. With it, it knows exactly what was created
  and can offer to remove each one. Build it as part of L2, first.
- **A protected offboarding record** next to the suspension record, using the same protection.
- L3 later adds: the hire record's end date (which starts offboarding on its own), one operating-system user per
  employee (deleting that user becomes part of step 5, done by a person with admin rights), and connectors with
  revoke and account removal.

## Build order (after the pause)
1. **L2a:** the plan view (step 0), the offboarding record, and `resume` refusing (read-only apart from the record).
2. **L2b:** recording what commands create outside Atlas.
3. **L2c:** revoke and test, export with manifest, wipe, certificate, records folder.
4. **L2d:** the "nothing left" check, and the harness suite.

Each part goes through the same loop as L1:
- failing tests first;
- the local gate;
- the harness;
- an outside review.

## Decisions for you
1. **The workspace:** files Atlas didn't write with its file tools are kept by default, and listed. Agree, or
   should offboarding ask about each one, or delete the ones "changed while Atlas worked"?
2. **Your own model key:** revoke it (and make a new one for yourself), or mark it "kept, not revoked"?
3. **Retention:** how long to keep the audit log and the certificate (1 year by default)?
4. **The cockpit:** show offboarding status only (recommended), or also allow starting it there, with your
   confirmation?
5. **Where the records folder lives:** `~/AtlasRecords/` by default, or somewhere you choose (an external disk, say)?
