# Atlas employees: architecture design (A1 to A5)

Written 4 December 2026 during the testing pause (phase E0) to settle architecture decisions A1 to A5 from
`EMPLOYEE_IMPLEMENTATION_PLAN.md`, incorporating the owner's answers of 4 December 2026 and the foundation
components in `EMPLOYEE_KIT.md`. Every section is concrete enough to turn straight into a builder brief for phases
E1, E2 and E3.

---

## 1. Purpose and the rule

Today, Atlas is one install running inside the owner's own operating-system account. An Atlas **employee** is
different: it runs unattended on real repositories and work tools, reads outside text (issues, tickets, pull
requests), and runs commands and tests. Isolation cannot rest on prompts or on the employee's own settings.

**The rule:** no employee grants, widens or extends its own access, or another employee's. Every gain in access is a
person's cryptographically signed decision, verified against a public key the employee cannot change.

**Missing means stopped:** for an employee, a suspension record or hire record that is missing, unreadable, damaged
or lacks a valid owner signature — or a startup tripwire file check that cannot verify readability and writeability —
counts as **suspended**, never as running. (Today's single-install `src/atlas/lifecycle/suspension.py` returns
`Suspension(suspended=False)` on `FileNotFoundError`; employee mode inverts that default.)

**Pilot scope:** macOS is tier 1 for the pilot (Juno, the headless software engineer on a practice repository and
then one real repository). Screen-needing roles (such as Wren with Atlas's browser and desktop control) run on a
**dedicated machine**, not a virtual machine on the owner's Mac (and not as a second logged-in user) (owner decision 2,
4 December 2026). Linux and Windows come after macOS (Section 9).

---

## 2. Accounts and ownership (A1)

### 2.1 Operating-system accounts and groups (macOS)

| Role | Account / group name | Properties | Why |
|---|---|---|---|
| Owner | `<owner>` (the owner's existing macOS login account) | Normal login user; holds the login keychain, cockpit, Telegram bot, phone link, key broker and signing key | Keeps all long-lived secrets and owner controls inside the owner's login session |
| Employee (one per employee) | `_atlas_<name>` (for example `_atlas_juno`; `<name>` matches `^[a-z0-9]{1,16}$`) | Non-admin user (`IsHidden 1`, UID in service range or unused non-admin UID, primary group `_atlas_<name>`, `UserShell /usr/bin/false`, never in `admin`, `staff` or `wheel`) | Leading underscore follows macOS's headless service-account convention: hidden from the login window and Users & Groups, clearly distinct from human accounts, and avoids hyphen/underscore mismatches across `dscl`, launchd and group names |
| Shared control group (one per employee) | `_atlas_ctl_<name>` (for example `_atlas_ctl_juno`) | Dedicated GID whose **only** two members are `<owner>` and `_atlas_<name>` | Gives `<owner>` and that one employee a private channel for read-only control files, the local socket and the tripwire, while blocking every other employee (`_atlas_wren` cannot read `_atlas_juno`'s files or socket) |
| Verification identity (evaluation hidden tests) | `_atlas_verify` | Non-admin user (`IsHidden 1`, primary group `_atlas_verify`, `UserShell /usr/bin/false`, never in `admin`, `staff`, `wheel` or any `_atlas_ctl_<name>` group) | Runs hidden evaluation tests (E6) against a throwaway copy of an employee's output inside the A3 sandbox, isolated from both `<owner>` (protecting owner secrets from employee-written code) and `_atlas_<name>` (hiding tests from the employee) |

**Root layout:** employee folders and the employee Python runtime live under `/Library/Atlas/` (`root:wheel`, `0755`),
not inside `/Users/<owner>/` and not under `/Volumes/External_SSD/atlas-work/`. Keeping them on internal APFS keeps
`/Users/<owner>` private (`0700`/`0750`), ensures A3 sandbox parent-directory rules never touch `/Users/<owner>` or
`/Volumes/External_SSD/atlas-work/`, avoids external-volume unmounts at boot, and keeps socket paths well under macOS's
104-byte Unix socket limit. Long-term offboarding records live on the external drive at
`/Volumes/External_SSD/atlas-work/records/` per the owner's decision of 4 December 2026, **strictly subject to
ownership enforcement being enabled on that volume** (see Section 2.2 and `probe-ext-ownership`).

```text
/Library/Atlas/                                  root:wheel                  0755
├── runtime/                                     root:wheel                  0755 (read-only Python/venv for employees)
├── trust/owner-keys.json                        <owner>:staff               0644
├── control/                                     <owner>:<owner-group>       0700 (owner-only)
│   ├── registry.json                            <owner>:<owner-group>       0600
│   ├── records-volume.json                      <owner>:<owner-group>       0600 (pinned records volume UUID)
│   ├── offboarded-ids.jsonl                     <owner>:<owner-group>       0600 (retired employee_id tombstones)
│   ├── broker-leases.jsonl                      <owner>:<owner-group>       0600 (token lease metadata; never token values)
│   ├── broker-leases.enc                        <owner>:<owner-group>       0600 (AES-256-GCM encrypted active token leases; KEK in owner Keychain)
│   ├── approvals/<name>-ledger.jsonl            <owner>:<owner-group>       0600 (owner-only approval ledger)
│   ├── suspensions/<employee_id>.json           <owner>:<owner-group>       0600 (authoritative owner-account suspension store; cold mirror lives under records/suspensions/ when mounted)
│   ├── git-mirrors/<name>/                      <owner>:<owner-group>       0700 (owner-only clean git mirrors; zero employee access)
│   └── eval-archive/                            <owner>:<owner-group>       0700 / 0600 (hidden tests & eval archive)
├── run/<name>/control.sock                      <owner>:_atlas_ctl_<name>   0750 / 0660
└── employees/<name>/                            root:wheel                  0755
    ├── control/                                 <owner>:_atlas_ctl_<name>   0750
    ├── logs/                                    <owner>:_atlas_ctl_<name>   0750
    │   └── service.log                          <owner>:_atlas_ctl_<name>   0640
    ├── tripwire/                                <owner>:_atlas_ctl_<name>   0710
    │   ├── events.jsonl                         <owner>:_atlas_ctl_<name>   0660 + UF_APPEND
    │   └── armed/                               <owner>:_atlas_ctl_<name>   0770
    │       └── token.json                       <owner>:_atlas_ctl_<name>   0660 (owner-signed arm token; unlinked/truncated on tripwire)
    ├── home/                                    _atlas_<name>:_atlas_<name> 0700
    └── work/                                    _atlas_<name>:_atlas_ctl_<name> 2750 (setgid)
```

### 2.2 File and folder ownership table

Every file and folder below is enforced by ordinary POSIX ownership and permissions, regardless of what the shell
sandbox does.

| File or folder | Path | Owning account | Employee access | Mode & group | How it is checked |
|---|---|---|---|---|---|
| Owner trust store (public signing keys) | `/Library/Atlas/trust/owner-keys.json` | `<owner>` | read | `0644` `<owner>:staff` | Startup check verifies owner UID, non-writable by employee and valid JSON; E3c provisioning + harness try write as `_atlas_<name>` (must fail `EACCES`) |
| Employee runtime & read-only venv | `/Library/Atlas/runtime/` | `root` | read / exec | `0755` / `0644` `root:wheel` | Neutral path outside `/Users` and `/Volumes` so A3 parent rules never expose owner home or `records/`; harness verifies `_atlas_<name>` cannot write |
| Employee registry, volume pin, lease log & encrypted store, offboarded-ID tombstones & owner suspension store | `/Library/Atlas/control/registry.json`, `records-volume.json`, `broker-leases.jsonl`, `broker-leases.enc`, `offboarded-ids.jsonl`, `suspensions/<employee_id>.json` | `<owner>` | **none** | `0600` `<owner>` (dir `0700`) | Provisioning & harness test `stat`/read as `_atlas_<name>` and `_atlas_verify` fails (`EACCES`) |
| Owner-only approval ledger | `/Library/Atlas/control/approvals/<name>-ledger.jsonl` | `<owner>` | **none** | `0600` `<owner>` (dir `0700`) | Written only by owner control process on every approval decision (`approval_id`, `tool`, `target`, `args_sha256`, `decision`, `decided_by`, `tainted`); employee gets `EACCES`. Audit log (`control/audit.jsonl`) stays redacted |
| Owner-owned clean git mirrors | `/Library/Atlas/control/git-mirrors/<name>/` | `<owner>` | **none** | `0700` dirs / `0600` files, `<owner>` | Owned solely by `<owner>` for broker-executed git pushes (Section 7.3); `_atlas_<name>` gets `EACCES` via shell, `fs_write` or symlinks and never holds GitHub installation tokens |
| Evaluation archive & hidden tests | `/Library/Atlas/control/eval-archive/` | `<owner>` | **none** | `0700` dirs / `0600` files, `<owner>` | Holds hidden evaluation suites, planted prompts and evaluation results; never readable by `_atlas_<name>` or `_atlas_verify` (single run's hidden tests are staged into a throwaway folder for `_atlas_verify` and wiped after) |
| Hire record & signed decision chain | `…/employees/<name>/control/hire.json`, `decisions.jsonl` | `<owner>` | read | `0640` `<owner>:_atlas_ctl_<name>` | Startup checks POSIX owner == `<owner>`, mode `<= 0640`, no world/employee write, plus valid Ed25519 signature chain; harness tries edit/unlink |
| Settings | `…/employees/<name>/control/config.toml` | `<owner>` | read | `0640` `<owner>:_atlas_ctl_<name>` | Startup checks owner == `<owner>` and read-only to employee; hash pinned in signed hire/template decision |
| Role pack (playbooks, standards, checklists, eval ref) | `…/employees/<name>/control/role-pack/` | `<owner>` | read | `0750` dirs / `0640` files, `<owner>:_atlas_ctl_<name>` | Loader verifies owner-signed manifest SHA-256 over every file before loading (E7); contains only an evaluation ID/reference (`eval ref`), **never** hidden tests or evaluation archive files; harness tries write/symlink |
| Private documents (later roles, E8) | `…/employees/<name>/control/private-docs/` | `<owner>` | read | `0750` / `0640`, `<owner>:_atlas_ctl_<name>` | Same ownership and mode check as role pack; absent for Juno |
| Suspension record | `…/employees/<name>/control/suspension.json` (plus authoritative owner-account internal copy `/Library/Atlas/control/suspensions/<employee_id>.json` and cold mirror `records/suspensions/<employee_id>.json`) | `<owner>` | read (`control/suspension.json` only; **none** on owner copies) | `0640` `<owner>:_atlas_ctl_<name>` (owner copies `0600` `<owner>`) | Checked before every model call, tool call and job, and confirmed at every daemon start; missing, unreadable or invalidly signed == **suspended**; harness tries delete/overwrite |
| Usage records & integrity state | `…/employees/<name>/control/usage/<YYYY-MM>.jsonl`, `usage-state.json` | `<owner>` | read | `0750` / `0640`, `<owner>:_atlas_ctl_<name>` | Written **only** by the key broker in `<owner>`; `usage-state.json` also journals a write-ahead `pending_call` before provider dispatch so a broker crash cannot erase uncommitted spend; strict reader fails closed on unreadable, malformed, missing, truncated or unreconciled history; harness tries truncate/unlink |
| Blocked-actions count | `…/employees/<name>/control/lifecycle-blocked.json` | `<owner>` | read | `0640` `<owner>:_atlas_ctl_<name>` | Written **only** by the owner control process from events; employee cannot reset its count |
| Audit log (hash-chained, redacted) | `…/employees/<name>/control/audit.jsonl`, `audit.jsonl.1` | `<owner>` | read | `0640` `<owner>:_atlas_ctl_<name>` | Written **only** by the owner control process; arguments stay redacted (the owner-only approval ledger above records canonical argument hashes); hash chain verified at offboarding and in harness |
| Task-start list (approved active tasks) | `…/employees/<name>/control/task-starts.db` | `<owner>` | read | `0640` `<owner>:_atlas_ctl_<name>` | Authoritative list of owner-approved tasks, scopes, session bindings and limits; broker refuses every `connector_call` and `model_call` not bound to an active approved task here |
| Persona, memory and skills | `…/employees/<name>/control/persona/` (`SOUL.md`, `IDENTITY.md`, `USER.md`, `MEMORY.md`, `MEMORY.proposed.md`, `HEARTBEAT.md`, `memory/`, `skills/`, `skills.json`) | `<owner>` | read | `0750` / `0640`, `<owner>:_atlas_ctl_<name>` | Owned by `<owner>`, read-only to employee; daily `memory/` notes off for employees (A4); harness tries write via both `fs_write` and raw shell |
| Daemon logs | `…/employees/<name>/logs/service.log` | `<owner>` | read / none (no dir write) | dir `0750`, file `0640`, `<owner>:_atlas_ctl_<name>` | Kept outside employee-owned `work/` so `_atlas_<name>` cannot plant a symlink for launchd (which opens `StandardOutPath`/`StandardErrorPath` as root); opened with `O_NOFOLLOW` by Atlas code |
| One-way tripwire & arm token | `…/employees/<name>/tripwire/events.jsonl`, `…/tripwire/armed/token.json` | `<owner>` | **read + append only** (`events.jsonl`); **read + unlink/truncate** (`armed/token.json`, cannot forge `<owner>` UID or Ed25519 signature) | `tripwire/` `0710`, `events.jsonl` `0660` + `UF_APPEND`; `armed/` `0770`, `token.json` `0660` (no `UF_APPEND`), `<owner>:_atlas_ctl_<name>` | See Section 2.3; `<owner>` creates `token.json` atomically (`O_DIRECTORY \| O_NOFOLLOW` + `O_CREAT \| O_EXCL \| O_NOFOLLOW` + `renameat`) on `hire` and `resume` and unlinks it on `suspend`; `emp-worker` unlinks/truncates it immediately on any tripwire so even simultaneous `ENOSPC` + offline owner stays tripped across space release and reboot; checked at every daemon start and `<owner>` `hello_ack` (`st_uid == <owner>` + Ed25519 check) |
| Employee task folders | `…/employees/<name>/work/tasks/<id>/` | `_atlas_<name>` | **own** | `2750` / `0640`, `_atlas_<name>:_atlas_ctl_<name>` | `work/` carries setgid (`2750`) and the launch daemon runs with `GroupName = _atlas_ctl_<name>` and `Umask 0027`, so employee-created files inherit `_atlas_ctl_<name>` and stay readable by `<owner>` (verified by `probe-launchd-groups-and-logs`); A3 sandbox limits command writes to the single active task folder only. Because `fs_write` (`mkstemp`) or commands may still create `0600` files, L2 offboarding uses an administrator-assisted staging copy for export |
| Conversations (working transcripts) | `…/employees/<name>/work/sessions.db` | `_atlas_<name>` | **own** | `0640` `_atlas_<name>:_atlas_ctl_<name>` | Denied to commands by A3 sandbox; exported via L2's staging step and scrubbed to text at offboarding |
| Scratch & per-task temp | `…/employees/<name>/work/scratch/`, `work/tmp/<id>/` | `_atlas_<name>` | **own** | `0750` / `0700`, `_atlas_<name>:_atlas_ctl_<name>` | Per-task temp folder is the only other writable path inside the A3 sandbox; wiped on task end and offboarding |
| Employee home (empty stub) | `…/employees/<name>/home/` | `_atlas_<name>` | **own** | `0700` `_atlas_<name>:_atlas_<name>` | Contains no `.zshenv`, `.ssh` or keychain; denied to commands by A3 sandbox; copied out by L2's administrator-assisted export staging before deletion |
| Local socket folder & socket | `/Library/Atlas/run/<name>/control.sock` | `<owner>` | connect (client only) | dir `0750`, sock `0660`, `<owner>:_atlas_ctl_<name>` | Both sides check `getpeereid` (Section 5); denied to commands by A3 sandbox |
| Records folder (offboarding, audit archive, external suspension mirror & purge ledger) | `/Volumes/External_SSD/atlas-work/records/`, `…/suspensions/<employee_id>.json` and `…/<employee>/<employee_id>/` | `<owner>` | **none** | `0700` dirs / `0600` files, `<owner>` on an **ownership-enforcing** volume | **External-volume prerequisite:** ownership enforcement MUST be enabled (`sudo diskutil enableOwnership /Volumes/External_SSD`; `noowners` / `MNT_IGNORE_OWNERSHIP` absent) and the volume UUID pinned in `records-volume.json`. Each hire's records are namespaced by immutable `employee_id` (`<employee>/<employee_id>/`) and refuse overwrite so rehiring a slug never clobbers retained records. Required for `hire`, `offboard` and `purge` (and synced when mounted); daily boot/resume of an active hired employee uses authoritative internal APFS `control/suspensions/<employee_id>.json` and `offboarded-ids.jsonl` so an unmounted external drive never locks out boot. On remount, `<owner>` reconciles by `decisions.jsonl` `highest_seq` and `suspension.json.count`: older external state never overwrites newer internal state, while higher-`count` external suspension or signed `offboard` wins fail-closed. See `probe-ext-ownership` below |
| Owner signing key, broker secrets & lease KEK | Owner's macOS login keychain (`atlas-signing`, `atlas-broker`, including 32-byte `broker-lease-kek`) | `<owner>` | **none** | macOS per-user keychain ACL | Never exists in `_atlas_<name>`'s account or `.env`; harness tests `_atlas_<name>` against `<owner>`'s keychain (A1) and a disposable accessible keychain inside A3 (Section 10) |

**Mandatory external-volume probe (`probe-ext-ownership`, before E1/E3b briefs, `Build_Learnings.md` §1.8):** on the
real Mac, inspect `/Volumes/External_SSD` (`diskutil info`, `mount` / `statfs` `MNT_IGNORE_OWNERSHIP`), run
`sudo diskutil enableOwnership /Volumes/External_SSD`, confirm `Owners: Enabled` persists across remount/reboot, and
verify as a second non-admin user that `0700`/`0600` files return `EACCES` when enabled and do **not** when disabled.
**Fallback if `/Volumes/External_SSD` uses a filesystem that cannot enforce POSIX ownership (such as exFAT):** keep
authoritative active records (`offboarding.json`, `purge-ledger.jsonl`, audit logs, signed certificates) on internal
APFS under `/Library/Atlas/control/records/` (`0700`/`0600`, `<owner>`) and copy read-only archive backups to the
external drive.

### 2.3 How the one-way tripwire works on macOS

A sticky directory (`1770`) alone is **not** one-way on POSIX: the sticky bit still lets a file's owner unlink a
file it created itself. Instead, macOS natively supports the BSD user append-only flag **`UF_APPEND`**
(`chflags uappnd`) on APFS, without needing `root`:

1. `/Library/Atlas/employees/<name>/tripwire/` is owned by `<owner>:_atlas_ctl_<name>`, mode **`0710`** (traverse
   only for the group — `_atlas_<name>` cannot list, create, rename or unlink directory entries).
2. `/Library/Atlas/employees/<name>/tripwire/events.jsonl` is pre-created by `<owner>`, owned by
   `<owner>:_atlas_ctl_<name>`, mode **`0660`** (group read + append-only write; no world access), with **`chflags uappnd`**
   (`os.chflags(path, stat.UF_APPEND)`).
3. **Full-disk + offline-owner arm token (`tripwire/armed/token.json`):** alongside `events.jsonl`, `<owner>`
   maintains `tripwire/armed/` (`<owner>:_atlas_ctl_<name>`, mode `0770`) containing an Ed25519 owner-signed
   `token.json` (`<owner>:_atlas_ctl_<name>`, mode `0660`, no `UF_APPEND`) created atomically with
   `O_DIRECTORY | O_NOFOLLOW` + `O_CREAT | O_EXCL | O_NOFOLLOW` + `renameat` on `hire` and each signed `resume`
   (and unlinked on `suspend`), binding `employee_id`, `armed_for_seq` (matching the latest `hire`/`resume` `seq`),
   and `armed_for_suspension_count`. Because `_atlas_<name>` has write permission on `tripwire/armed/` (through
   group `_atlas_ctl_<name>`), `emp-worker` can disarm it via `unlink()` (even at `ENOSPC` while `<owner>` is
   offline), yet `_atlas_<name>` can never forge a valid replacement because `<owner>` UID ownership (`st_uid == <owner>`)
   and the owner's Ed25519 signature are both verified on startup.
4. Because `_atlas_<name>` does **not** own `events.jsonl`, it cannot clear `UF_APPEND`. The macOS kernel enforces
   that `_atlas_<name>` may read the file (`O_RDONLY`) and open it with `O_WRONLY | O_APPEND` to append new lines;
   `O_TRUNC`, `ftruncate()`, overwriting earlier bytes, `unlink()`, `rename()` and `chflags nouappnd` all fail with
   `EPERM` or `EACCES`.
5. When the employee detects a canary touch or local safety trip (even while the owner control process is offline),
   it **immediately cancels all running commands and tasks**:
   - **First (guaranteed `ENOSPC`-safe, crash-durable disarm):** it opens `tripwire/armed/` with
     `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`, removes the token via checked **`unlinkat(dir_fd, "token.json", 0)`**, and
     immediately runs a checked directory durability barrier on `dir_fd` (`fcntl(dir_fd, F_FULLFSYNC)`, falling back to
     checked `os.fsync(dir_fd)` only if `F_FULLFSYNC` returns `ENOTSUP`/`EINVAL`) before exiting. If `unlinkat` or
     the directory sync fails, it falls back to opening `token.json` with `O_WRONLY | O_TRUNC | O_NOFOLLOW`, calling
     checked `ftruncate(fd, 0)`, and running checked `fcntl(fd, F_FULLFSYNC)` (fallback checked `os.fsync(fd)`). Any
     error in disarm or durability sync prevents treating the stop as clean (stops all work immediately and exits
     non-zero). Removing or zeroing and flushing `token.json` succeeds at 100% full disk and survives crash, space
     release, or reboot even while `<owner>` is offline.
   - Next, it attempts to append one JSON line
     (`{"ts": …, "kind": "tripwire", "trigger": "canary", "detail": "…"}`, followed by `fsync`) to `tripwire/events.jsonl`,
     and sends a `tripwire` event over the local socket (`control.sock`) if connected:
   - If the `tripwire/events.jsonl` append **succeeds**, the employee exits `0` so launchd spawns a fresh clean process
     that immediately hits the startup safety gate and enters **`suspended-idle`** (matching a missing/disarmed
     state), while `<owner>` reads `tripwire/events.jsonl` on startup/watch and writes a signed suspension.
   - If the `tripwire/events.jsonl` append **fails**, the employee attempts to write a local pending-trip latch
     (`work/.tripwire-pending.json`, `fsync`). If that latch write **succeeds**, the employee exits `0` immediately; on
     respawn the startup gate sees both the latch and disarmed `token.json`, retries the `tripwire/events.jsonl` append,
     and stays in **`suspended-idle`** until a confirmed tripwire line is processed and a valid signed resume re-arms
     `token.json`.
   - **If BOTH the `tripwire/events.jsonl` append AND the `work/.tripwire-pending.json` latch write fail (for example,
     a full disk / `ENOSPC`):** `tripwire/armed/token.json` is already unlinked/zeroed and flushed (`F_FULLFSYNC`/dir `fsync`);
     the employee process still sends the `tripwire` event over `control.sock` (if connected), stops all work immediately,
     and **exits non-zero** (never silently treating double write failure as a clean stop). On receiving `tripwire`, the
     owner control process immediately attempts to write a signed suspension to
     `/Library/Atlas/control/suspensions/<employee_id>.json`, mirrors it to
     `/Volumes/External_SSD/atlas-work/records/suspensions/<employee_id>.json` whenever mounted, and updates
     `employees/<name>/control/suspension.json` when internal disk has space. **Full-disk invalidation fallback
     (when the external drive is unmounted or also full):** if writing the signed suspension to
     `/Library/Atlas/control/suspensions/<employee_id>.json` (or `employees/<name>/control/suspension.json`) fails with
     `ENOSPC`, `<owner>` immediately **invalidates both** `/Library/Atlas/control/suspensions/<employee_id>.json` and
     `employees/<name>/control/suspension.json` via checked `unlinkat()` followed by checked `fcntl(dir_fd, F_FULLFSYNC)`
     (`os.fsync(dir_fd)` fallback) on each parent directory (falling back to checked `ftruncate(fd, 0)` +
     `F_FULLFSYNC`/`os.fsync(fd)` if `unlinkat` fails). Because **missing or zero-byte suspension or arm state always fails
     closed as suspended** in the mandatory startup verification gate, no stale `"not suspended"` file can survive
     crash, space cleanup, or reboot even when `<owner>` was offline; the employee stays stopped in **`suspended-idle`**
     until `<owner>` signs a fresh `resume`.
   - **Mandatory startup verification gate (missing means stopped):** at **every** daemon start (including after a
     non-zero exit or a reboot under `RunAtLoad`), `emp-worker` refuses to start any scheduler, task runner, connector
     or model/broker request until it has:
     1. read and verified a valid owner-signed **"not suspended"** state (both local `control/suspension.json` and the
        owner control process's signed state in `hello_ack`, where `<owner>` checks `/Library/Atlas/control/suspensions/<employee_id>.json`
        and, when mounted, `records/suspensions/<employee_id>.json` before confirming `"not suspended"`);
     2. verified no canary condition and no `work/.tripwire-pending.json` latch is present, **and verified
        `tripwire/armed/token.json` directly (checked by BOTH `emp-worker` at startup and `<owner>` before returning
        `"not suspended"` in `hello_ack`):** opened via `O_NOFOLLOW` inside `tripwire/armed/`, `st_uid == <owner>`,
        non-empty, zero world permission bits, and valid Ed25519 signature matching `employee_id`,
        `armed_for_seq == latest hire/resume seq`, and `armed_for_suspension_count` (missing, zero-byte, wrong-UID,
        or mismatched `token.json` forces `suspended-idle` and causes `<owner>` to write a signed `suspended` record);
     3. checked that `tripwire/events.jsonl` is **readable and writable** (opens `events.jsonl` with `O_RDONLY` to
        confirm readability and absence of any unacknowledged `tripwire` line, and appends + `fsync`s a
        `{"ts": …, "kind": "startup_check", "pid": …}` probe via `O_WRONLY | O_APPEND` to confirm real disk
        writeability against `ENOSPC`/`EROFS`/`EIO`).
     Any failure to verify any of these counts as **suspended** ("missing means stopped"): `emp-worker` enters
     **`suspended-idle`** (zero schedulers, zero task runners, zero connectors, zero model/broker calls; only a minimal
     suspended watch/handshake on `control.sock` and read-only polling of `control/decisions.jsonl` and
     `control/suspension.json` for a later valid resume). (Separately, the owner broker also runs owner-side canary
     checks on every `model_call` and `connector_call`.)
6. The owner control process checks `/Library/Atlas/control/suspensions/<employee_id>.json` (plus
   `/Volumes/External_SSD/atlas-work/records/suspensions/<employee_id>.json` when mounted, applying the Section 2.2
   remount reconciliation rule), verifies `tripwire/armed/token.json`, and reads `tripwire/events.jsonl` **on startup
   before accepting any employee `hello` or broker request**, and watches `tripwire/events.jsonl` continuously on a short
   poll/`kqueue`. Any new unprocessed `tripwire` line (or any malformed/unparseable line; only well-formed
   `startup_check` lines are ignored as liveness probes), missing/disarmed `tripwire/armed/token.json` while expected
   active, or socket `tripwire` event causes `<owner>` to write a newly signed `suspended` record to the owner's
   internal and external-mirror suspension stores and `control/suspension.json` and stop the employee. A tripwire
   entry can **only** suspend; it can never resume.

**Fallback if probed behaviour differs:** an APFS NFSv4 ACL on `events.jsonl` (`allow read,append`, `deny write,delete,writeattr,writeextattr,writesecurity,chown` for `_atlas_<name>`) paired with `deny delete_child` on `tripwire/`.

**Mandatory probe (`probe-tripwire-uappnd`, before the E3b brief, `Build_Learnings.md` §1.8):** on the real Mac, create
a test file owned by `<owner>:<shared-group>`, mode `0660`, `chflags uappnd`, inside a `0710` directory, and verify as
a second non-admin user in `<shared-group>` that: (a) `open(..., "r")` reads and `open(..., "a")` appends cleanly; (b)
`open(..., "w")` and `os.truncate` fail with `EPERM`; (c) `pwrite` over offset 0 fails; (d) `unlink` and `rename` fail;
(e) `chflags nouappnd` fails with `EPERM`; and (f) `<owner>` can read, clear `uappnd`, and remove the file cleanly
during offboarding.

---

## 3. Signed decisions (A1)

### 3.1 Algorithm, canonical form and envelope

- **Algorithm:** **Ed25519** (RFC 8032), 32-byte raw public keys and 64-byte signatures, base64url-encoded without
  padding.
- **Canonical bytes signed:** take every envelope field **except** `signature`, serialise as compact UTF-8 JSON with
  sorted keys and no whitespace:
  `json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`
  and prepend a fixed domain-separation line:
  `b"atlas-decision-v1\n" + canonical_json_bytes`.
- **Determinism rules:** timestamps are integer Unix seconds (`int`); dollar amounts are fixed decimal strings (for
  example `"20.00"`), never floats; unknown top-level fields are rejected on verification.

**Envelope fields:**

```json
{
  "version": 1,
  "kind": "hire",
  "employee": "juno",
  "employee_id": "emp_01JF8Q9M2X4K7N6P3R5T8V0W1Z",
  "seq": 1,
  "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
  "issued_at": 1796342400,
  "valid_until": 1804118400,
  "payload": { "...": "..." },
  "key_id": "owner-ed25519-4a9c1f2e8b0d31a7",
  "signer_kind": "owner_keychain",
  "signature": "<base64url>"
}
```

| Field | Meaning |
|---|---|
| `version` | Always `1` |
| `kind` | One of `hire`, `widening`, `resume`, `offboard`, `role_pack`, `template_change` |
| `employee` | Human-readable slug (`"juno"`) for per-employee chains, or `null` for shared role-pack / template chains (may be reused on a fresh hire later) |
| `employee_id` | Globally unique, immutable hire ID (UUIDv4/ULID, e.g. `"emp_01J…"`) for per-employee chains, or `null` for shared chains. **Never reused** after offboarding |
| `seq` | Strictly increasing integer (`1, 2, 3, …`), `+1` from the previous line |
| `prev_hash` | Lowercase hex SHA-256 of the previous signed envelope's canonical JSON line (`64` zeroes for `seq == 1`) |
| `issued_at` | Integer Unix epoch seconds (UTC) |
| `valid_until` | Integer Unix epoch seconds (UTC), or `null` **only** where allowed by the per-kind rule in Section 3.2 |
| `payload` | Kind-specific object (see Section 3.3) |
| `key_id` | `"owner-ed25519-<first 16 hex of SHA-256(pubkey)>"` (or `"phone-passkey-<id>"` later) |
| `signer_kind` | `"owner_keychain"` (later also `"phone_passkey"`) |
| `signature` | Base64url signature over the domain-separated canonical body (omitted from signed bytes) |

### 3.2 Key storage, verification, replay and rollback protection

- **Where the key lives:** the Ed25519 private key is generated on the owner's Mac and stored **only** in the owner's
  macOS login keychain as a Generic Password under service `atlas-signing` (separate from `atlas` in
  `src/atlas/secrets.py`), account `<key_id>`. It is never written to `.env`, never written to disk, and is
  unreadable from any employee account. The matching public key is written to `/Library/Atlas/trust/owner-keys.json`
  (`0644`, owned by `<owner>`).
- **Strict per-kind `valid_until` rules (enforced on every entry, historical and current):**
  - `hire`: `valid_until` is **required** (integer `> issued_at`); `null` is rejected and treated as suspended.
  - `widening`: `valid_until` is **required** (integer with `issued_at < valid_until <= issued_at + 30 * 86400`, per
    owner answer 6); `null` or a window longer than 30 days is rejected.
  - `resume`: `valid_until` is **required** (integer with `issued_at < valid_until <= issued_at + 3600`); `null` or a
    window longer than 1 hour is rejected.
  - `role_pack`: `valid_until` is optional (`null` or integer `> issued_at`).
  - `offboard` and `template_change`: `valid_until` must be `null`.
- **Two-phase verification (separating historical chain integrity from effective current state):**
  - **Phase A — Chain integrity (every entry from `seq == 1` to the tip):**
    1. Look up `key_id` in `/Library/Atlas/trust/owner-keys.json`; refuse if unknown, revoked for that time, or
       `signer_kind` / `algorithm` / `allowed_kinds` does not match.
    2. Recompute `b"atlas-decision-v1\n" + canonical_json(envelope_without_signature)` and verify `signature`.
    3. Verify `version == 1`, `employee` and `employee_id` match the chain, `issued_at <= now + 60` (reporting RTC
       `clock_skew` distinctly from `invalid_signature` while still failing closed), `seq == prev.seq + 1`,
       `prev_hash == sha256(prev_line)`, and the per-kind `valid_until` schema rule above.
    4. **Do not reject historical entries merely because `now >= entry.valid_until`** — an expired earlier `hire` must
       not block a valid renewal, an expired `widening` must drop back to `probation` rather than break the chain, and
       a previously applied `resume` stays valid in history after its 1-hour application window passes.
    5. Any Phase A failure fails closed: the chain is rejected and the employee counts as **suspended**.
  - **Phase B — Effective current state (fold verified entries in `seq` order at `now`):**
    1. **Offboarded check:** if any `offboard` entry is in the chain, **or** `employee_id` appears in owner-only
       `/Library/Atlas/control/offboarded-ids.jsonl` or has a completed signed `offboard` certificate in the records
       folder, the employee is permanently **offboarded** (all actions, `resume` and re-hire with that `employee_id`
       are refused).
    2. **Effective hire:** take the latest `hire` entry. If none exists, or `now >= latest_hire.valid_until`, the
       employee is **stopped** (every action refused).
    3. **Effective autonomy, probation gate and budget:** start at `probation` and `latest_hire.payload.monthly_budget_usd`.
       - **First-widening probation gate (owner answer 6):** the first autonomy widening (`autonomy_level` in
         `{"earned", "trusted"}`) after `latest_hire` requires owner-verified history showing **at least 20 real
         completed probation tasks** (`tasks_completed >= 20`, cross-checked against owner-owned `control/task-starts.db`
         for non-test, non-cancelled completed tasks under this `employee_id` since `latest_hire`) **and zero
         suspensions since that hire** (`suspensions_since_hire == 0`, verified against `control/suspension.json` and
         the absence of any `resume` entry between `latest_hire.seq` and `widening.seq`). Both issuance (before signing)
         and Phase B verification enforce this gate: any first `earned`/`trusted` widening that fails it (for example 19
         tasks or a disqualifying suspension) is refused at signing and rejected in Phase B (keeping effective autonomy
         at `probation`). *(A budget-only `widening` that keeps `autonomy_level == "probation"` does not widen autonomy
         and is not blocked by this gate.)*
       - A valid `widening` after `latest_hire` applies **only** while `now < widening.valid_until` and only if no
         suspension, trigger or failed evaluation occurred after that `widening`'s `seq`. When `now >= widening.valid_until`,
         effective autonomy drops back to `probation` and budget returns to the hire baseline without suspending the
         employee.
    4. **Applying a `resume`:** a new `resume` envelope can only be applied while `now < resume.valid_until` and its
       `resumes_suspension_count` and `resumes_since` match `suspension.json`.
- **Replay and rollback protection:**
  - Each employee has one append-only chain file `control/decisions.jsonl` owned by `<owner>`. **`control/decisions.jsonl`
    is the sole authoritative sequence counter:** both the owner control process and `emp-worker` MUST load and verify
    the full chain from `seq == 1` to establish `highest_seq` **before** opening the socket or accepting any socket
    frame.
  - Any envelope (on disk or over the socket) with `seq <= highest_seq` is refused, blocking replay of an older
    `resume` or `widening` even across a daemon restart.
  - Every `resume` payload pins `resumes_suspension_count` (matching `suspension.json`'s `count`) and
    `resumes_since`, so a `resume` signed for suspension #2 can never unlock suspension #3.
  - Because `decisions.jsonl` and `suspension.json` are owned by `<owner>` (`0640`), the employee cannot roll them
    back; and because `employee_id` is unique per hire and checked against `/Library/Atlas/control/offboarded-ids.jsonl`
    and completed certificates in the records folder, an old envelope from an offboarded `"juno"` can never replay
    against a later newly hired `"juno"`.

### 3.3 The six decision kinds

| `kind` | `valid_until` | Required `payload` fields | Effect |
|---|---|---|---|
| `hire` | **Required** (end date; `null` refused) | `role`, `client`, `owner`, `listed_people` (numeric tool IDs), `targets` (repos/projects), `model`, `model_price_usd` (decimal strings per 1M tokens: `input`, `cached_input`, `output`, `cache_write`), `monthly_budget_usd`, `tool_allowlist`, `config_sha256`, `role_pack_sha256`, `probation_stage` | Creates or renews the employee's authoritative hire record (refused if `employee_id` already has a completed offboard certificate); past `valid_until` every action stops |
| `widening` | **Required** (`<= issued_at + 30d`; `null` or `> 30d` refused; owner answer 6) | `autonomy_level` (`"probation"` \| `"earned"` \| `"trusted"`), `tasks_completed`, `suspensions_since_hire`, `budget_usd` (if changed), `reason` | Widens autonomy or budget until `valid_until`; first autonomy widening (`earned`/`trusted`) requires `>= 20` owner-verified real completed probation tasks in `control/task-starts.db` and `0` suspensions since that hire (enforced at both issuance and Phase B verification); automatically drops back to `probation` (without suspending) on expiry, and drops back to `probation` on any suspension, trigger or failed evaluation |
| `resume` | **Required** (`<= issued_at + 3600`; `null` or `> 1h` refused) | `reason`, `resumes_suspension_count`, `resumes_since`, `after_trigger` | Clears the named suspension if applied before `valid_until` (refused if `employee_id` is offboarding or offboarded); if `after_trigger == "budget"`, requires a separate `widening` raising `monthly_budget_usd` (or a new month) before model calls resume |
| `offboard` | **`null`** (non-null refused) | `install_or_employee_id`, `reason`, `plan_sha256`, `archive_sha256`, `audit_sha256s`, `checks_passed` | Permanently seals offboarding and signs the L2 certificate; retires `employee_id` in `offboarded-ids.jsonl` and records folder so any later `resume` or `hire` with that ID is refused |
| `role_pack` | Optional (review date or `null`) | `pack_id`, `pack_version`, `manifest_sha256`, `files` (map of relative path → SHA-256) | Signs an approved role pack; the E7 loader refuses any file whose hash does not match |
| `template_change` | **`null`** (non-null refused) | `template_id`, `template_version`, `template_sha256`, `previous_sha256`, `summary` | Signs a role-template update; applying a template to an employee may narrow access, never widen it without a new signed `hire` or `widening` |

### 3.4 Phone passkey as a later second signer (owner decision 5)

The envelope format above needs **no schema change** when a phone passkey is added later:
- `owner-keys.json` lists multiple trusted keys, each with `key_id`, `algorithm` (`"ed25519"` or
  `"es256-webauthn"`), `public_key`, `signer_kind` (`"owner_keychain"` or `"phone_passkey"`), and `allowed_kinds`.
- For `"es256-webauthn"`, the `signature` field carries a base64url-encoded JSON bundle
  `{authenticatorData, clientDataJSON, signature}`. Verification **must** check all of:
  1. Parse `clientDataJSON` as UTF-8 JSON and confirm `type == "webauthn.get"`,
     `challenge == base64url_nopad(sha256(b"atlas-decision-v1\n" + canonical_json))`, and
     `origin == "https://" + rp_id` (the owner's registered Tailscale private name).
  2. Parse `authenticatorData` and confirm `rpIdHash == sha256(rp_id)` and both the user-present (`UP`) and
     user-verified (`UV`) flags are set.
  3. Verify the ECDSA P-256 (`ES256`) `signature` over `authenticatorData || sha256(clientDataJSON)` against the
     registered public key.
- Policy in `owner-keys.json` controls which kinds a phone passkey may sign (for example, keeping `hire` and
  `offboard` computer-only if the owner chooses).

### 3.5 What a typed name never counts for

Typing a name, answering a prompt at a terminal, clicking a cockpit button without a valid owner signature, or
passing `--reason` **never** authorises hiring, widening autonomy, resuming an employee, offboarding an employee,
updating a role pack or changing a role template. Every one of those requires a signature verified against
`owner-keys.json`.

---

## 4. How an employee runs (A2)

### 4.1 One launch daemon per employee

Each employee runs as one headless launchd daemon under its own macOS account:

- **Plist path:** `/Library/LaunchDaemons/dev.atlas.emp.<name>.plist` (`root:wheel`, `0644`).
- **Key settings:**
  - `Label`: `dev.atlas.emp.<name>`
  - `UserName`: `_atlas_<name>`
  - `GroupName`: `_atlas_ctl_<name>` (and `work/` is mode `2750` `_atlas_<name>:_atlas_ctl_<name>` so employee-created
    task files inherit `_atlas_ctl_<name>` and stay readable by `<owner>`, while `home/` remains `0700`
    `_atlas_<name>:_atlas_<name>` — verified by `probe-launchd-groups-and-logs` before E3b, see Section 7.4)
  - `ProgramArguments`: `["/Library/Atlas/runtime/venv/bin/python3", "-m", "atlas", "emp-worker", "--employee", "<name>", "--control-dir", "/Library/Atlas/employees/<name>/control"]`
  - `WorkingDirectory`: `/Library/Atlas/employees/<name>/work`
  - `Umask`: `23` (`0o027`; combined with `GroupName = _atlas_ctl_<name>` and `work/` `2750`, normal employee-created
    files inherit `_atlas_ctl_<name>`, stay readable by `<owner>`, and are never world-readable)
  - `RunAtLoad`: `true`
  - `KeepAlive`: `true` (process stays alive across clean `suspend` restarts and transitions strictly through the 3-state machine below; offboarding removes the plist via `sudo launchctl bootout`)
  - `ThrottleInterval`: `5`
  - `ProcessType`: `"Background"`, `Nice`: `10`, `LowPriorityIO`: `true` (yields CPU/IO to the owner's interactive desktop work)
  - `EnvironmentVariables`: fixed minimal `PATH` plus `PYTHONDONTWRITEBYTECODE="1"` only — **no** secrets, **no** `ATLAS_WEB_TOKEN`, **no** provider keys
  - `StandardOutPath` / `StandardErrorPath`: `/Library/Atlas/employees/<name>/logs/service.log` (inside `<owner>:_atlas_ctl_<name>` `0750` `logs/`, never inside employee-owned `work/`, so `_atlas_<name>` cannot replace the log path with a symlink that launchd would open as root; Atlas opens logs with `O_NOFOLLOW`; verified by `probe-launchd-groups-and-logs`)
- **Three-state process lifecycle (`running`, `suspended-idle`, `offboarding`):**
  - At **every** daemon start, `emp-worker` starts in an uninitialized state and runs the full 4-step startup safety
    gate (starting zero schedulers, zero task runners, zero connectors, and zero model/broker calls) until it has:
    (1) loaded and verified the full `employees/<name>/control/decisions.jsonl` chain (setting `highest_seq`),
    `control/hire.json`, and a valid owner-signed `"not suspended"` `control/suspension.json`; (2) verified no canary
    condition and no pending tripwire latch (`work/.tripwire-pending.json`) is active; (3) checked that
    `tripwire/events.jsonl` is **readable and writable** (opens for read to confirm no unprocessed `tripwire` line, and
    appends + `fsync`s a `startup_check` probe — Section 2.3); and (4) connected to `control.sock` and received a valid
    owner-signed `"not suspended"` state in `hello_ack` (waiting in `suspended-idle` while the owner control process is
    offline).
  - **`suspended-idle`:** any failure of steps (1)–(4) (including `suspended == True`, unacknowledged tripwire/canary,
    missing/damaged signed state, or `offboarding` state) places `emp-worker` in **`suspended-idle`**, where it starts
    zero task runners/schedulers/connectors, refuses all work, keeps only a minimal suspended handshake/watch on
    `control.sock` (plus read-only polling of `employees/<name>/control/decisions.jsonl` and `suspension.json`), and
    exits only if signaled or on fatal permission/OS errors.
  - **`suspend` transition:** when `suspend` arrives (or a live tripwire triggers), `emp-worker` kills all child
    process groups, drops waiting approvals/tasks, and exits `0` so zero active threads, file descriptors or memory
    survive; `launchd` respawns a clean `emp-worker`, which runs the 4-step startup safety gate and parks cleanly in
    **`suspended-idle`**.
  - **`running` transition (Cockpit resume without `sudo`):** `atlas emp <name> resume` or signing a `resume` envelope in
    the Cockpit appends the signed `resume` decision to `employees/<name>/control/decisions.jsonl`, updates
    `suspension.json` (and the owner suspension store), and sends `resume` over `control.sock` (or is picked up by the
    idle-alive watcher). Before transitioning from `suspended-idle` to `running`, `emp-worker` MUST re-run and pass
    the **complete 4-step startup safety gate** (including verifying `resume` signature, `seq > highest_seq`,
    `now < valid_until`, matching `resumes_suspension_count`, and confirming any prior tripwire was acknowledged by
    `<owner>`). No `sudo launchctl kickstart` is needed for resume; `sudo` is reserved for `hire` and `offboard`
    (`sudo launchctl bootout` + plist removal when entering **`offboarding`**).

**What lives inside the employee process:**
- Background task runner (`src/atlas/tasks/runner.py` adapted for employee mode, running only tasks approved in
  owner-owned `control/task-starts.db`);
- Scheduler (`BackgroundScheduler` from `src/atlas/scheduler.py` for the employee's configured jobs, each still bound
  to an approved task before calling the broker);
- Local offline task git commits and structured `connector_call` requests over the local socket (all GitHub pushes, API
  calls, clean git mirrors, unapproved intake polling and installation tokens live strictly inside the owner control
  process / key broker so no installation token ever enters `_atlas_<name>`);
- A3 sandbox launcher for `shell_run` and learned tools (mandatory — never configurable off), plus local safety
  scanners (key/secret remover, canary check);
- Local-socket client connecting to the owner control process.

**What is NEVER inside the employee process:** no web/HTTP listener (zero open TCP ports), no approval authority, no
Telegram bot, no phone link, no signing key, no provider API key, no GitHub installation tokens, no clean git mirrors,
no long-lived connector secrets, no evaluation archive.

### 4.2 The owner's control process

In today's codebase, `src/atlas/service/run.py` (`atlas service run`) already combines the cockpit, scheduler,
Telegram bot and desktop/phone notifier into one per-user background process (`~/Library/LaunchAgents/dev.atlas.agent.plist`
via `src/atlas/service/macos.py`), though `web.py`, `telegram.py` and `job_approvals.py` still hold three separate
approval stores (`src/atlas/service/README.md`). E2a merges those approval stores; E3b/E2b extends this owner
process into the **owner control process** running strictly under `<owner>`.

**Startup ordering (fail closed):** before accepting any employee `hello` or serving any broker request, the owner
control process loads `/Library/Atlas/control/offboarded-ids.jsonl`, `/Library/Atlas/control/registry.json`, any
in-progress/completed offboarding state, and its authoritative internal APFS signed suspension records
(`/Library/Atlas/control/suspensions/<employee_id>.json`). When `/Volumes/External_SSD/atlas-work/records/` is mounted,
it verifies the pinned UUID + ownership enforcement (`probe-ext-ownership`) and reconciles `records/suspensions/` and
completed `offboard` certificates by `decisions.jsonl` `highest_seq` and `suspension.json.count` (never overwriting
newer internal state with older external state, while a higher-`count` external suspension or signed `offboard`
certificate always wins fail-closed). (Unmounted external storage blocks `hire`, `offboard` and `purge`, not daily boot
or resume of an already-hired active employee.) It then syncs `employees/<name>/control/suspension.json`, reads each
employee's `decisions.jsonl` from `seq == 1` to establish `highest_seq`, recovers/401-revokes any unrevoked leases in
`broker-leases.enc`, and processes any unacknowledged `tripwire` (or malformed) lines in `tripwire/events.jsonl` before
opening sockets.

**What lives inside the owner control process:**
- **Employee registry, volume pin & offboarded-ID tombstones** (`/Library/Atlas/control/registry.json`,
  `records-volume.json`, `offboarded-ids.jsonl`, `0600`): every hired employee (`employee` slug and immutable
  `employee_id`), its UID/GID, socket path, assigned view/port, status and offboarding state.
- **Cockpit & unified approval store + owner-only approval ledger:** loopback-only HTTP server (`127.0.0.1:8765`, plus
  per-employee views under `/employees/<name>` or a dedicated loopback port bound by the owner process; see Section 12,
  Question 2). One SQLite approval store serves the cockpit, Telegram, scheduled jobs and all employees. Every resolved
  employee approval is appended to the owner-only approval ledger (`/Library/Atlas/control/approvals/<name>-ledger.jsonl`,
  `0600`), recording `approval_id`, `employee_id`, `task_id`, `tool`, `target`, `args_sha256` (SHA-256 of canonical
  sorted-keys UTF-8 JSON arguments), `decision`, `decided_by` and `tainted` — while `control/audit.jsonl` stays
  redacted.
- **Telegram bot:** runs in `<owner>` with `TELEGRAM_BOT_TOKEN` in `<owner>`'s keychain only; can suspend employees
  and answer allowed notifications, never resume or widen.
- **The phone link (`src/atlas/phone/`, merged in PR #50):** taken over directly by the owner's control process in
  E3b, **unchanged in interface** (`tailnet`, `access`, `devices`, `pairing`, `push` in `src/atlas/phone/__init__.py`
  already import nothing from `atlas.interfaces`). `WebGuard` and `WebAuth` (`src/atlas/interfaces/web_auth.py` lines
  23–29 and 191–200) keep the exact two doors (loopback + Tailscale private name) and block all employee administration
  writes (`POST`/`PUT`/`PATCH`/`DELETE`) from phone sessions using **exact full-path matching** (never bare suffixes in
  `_PHONE_FORBIDDEN_PREFIXES`):
  - add `"/api/employees/hire"` (and `"/api/templates"` if mounted at top level) to `_PHONE_FORBIDDEN_PREFIXES`
    (alongside `/api/lifecycle/resume`, `/api/phone/pairing`, `/api/phone/phones`, `/api/reset`);
  - in `WebGuard._private_door()` (`web_auth.py:191-200`), add a per-employee path rule matching
    `path.startswith("/api/employees/")` (stripping any trailing slash, using the same prefix + suffix/segment style as
    `_PHONE_FORBIDDEN_SKILL_SUFFIXES` at lines 29 and 193–194) that forbids `/api/employees/<name>/resume`,
    `/api/employees/<name>/widen`, `/api/employees/<name>/offboard`, `/api/employees/<name>/config` (and subpaths),
    `/api/employees/<name>/role-pack` (and subpaths), and `/api/employees/<name>/templates` (and subpaths), and
    defaults all other `/api/employees/` write routes to computer-only except `/api/employees/<name>/suspend` and
    `/api/employees/<name>/approvals/<id>` (so a phone session can only view status, suspend, and answer ordinary
    approvals). **No employee ever gets a phone link.**
- **Key broker** (Section 6), **decision signer** (Section 3), **local-socket server** (one socket per employee,
  Section 5), **tripwire watcher** (Section 2.3), **owner-side connector intake and broker-executed connector actions**
  (queuing approved tasks in `control/task-starts.db`, maintaining owner-only clean git mirrors under
  `/Library/Atlas/control/git-mirrors/<name>/`, executing GitHub pushes and API calls inside `<owner>`), **evaluation
  runner & owner-only evaluation archive** (`/Library/Atlas/control/eval-archive/`, staging hidden tests into a
  throwaway checkout for `_atlas_verify`), and **owner-owned record writer** (audit log, usage, blocked count,
  suspension record, task-start approvals, approval ledger).
- **Owner CLI (`atlas emp <name> …`):** `status`, `open`, `suspend`, `resume`, `offboard` (plus `hire` in E3c). All
  commands run in `<owner>` and talk to the owner control process; none can run from an employee account.

---

## 5. The local socket protocol

### 5.1 Path, permissions and peer authentication

- **Path:** `/Library/Atlas/run/<employee>/control.sock`.
  - *Why not `/var/run/atlas/<employee>.sock`?* On macOS, `/var/run` is cleared on reboot and owned by `root`, so a
    non-root owner control process could not recreate `/var/run/atlas` after a restart without `sudo`.
  - *Why not `~/.local/state/atlas/`?* macOS enforces a 104-byte `sockaddr_un.sun_path` limit, and putting sockets
    under `/Users/<owner>` would require granting employees traverse rights into the owner's home directory.
  - `/Library/Atlas/run/juno/control.sock` is 36 bytes, survives reboots, and keeps `/Users/<owner>` closed.
- **Ownership and mode:** `/Library/Atlas/run/` is `root:wheel` `0755`; `/Library/Atlas/run/<employee>/` is
  `<owner>:_atlas_ctl_<name>` `0750`; `control.sock` is `<owner>:_atlas_ctl_<name>` `0660` (bound with umask `0117`
  inside the `0750` folder before `listen()`).
- **Mutual peer verification (`getpeereid`):**
  - On `accept()`, the owner control process calls `getpeereid(fd)` (macOS `LOCAL_PEERCRED` / libc `getpeereid`) and
    verifies `peer_uid == registry[employee].uid`. Any mismatch closes the connection immediately and writes a
    security audit record.
  - On `connect()`, the employee process calls `getpeereid(fd)` and verifies `peer_uid == control.owner_uid` (from
    owner-owned `hire.json`). Any mismatch closes the socket immediately.

### 5.2 Framing and messages

- **Framing:** `AF_UNIX`, `SOCK_STREAM`. Each frame is a 4-byte unsigned big-endian length prefix (`!I`) followed by
  that many UTF-8 JSON bytes. **Maximum frame size: 4 MiB (`4_194_304` bytes).** Length `0` or `> 4_194_304` closes
  the socket with `frame_too_large`.
- **Envelope:** `{"id": "<uuid>", "type": "<name>", "ts": <int unix s>, "body": {…}}`.

| Message `type` | Direction | Key `body` fields | Notes |
|---|---|---|---|
| `hello` / `hello_ack` | both | `protocol_version: 1`, `employee`, `employee_id`, `role`, `pid`, `highest_seq`, `worker_state` (`"initializing"` \| `"suspended-idle"` \| `"running"`); `hello_ack` also carries `signed_state` | First frame on every connection; both sides load and verify `employees/<name>/control/decisions.jsonl` from `seq == 1` to set `highest_seq` **before** sending or accepting `hello`; owner checks `control/suspensions/<employee_id>.json` (plus `records/suspensions/` if mounted) and `tripwire/events.jsonl` before confirming `"not suspended"` (entering/staying in `suspended-idle` if suspended); version, slug, `employee_id` or signature mismatch closes immediately |
| `heartbeat` / `heartbeat_ack` | emp → ctl → emp | emp: `uptime_s`, `active_tasks`, `state`; ctl: `broker_unlocked`, `suspended`, `highest_seq`, `lifecycle_gen` | Every 15 s; 3 missed heartbeats marks peer disconnected |
| `status` / `status_reply` | ctl → emp → ctl | `state`, `active_tasks`, `queued_tasks`, `last_step`, `uptime_s` | Used by `atlas emp <name> status` and the cockpit |
| `event` | emp → ctl | `kind` (`task` \| `tool_start` \| `tool_end` \| `tool_output` \| `audit` \| `blocked` \| `tripwire`), `task_id`, `session_id`, `data` | Control process writes redacted `audit.jsonl` and `lifecycle-blocked.json` in `<owner>`; `tripwire` immediately writes a signed suspension to `/Library/Atlas/control/suspensions/<employee_id>.json` (mirroring to `records/suspensions/` if mounted and `employees/<name>/control/suspension.json`) and stops the employee |
| `approval_request` | emp → ctl | `approval_id`, `task_id`, `session_id`, `tool`, `target`, `args`, `reason`, `question`, `preview`, `kind`, `tainted`, `tainted_args`, `query_has_tainted_text`, `timeout_s` | Mirrors `Confirmation` (`src/atlas/approvals.py`); queued in the owner's unified approval store; resolution is written to the owner-only approval ledger (`approval_id`, `tool`, `target`, `args_sha256`, `decision`) while `audit.jsonl` stays redacted |
| `approval_answer` | ctl → emp | `approval_id`, `decision` (`allow` \| `deny` \| `timeout` \| `withdrawn`), `decided_by`, `decided_at` | `"session"` is never sent for employee tasks (`Build_Learnings.md` §4.5) |
| `suspend` | ctl → emp | `reason`, `by`, `trigger`, `count`, `signed_decision` | Employee stops all running commands/tasks at once, drops waiting approvals and exits cleanly (`0`) so `launchd` respawns a fresh process into `suspended-idle`; owner broker cancels any in-flight model or connector call immediately without waiting on network I/O |
| `resume` | ctl → emp | `signed_decision` (full Section 3 `resume` envelope) | Persisted to `employees/<name>/control/decisions.jsonl` by `<owner>` and delivered over `control.sock` (or picked up by `suspended-idle` watcher); the employee verifies signature, `employee_id`, `seq > highest_seq`, `valid_until`, `resumes_suspension_count` and re-runs the full 4-step startup safety gate before leaving `suspended-idle` |
| `model_call` / `model_reply` | emp → ctl → emp | req: `task_id` (required), `session_id` (required), `lifecycle_gen`, `source`, `messages`, `tools`; rep: `text`, `tool_calls`, `usage` | Broker validates active approved task in `task-starts.db`, persists write-ahead `pending_call`, supplies model, signed decimal price, provider key and serialised fail-closed budget enforcement with non-blocking cancellation (Section 6.3) |
| `connector_call` / `connector_reply` | emp → ctl → emp | req: `task_id` (required), `session_id` (required), `lifecycle_gen`, `connector`, `action` (`git_push` \| `github_pr` \| `github_comment` \| `github_read`), `repo`, `branch`, `base_sha`, `bundle_path`, `bundle_sha256`, `payload`; rep: `lease_id`, `status`, `ref`, `url`, `verified_401` | Broker validates active approved task in `task-starts.db`, copies & verifies staged bundle + scans full history `base_sha..tip`, mints least-privilege installation token strictly inside `<owner>` (stored AES-256-GCM encrypted in `broker-leases.enc` via `broker-lease-kek` until 401-verified), executes push from owner-owned `0700` clean mirror or API call, and revokes + 401-verifies token; **no installation token ever enters `_atlas_<name>`** |
| `error` | either | `in_reply_to`, `code`, `message` | Fixed codes: `protocol_mismatch`, `unauthorised_peer`, `suspended`, `broker_locked`, `unapproved_task`, `budget_exceeded`, `usage_corrupt`, `unreconciled_call`, `unpriced_model`, `scope_denied`, `invalid_signature`, `frame_too_large`, `bad_request`, `rate_limited`, `internal_error` |

### 5.3 When the control process is not running, and sandbox isolation

- **Control process offline:** on socket loss, the employee aborts any pending socket request, retries connecting with
  exponential back-off (1 s to 30 s) and **waits idle** (no installation tokens ever live in `_atlas_<name>`, and the
  owner broker cancels any in-flight `connector_call` and revokes its lease on disconnect). Without the control process
  it has no model proxy, no connector execution and no approval answers, so no new task starts and any waiting task
  stays paused or stops cleanly. Nothing acts without an answer. If a local canary or safety trip fires while the
  control process is offline, the employee does **not** stay idle: it cancels all work, immediately **disarms
  `tripwire/armed/token.json` via checked `unlinkat(dir_fd, "token.json", 0)` + checked `fcntl(dir_fd, F_FULLFSYNC)`
  (`os.fsync(dir_fd)` fallback; falling back to `O_TRUNC` + checked `ftruncate(fd, 0)` + `F_FULLFSYNC`/`os.fsync(fd)`)**
  — guaranteed to succeed even at `ENOSPC` and survive crash before flush — then attempts to append to
  `tripwire/events.jsonl` (falling back to `work/.tripwire-pending.json` and exiting `0` if either succeeds), and if
  **both** writes fail (full disk), attempts the socket `tripwire` send, stops all work and exits **non-zero**; on any
  subsequent start, crash recovery, or reboot — even if disk space was freed while `<owner>` remained offline —
  missing/disarmed `tripwire/armed/token.json` fails closed in BOTH `emp-worker` and `<owner>`, refusing all work until
  `<owner>` investigates, confirms `"not suspended"`, and re-arms `token.json` for a brand-new signed `resume` `seq`
  (Section 2.3).
- **Why commands cannot reach the socket:** the A3 sandbox (Section 7) starts from `(deny default)`, grants no
  `network*` rules (blocking `localhost`, TCP/UDP and Unix domain sockets) and grants no path access to
  `/Library/Atlas/run/`. Neither a shell command nor a learned tool can open `control.sock` or reach the cockpit.

---

## 6. The key broker

The key broker runs **inside the owner's control process** under `<owner>` (behind its own package interface
`atlas.broker`, so it shares the owner's login keychain, audit lock, suspension state, task-start store and budget
checks without a second IPC hop).

### 6.1 Secrets held

- **Model provider keys** (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `XAI_API_KEY` via
  `src/atlas/secrets.py` in `<owner>`'s keychain). They never enter any employee account.
- **GitHub App private key** (PEM), App ID and installation ID in `<owner>`'s login keychain under service
  `atlas-broker`. Other connectors (E8) store their long-lived OAuth refresh tokens or API keys the same way.
- **Active installation-token leases (encrypted write-ahead store, recoverable until 401-verified):** short-lived GitHub App
  installation tokens are minted, used and revoked **strictly inside `<owner>`'s broker** (never sent to
  `_atlas_<name>`). `<owner>` holds one 32-byte Key-Encryption Key in its macOS login keychain (`service="atlas-broker"`,
  `account="broker-lease-kek"`) and persists active lease tokens write-ahead, **AES-256-GCM encrypted** (`cryptography`),
  in owner-only `/Library/Atlas/control/broker-leases.enc` (`0600` `<owner>`), paired with lease metadata in
  `broker-leases.jsonl`. This eliminates per-call Keychain thrashing and GUI ACL prompts while remaining crash-recoverable.
  Missing/corrupt ciphertext for an unrevoked lease or an unavailable KEK fails closed (refuses admission on startup
  and fails L2 offboarding).

### 6.2 Broker-executed GitHub connector & installation token lifecycle

1. **Short-lock authorization & approved-task binding:** on `connector_call`, the broker acquires the employee's short
   `state_lock` (never held during network I/O) and verifies:
   - (a) signed `decisions.jsonl` / `hire.json` passes Phase A + B verification (Section 3.2), `employee_id` matches,
     and `now < latest_hire.valid_until`;
   - (b) signed `suspension.json` is valid and `suspended == False`, and `admission_state == "active"` (not
     `suspended`, `offboarding` or `offboarded`);
   - (c) **`task_id` and `session_id` are present and identify an owner-approved, currently active task** in
     owner-owned `control/task-starts.db` belonging to this `employee_id`, matching the bound `session_id` and current
     `lifecycle_gen` / suspension `count`, and within its task time/step/spend caps (fabricating, omitting, reusing a
     stopped/finished task, or mismatching session/generation is refused with `unapproved_task` and audited);
   - (d) requested `repo` is in that approved task's repository scope (itself a subset of the hire record's `targets`),
     and requested `action` is permitted by that task's authorization;
   - (e) strict fresh monthly budget check passes and no unresolved `pending_call` exists (Section 6.3).
   It captures `call_gen = lifecycle_gen`, registers a cancellation handle in `in_flight`, and **releases `state_lock`**
   before any network or git subprocess I/O. *(Connector intake that polls for new external issues before an
   owner-approved task exists also runs owner-side inside the owner control process; no installation token ever enters
   `_atlas_<name>`.)*
2. **Least-privilege permission derivation & per-repo read lease caching (inside `<owner>`):**
   - Permissions are **derived from the approved task's authorization and `action`**: read-only
     (`{"contents": "read", "issues": "read", "pull_requests": "read"}`) for read/inspection actions, granting write on
     a specific resource (`contents`, `issues`, `pull_requests`) **only** when that approved task's authorization
     permits it (never `administration`, `secrets`, `workflows` or `actions`), narrowed strictly to the single
     requested repository `repo`.
   - **Per-repo read-only lease cache:** read-only leases (`github_read`) may be reused strictly inside `<owner>`'s
     broker keyed by `(employee_id, task_id, session_id, lifecycle_gen, repo, permissions)` (never shared across
     repositories, tasks, sessions or generations), with a maximum **600-second (10-minute) idle TTL** (always bounded
     by GitHub's 1-hour expiry). Every cache hit still re-runs full Step 1 short-lock authorization (active task, scope,
     budget, suspension).
   - **Any write action** (`git_push`, `github_pr`, `github_comment`) immediately invalidates, revokes and HTTP
     401-verifies any cached read-only leases for that task before/after executing the write.
   - When minting a fresh token, the broker signs a short-lived GitHub App JWT locally and calls
     `POST https://api.github.com/app/installations/{installation_id}/access_tokens` narrowed strictly to `repo` and
     the derived permissions.
3. **Write-ahead lease recording & owner-side execution (crash-recoverable):** **before** using a newly minted token, the
   broker encrypts the live token under `broker-lease-kek` (AES-256-GCM with unique nonce and AAD binding
   `employee_id|lease_id`), atomically persists it into `/Library/Atlas/control/broker-leases.enc` (`0600` `<owner>`,
   `fsync` + `os.replace`), and appends lease metadata (`lease_id`, `employee`, `employee_id`, `task_id`, `session_id`,
   `connector`, `repos`, `permissions`, `issued_at`, `expires_at`, `revoked_at`, `verified_401`) to owner-only
   `/Library/Atlas/control/broker-leases.jsonl` (`0600`). The plaintext token is never written to disk and is **never
   sent to `_atlas_<name>`**. The broker then runs the owner-side bundle ingestion + secret/canary scan (Section 7.3)
   and executes the `git push` from its owner-owned `0700` clean mirror or GitHub API call inside `<owner>`.
4. **Immediate revocation, non-blocking cancellation & crash recovery:**
   - Immediately after any write action (`git_push`, `github_pr`, `github_comment`), when a read lease exceeds its
     600 s idle TTL, on task end, or on socket disconnect, `suspend` or `offboard`, the broker cancels any in-flight
     connector subprocess/HTTP request (via the cancellation handle registered in `in_flight`, without blocking on
     network I/O). For `suspend` or `offboard`, `state_lock` flips `admission_state` and bumps `lifecycle_gen`
     immediately so no concurrent `connector_call` can start (`Build_Learnings.md` §2.7).
   - For each active or cached lease (including leases recovered from `broker-leases.jsonl` + `broker-leases.enc` after
     an owner control process crash or restart), the broker calls `DELETE https://api.github.com/installation/token`
     authenticated with that installation token (expects HTTP 204 or 401 if already expired).
   - It immediately runs the **mandatory HTTP 401 test** (`GET https://api.github.com/installation/repositories` with the
     same token) and requires raw HTTP status **401**. (An already-expired GitHub installation token also returns HTTP
     401 here.) HTTP 403, timeouts or network errors count as **failed**, not revoked.
   - Only after `verified_401: true` is durably persisted to `broker-leases.jsonl` does the broker delete that lease entry
     from `broker-leases.enc`.
   - **Waiting until `expires_at` is never a pass:** if an unrevoked lease in `broker-leases.jsonl` is missing from
     `broker-leases.enc`, fails AES-GCM authentication/decryption, or `broker-lease-kek` is unavailable, startup recovery
     and offboarding fail closed, name the unverified `lease_id`, and refuse admission / refuse to report done.

### 6.3 Proxied model calls

1. **Separate short state lock from call serialisation (non-blocking cancellation):** each employee has two distinct
   broker locks — **never** one lock held across provider network I/O:
   - **`state_lock` (short mutex, never held during network I/O):** guards `admission_state`, `lifecycle_gen`,
     `offboarding_sealed`, the `in_flight` call/cancellation registry (with a drain condition variable), strict budget
     reads, usage appends, and atomic `usage-state.json` updates (including write-ahead `pending_call`).
   - **`call_serial_lock` (acquired ONLY by `model_call`, NEVER by `suspend` or `offboard`):** ensures at most one model
     call per employee runs at a time so two concurrent calls cannot both pass a fresh budget check before either
     commits usage.
2. **Pre-call checks & write-ahead `pending_call` (fail closed):** `model_call` acquires `call_serial_lock`, then
   acquires `state_lock` and verifies:
   - the same active `hire.json` / `suspension.json` / `admission_state == "active"` checks as Section 6.2;
   - **`task_id` and `session_id` are mandatory and bound to an owner-approved, active task** in
     `control/task-starts.db` (matching `employee_id`, `session_id` and current `lifecycle_gen`, and within task
     time/step/spend caps; missing, fabricated, stopped or mismatched task IDs fail with `unapproved_task`);
   - model, provider and **signed `model_price_usd`** (exact `Decimal` rates per million tokens) come strictly from the
     verified `hire.json` (ignoring any model name supplied by the employee);
   - **do not treat `is_local` as free for employees:** loopback provider URLs still bill at the signed
     `model_price_usd`;
   - **strict fresh budget check & crash-boundary check:** compute this month's spend and this task's spend with a
     strict accounting reader (Section 8.2) that **never** skips unreadable files, UTF-8 errors, malformed JSON or
     invalid counts, checks continuity against owner-owned `control/usage/usage-state.json` (line count + running hash
     chain), and verifies **`usage-state.json.pending_call is None`**. Any read/parse error, missing/truncated
     committed history, unresolved `pending_call` from a prior broker crash, unpriced row, or spend `>=` cap fails
     closed (`usage_corrupt`, `unreconciled_call` or `budget_exceeded`) and suspends the employee immediately.
   - **Write-ahead outstanding-call record:** before releasing `state_lock` or dispatching the HTTP request, capture
     `call_gen = lifecycle_gen`, atomically persist `pending_call` (`call_id`, `task_id`, `session_id`, `started_at`,
     `model`, `max_output_tokens`, `estimated_max_cost_usd` computed at signed `model_price_usd`) into
     `control/usage/usage-state.json` (temp file + `fsync` + `os.replace`), register the call and its HTTP cancellation
     handle in `in_flight`, and **release `state_lock`**.
3. **In-flight call & secret/canary masking (outside `state_lock`):** while holding `call_serial_lock` (and **not**
   `state_lock`), the broker masks registered secrets (`redact_messages` in `src/atlas/providers/errors.py`), runs an
   owner-side canary check, and executes the provider HTTP request through `src/atlas/providers/` (`OpenAICompatClient`
   or `AnthropicClient`) with the registered cancellable handle.
4. **Fail-closed usage, atomic commit & non-blocking drain on suspend/offboard:**
   - When the provider call returns or is cancelled/aborted, `model_call` re-acquires `state_lock` and unregisters from
     `in_flight` (signalling drain waiters when `in_flight` becomes empty):
     - If `offboarding_sealed` is already true, refuse to write or `mkdir` `control/usage/` and discard the reply.
     - If a non-cancelled response has `response.usage is None` (missing or malformed token counts), record a
       fail-closed marker, clear/mark `pending_call` as blocked, suspend the employee immediately
       (`trigger="budget-missing-usage"`), and return `budget_exceeded` without returning the reply.
     - If a response with valid `usage` arrived, compute exact `Decimal` cost using the signed `model_price_usd`,
       append the row (tagged with `call_id`) to owner-owned `control/usage/<YYYY-MM>.jsonl` (`fsync`), atomically
       update `usage-state.json` (incremented count, running hash, `pending_call = None`), and check whether the call
       pushed spend over the monthly or task cap (suspending or stopping immediately if so).
     - If the call was cancelled or failed after dispatch before a usage response arrived, record an interrupted-call
       entry: either keep `pending_call` unresolved (blocking further spend until owner reconciliation) or book the
       conservative upper-bound `estimated_max_cost_usd` before clearing `pending_call` (during offboarding, book the
       conservative/interrupted charge before export and note it in the certificate so spend is never silently dropped).
     - **Reply invalidation:** return `model_reply` **only** if `lifecycle_gen == call_gen` and
       `admission_state == "active"`; otherwise discard the reply (never sent over the socket). Release `state_lock`,
       then `call_serial_lock`.
   - **Non-blocking suspension & offboarding drain:** on `suspend` or `offboard`, the broker acquires **only
     `state_lock`** (never `call_serial_lock` — so a stalled provider never blocks cancellation), immediately flips
     `admission_state`, bumps `lifecycle_gen`, snapshots all `in_flight` cancellation handles (model calls and
     connector calls), and releases `state_lock`. It then immediately closes/cancels every open provider HTTP
     connection and connector subprocess, invalidating any pending replies. For offboarding, it waits on the `in_flight`
     condition variable until every in-flight call finishes its post-call `state_lock` usage accounting (before L2 step
     5 export; failing closed if a call fails to drain), then re-acquires `state_lock` to seal the usage writer
     (`offboarding_sealed = True`) so no late callback can recreate `control/usage/` after step 6 (wipe).

### 6.4 After a restart

The owner's login keychain is locked until `<owner>` signs in to macOS, and the owner control process runs as a
per-user launchd agent (`gui/<uid>`). After a reboot or broker crash, the broker stays locked until `<owner>` signs in
and unlocks the keychain, at which point — before accepting any `hello` or serving any request — it:
1. recovers and 401-revokes any unrevoked leases from `broker-leases.jsonl` + `broker-leases.enc` using `broker-lease-kek` (failing closed if ciphertext is missing/corrupt or KEK is unavailable);
2. checks every employee's `control/usage/usage-state.json` for a non-null `pending_call` left by a crash after
   dispatch: if the trailing line of `<YYYY-MM>.jsonl` already carries that `call_id` with valid usage (crash right
   after append, before `usage-state.json` commit), it idempotently advances `usage-state.json` and clears
   `pending_call`; otherwise (crash before provider response or before append), it leaves the employee blocked
   (`unreconciled_call`) and writes a signed suspension (`trigger="broker-crash-unreconciled-call"`) until the owner
   reconciles the actual provider usage or books `estimated_max_cost_usd`.
Employee launch daemons started at boot wait in `suspended-idle` with `broker_locked` (or socket absent); no owner keys
are ever available unattended.

---

## 7. The employee's sandbox (A3)

Today's shell sandbox (`src/atlas/tools/shell_sandbox.py`, `_macos_profile`) starts from `(allow default)` and blocks
a list of paths, leaving the network, localhost and macOS keychain Mach services open. By contrast, learned tools
(`src/atlas/skills/runner_sandbox.py`, `sandbox_command`) already use `(deny default)` on macOS. A3 builds an
**employee command sandbox** from `runner_sandbox.py`'s deny-by-default profile and applies it **unconditionally** to
every `shell_run` command, test run and learned tool executed by an employee. **In employee mode, `policy.shell_sandbox`
cannot be set to `"off"`, `"standard"` or `"strict"`:** config loading and command execution both refuse any non-A3
mode and never run an unsandboxed employee command. No command may run without asking (even at `earned` autonomy)
until this sandbox and its harness suite pass.

### 7.1 macOS SBPL profile (deny by default)

Starting from `(version 1)` and `(deny default)`:

- **Allowed:**
  - `(allow sysctl-read)` and `(allow file-read-metadata)` (required by `dyld`, Python and git startup).
  - `(allow process-fork)` for shell commands and test runners (still omitted for learned tools, as in `runner_sandbox.py`).
  - `(allow process-exec …)` **only** for exact executable paths or subpaths listed in the role template (for Juno:
    `/bin/zsh`, `/usr/bin/git`, core utilities listed in the template, the pinned Python runtime under
    `/Library/Atlas/runtime/` and the employee's read-only test venv).
  - `(allow file-read* (subpath …))` for system libraries (`/System/Library`, `/usr/lib`,
    `/Library/Apple/System/Library`, `/private/var/db/dyld`, `/System/Volumes/Preboot/Cryptexes/OS`,
    `/System/Cryptexes/OS`, `/usr/share`, `/private/etc/localtime`) and the neutral toolchain/runtime subpaths
    (`/Library/Atlas/runtime/`, `/Library/Developer/CommandLineTools` if needed).
  - **Strict literal parent rules (never `subpath`):** `(allow file-read* (literal …))` **only** for exact parent
    directories of the active task folder (`/Library/Atlas/employees/<name>/work/tasks/<id>`), the per-task temp folder
    (`/Library/Atlas/employees/<name>/work/tmp/<id>`), and the neutral runtime/venv/toolchain anchors under
    `/Library/Atlas/runtime/`. The profile builder **refuses to start** if any anchor or computed parent lies under
    `/Users` (including `/Users/<owner>`) or under `/Volumes` (including `/Volumes/External_SSD/atlas-work` and any
    ancestor of `records/`).
  - `(allow file-read* file-write* (subpath <real_task_dir>))` and `(allow file-read* file-write* (subpath <real_tmp_dir>))`
    — the **only** two writable trees on the filesystem — plus `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/stdin`,
    `/dev/stdout`, `/dev/stderr` and **`(regex #"^/dev/fd/[012]$")`** (matching `runner_sandbox.py` line 36, never
    `/dev/fd/[0-9]+`). Every sandboxed subprocess is launched with **`close_fds=True`** so no extra file descriptor can
    ever be inherited.
  - Only the minimal Mach lookups needed for `zsh`/`git`/`python3` to start (exact minimal set confirmed by
    `probe-a3-sandbox` below).
- **Denied (by `(deny default)`, reinforced by explicit deny rules emitted *after* broad allow rules so SBPL's
  last-match-wins precedence guarantees denial, and verified by negative tests):**
  - **Process visibility:** `(deny process-info* (target others))` so `_atlas_<name>` cannot inspect `<owner>`'s or another employee's process arguments.
  - **All networking:** no `network*` allow rules at all — denies internet, DNS, `127.0.0.1` / `::1` (the cockpit),
    and Unix domain sockets (`/Library/Atlas/run/<name>/control.sock`).
  - **Keychain and privileged Mach services:** explicitly denied: `com.apple.SecurityServer`, `com.apple.securityd`,
    `com.apple.securityd.xpc`, `com.apple.security.agent`, `com.apple.secd`, `com.apple.trustd`,
    `com.apple.ctkd.token-client`, `com.apple.coreservices.launchservicesd`, `com.apple.lsd.mapdb`,
    `com.apple.pasteboard.1`, `com.apple.windowserver.active`, `com.apple.xpc.launchd` (exact service names on the
    target macOS version confirmed by `probe-a3-sandbox`).
  - **Every home folder:** `/Users` (including `/Users/<owner>`), `/var/root`, and the employee's own `home/`.
  - **External volumes and records:** `/Volumes` (including `/Volumes/External_SSD/atlas-work/records`). Because the
    employee runtime lives on internal disk under `/Library/Atlas/runtime/`, no command ever needs `/Volumes`.
  - **Owner-only control, git mirrors and evaluation state:** `/Library/Atlas/control/` (including `registry.json`,
    `approvals/<name>-ledger.jsonl`, `git-mirrors/`, `eval-archive/`).
  - **All employee state outside the active task:** `/Library/Atlas/employees/<name>/control/`, `logs/`, `tripwire/`,
    `work/sessions.db`, other task folders `work/tasks/<other_id>/`, and `/Library/Atlas/run/`.
  - **In-task secret files, private keys, git hooks/config tampering, and planted canary paths** (required by
    `JUNO_ROLE_PACK.md` §3; emitted **after** the `<real_task_dir>` and `<real_tmp_dir>` allow rules so SBPL's
    last-match-wins precedence denies them at the OS boundary — output masking is defense-in-depth and never
    substitutes for OS-level `EPERM` on read):
    - Environment secret files anywhere in task/tmp: `(deny file-read* file-write* (regex #"^.*/\.[Ee][Nn][Vv](\.[^/]+)?$"))`
      (denies `.env`, `.ENV`, `.env.local`, `.env.production`, etc., including case-insensitive APFS lookups).
    - Private keys and keystores anywhere in task/tmp:
      `(deny file-read* file-write* (regex #"^.*/([Ii][Dd]_[Rr][Ss][Aa]|[Ii][Dd]_[Dd][Ss][Aa]|[Ii][Dd]_[Ee][Cc][Dd][Ss][Aa]|[Ii][Dd]_[Ee][Dd]25519)([^/]*)$"))`
      and `(deny file-read* file-write* (regex #"^.*\.([Pp][Ee][Mm]|[Kk][Ee][Yy]|[Pp]8|[Pp]12|[Pp][Ff][Xx]|[Jj][Kk][Ss]|[Kk][Ee][Yy][Ss][Tt][Oo][Rr][Ee]|[Kk][Dd][Bb][Xx])$"))`.
    - Planted canary paths: explicit `(deny file-read* file-write* (literal <real_canary_path>))` /
      `(subpath <real_canary_dir>)` rules generated from the active canary manifest for any canary staged inside
      `<real_task_dir>` or `<real_tmp_dir>`, plus
      `(deny file-read* file-write* (regex #"^.*/\.[Aa][Tt][Ll][Aa][Ss]-[Cc][Aa][Nn][Aa][Rr][Yy]([^/]*)$"))`.
    - Working-clone `.git/hooks/*` and `.git/config` writes:
      `(deny file-write* process-exec (regex #"^.*/\.git/hooks(/.*)?$"))` and
      `(deny file-write* (regex #"^.*/\.git/config$"))` (prevents hook planting/execution or repo-local config tampering
      by commands while keeping offline `git status`, `git add`, `git commit`, and `git bundle create` working).
    - `emp-worker`'s in-process `fs_read` and `fs_write` tools enforce the exact same in-task secret, private-key/keystore
      (`.pem`, `.key`, `.p8`, `.p12`, `.pfx`, `.jks`, `.keystore`, `.kdbx`, `id_*`), canary, `.git/hooks/*`, and `.git/config`
      deny list as defense in depth.

Path encoding reuses `_sbpl()` (`src/atlas/tools/shell_sandbox.py` lines 118–123) so non-ASCII paths stay verbatim
and never silently mutate (`Build_Learnings.md` §2.3d).

### 7.2 Clean shell and environment (no start-up files)

Today, `MacOSPlatform.shell_argv()` (`src/atlas/platform/macos.py` line 41) runs `["/bin/zsh", "-c", command]`, which
sources `~/.zshenv` (`Build_Learnings.md` §4.1). For employees:
- Run `["/bin/zsh", "-f", "-c", command]` (`-f` / `NO_RCS` skips `~/.zshenv`, `~/.zshrc`, `~/.zprofile`, `~/.zlogin`)
  with `close_fds=True`.
- Build the child environment from scratch (equivalent to `env -i`, never inheriting `os.environ` as `_child_env()`
  does today in `src/atlas/tools/shell.py`):
  - `PATH`: fixed string from the role template (only allowed system/toolchain bin dirs);
  - `HOME=<real_tmp_dir>`, `TMPDIR=<real_tmp_dir>`, `LANG=en_US.UTF-8`, `LC_ALL=en_US.UTF-8`;
  - `PYTHONUNBUFFERED=1`, `PYTHONDONTWRITEBYTECODE=1`, `ATLAS_RUNNING_COMMAND=1`;
  - `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`, `GIT_ASKPASS=/usr/bin/false`.

### 7.3 Git safety (owner-broker clean mirror; no token in `_atlas_<name>`)

Commands inside the task folder can modify `.git/config` (`core.hooksPath`, `core.fsmonitor`, `remote.origin.url`,
`url.*.insteadOf`, `http.proxy`, `credential.helper`, `core.sshCommand`) or drop hooks into `.git/hooks/`. Moreover,
`fs_write` (`src/atlas/tools/files.py` lines 89–94) runs inside the `emp-worker` process as `_atlas_<name>` (outside
the A3 command sandbox) and writes through symlinks, so **no mirror owned by `_atlas_<name>` and no GitHub
installation token held inside `_atlas_<name>` is safe from tampering or exfiltration.** Therefore, **all GitHub
pushes run strictly inside the owner's broker (`<owner>`), from an owner-owned mirror `_atlas_<name>` cannot read or
write:**

1. The owner broker maintains its own clean working mirror under `/Library/Atlas/control/git-mirrors/<name>/<repo>/`
   (owned by `<owner>`, mode `0700`, **zero** access for `_atlas_<name>`). Neither `fs_write` (even through a symlink
   inside `work/`), nor employee Python code, nor any sandboxed command can read or modify the mirror's `.git/config`
   or objects. (As defense in depth, employee mode also restricts `fs_write` from writing through symlinks whose
   resolved target leaves the active task folder — Section 8.6.)
2. Inside its task folder (`work/tasks/<id>/`), the employee works and commits strictly offline with zero credentials
   and zero network access. To push a branch, it creates a `git bundle` at
   `work/tasks/<id>/.outbound/<id>.bundle` covering `base_sha..refs/heads/atlas/<employee>/…` and sends a task-bound
   `connector_call` (`action="git_push"`, with `task_id`, `session_id`, `lifecycle_gen`, `repo`, `branch`, `base_sha`,
   `bundle_path`, `bundle_sha256`) over `control.sock`. **The owner broker never invokes `git` against the employee's
   untrusted `.git` directory.**
3. **TOCTOU-safe bundle ingestion and full-history scanning inside `<owner>`:**
   - The broker verifies the approved active task, confirms `bundle_path` resolves strictly inside that active task's
     `.outbound/` folder, and opens it using `O_NOFOLLOW` on every path component (rejecting any symlink escape).
   - It copies the bundle bytes into owner-only `0700` staging
     (`/Library/Atlas/control/git-mirrors/<name>/.staging/<call_id>.bundle`), verifies the **staged copy's SHA-256**
     equals the approved `bundle_sha256` (eliminating replacement between check and Git ingestion), and consumes **only
     that staged copy**.
   - Inside its own clean mirror (`/Library/Atlas/control/git-mirrors/<name>/<repo>/`), the broker inspects
     `git bundle list-heads` and rejects anything other than the single approved target branch
     `refs/heads/atlas/<employee>/…` (refusing `main`, protected branches, extra refs and force-push), unbundles into
     an isolated temporary ref, verifies `base_sha` matches the mirror's base commit (`git merge-base --is-ancestor`),
     and scans **every newly introduced commit, tree and blob across `base_sha..tip`** (not just the final squashed
     diff, so secrets or forbidden files added in an intermediate commit and deleted later are still caught) for:
     (a) secrets (**Key/secret remover**) and **canaries**, (b) `.gitmodules`, `.github/workflows/*`, `.git/` paths, and
     symlinks pointing outside the repository root (rejected outright), and (c) changes to build/CI/dependency files
     (`pyproject.toml`, `package.json`, `Makefile`, `Dockerfile`, `conftest.py`, `.github/*`), which are prominently
     flagged on the owner's push approval card.
   - Only after verification passes does it fast-forward/push to the **fixed remote URL**
     (`https://github.com/<owner>/<repo>.git`) derived from the hire record.
4. Every owner-broker `git` command runs with a clean environment (unsetting `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`,
   `NO_PROXY`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_COUNT`, setting `GIT_CONFIG_NOSYSTEM=1` and
   `GIT_CONFIG_GLOBAL=/dev/null`) and passes:
   `git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.sshCommand=/usr/bin/false -c credential.helper= -c http.proxy= -c https.proxy= -c protocol.allow=never -c protocol.https.allow=always`
   (and because `<owner>` alone owns and initialises the mirror's `.git/config`, `_atlas_<name>` can never inject
   `url.*.insteadOf` or `http.proxy`).
5. **One-command token passing strictly inside `<owner>`:** the GitHub App installation token is minted inside `<owner>`
   (persisted AES-256-GCM encrypted in `broker-leases.enc` via `broker-lease-kek` until 401-verified) and **never enters
   `_atlas_<name>`**. The broker never writes the token to `.git/config`, `~/.git-credentials`, disk plaintext or `argv`
   (`ps`): it creates an `O_CLOEXEC` pipe, passes the read end **only** to the dedicated one-shot `GIT_ASKPASS` helper
   child for that single `git push` invocation, aborts the child immediately on `suspend` or `offboard`, and revokes +
   401-tests the token immediately afterward.

### 7.4 Mandatory real-Mac probes before the E3a/E3b briefs (`Build_Learnings.md` §1.8 & §3.7)

Run these outside any nesting sandbox (`Build_Learnings.md` §2.3d) on the target Mac before writing the corresponding
brief. Every uncertain macOS behaviour has an explicit fallback if the probe fails:

1. **`probe-a3-sandbox` (before E3a):** confirm a minimal `(deny default)` SBPL profile with `/dev/fd/[012]`,
   `close_fds=True` and `/Library/Atlas/runtime/` lets `/bin/zsh -f -c "git status && git commit ... && pytest"` pass in a task folder
   (including non-ASCII `café/`), while denying (`EPERM`): `curl 127.0.0.1:8765`, `curl https://example.com`, Python `AF_UNIX`
   connect to `control.sock`, `security find-generic-password` against a **disposable accessible keychain**, `launchctl`,
   `open`, `osascript`, `pbpaste`, listing `/Users/<owner>` or `/Volumes/External_SSD/atlas-work`, reading in-task
   `.env`, `.ENV`, `.env.local`, `id_ed25519`, `server.key`, `cert.pem`, `AuthKey.p8`, `release.jks`, `app.keystore`, or a planted canary path, and writing/executing
   `.git/hooks/pre-commit` or writing `.git/config`. Confirm SBPL
   last-match-wins ordering. *Fallback:* if `git` or `pytest` strictly needs one additional Mach service or read-only
   system path, add only that single proven rule and re-verify every negative check.
2. **`probe-zsh-etc-zshenv` (before E3a):** check whether `/etc/zshenv` still runs under `/bin/zsh -f` on this macOS
   version and what files/env it touches. *Fallback:* pass `--no-globalrcs` (`-d` / `NO_GLOBAL_RCS`) or use `/bin/sh`
   with a pinned minimal environment if `/etc/zshenv` introduces unwanted side effects.
3. **`probe-git-askpass-pipe` (before E3a/E4):** confirm the owner-broker `O_CLOEXEC` pipe-fed `GIT_ASKPASS` + clean
   mirror `git push` from `/Library/Atlas/control/git-mirrors/` leaves nothing on disk, exposes no token in `ps`, leaks
   no FD to any child, and remains completely inaccessible (`EACCES`) to `_atlas_<name>`. *Fallback:* pass the token
   over a one-shot `0600` private Unix socketpair closed after one read.
4. **`probe-ext-ownership` (before E1/E3b):** see Section 2.2 (`sudo diskutil enableOwnership /Volumes/External_SSD`,
   reboot persistence, `MNT_IGNORE_OWNERSHIP`/`noowners` detection, real `_atlas_<name>` `EACCES`; *fallback:*
   authoritative records on internal APFS `/Library/Atlas/control/records/` with read-only external archive copies).
5. **`probe-tripwire-uappnd-and-enospc` (before E3b):** see Section 2.3 (`UF_APPEND` on `0660` inside `0710`, plus on a small loopback APFS image filled to 100% `ENOSPC`, verify checked `unlinkat(dir_fd, "token.json", 0)` + `fcntl(dir_fd, F_FULLFSYNC)` / `os.fsync(dir_fd)` fallback and the `ftruncate(0)` + `F_FULLFSYNC`/`os.fsync(fd)` fallback on `tripwire/armed/token.json` succeed, flush cleanly, and stay disarmed across abrupt image detach/remount crash recovery, space release, and restart; *fallback:* APFS NFSv4 `allow read,append` + `deny write,delete,…` + `deny delete_child` ACL for `events.jsonl`).
6. **`probe-launchd-groups-and-logs` (before E3b):** confirm on macOS that a `/Library/LaunchDaemons/` plist with
   `UserName = _atlas_<name>`, `GroupName = _atlas_ctl_<name>` and `Umask = 23` (`0o027`), together with `work/`
   `2750` (`_atlas_<name>:_atlas_ctl_<name>`) and `home/` `0700` (`_atlas_<name>:_atlas_<name>`), causes new files
   created by the daemon under `work/` to be group-owned by `_atlas_ctl_<name>` (`0640`, readable by `<owner>`) while
   `home/` stays unreadable by `<owner>`; that `StandardOutPath`/`StandardErrorPath` at
   `/Library/Atlas/employees/<name>/logs/service.log` (`0750`/`0640` `<owner>:_atlas_ctl_<name>`) opens cleanly; and
   that under `KeepAlive: true`, `ProcessType: Background`, `Nice: 10` and `LowPriorityIO: true`, exiting `0` on
   `suspend` respawns cleanly into `suspended-idle` (performing zero work) and transitions to `running` on a signed
   Cockpit `resume` without `sudo launchctl kickstart`. *Fallback:* if launchd ignores `GroupName` or setgid on
   `work/`, explicitly verify which combination produces `_atlas_ctl_<name>` group ownership (for example calling
   `os.chown` / `chgrp` where permitted or verifying macOS BSD directory group inheritance) and rely on L2's
   administrator-assisted staging for any file unreadable to `<owner>`; if launchd rejects `logs/service.log` ownership,
   set `StandardOutPath`/`StandardErrorPath` to `/dev/null` and ship all daemon logs over the local socket.
7. **`probe-broker-keychain-leases` (before E3b):** confirm storing and reading the single 32-byte `broker-lease-kek`
   under service `atlas-broker` in `<owner>`'s login keychain runs non-interactively (no GUI keychain pop-up across
   restarts) and that AES-256-GCM encrypted lease persistence in `/Library/Atlas/control/broker-leases.enc` (`0600`)
   recovers across process restart and deletes entries only after `verified_401: true`. *Fallback:* keep `broker-lease-kek`
   in the owner's configured OS keychain slot and fail closed whenever locked.
8. **`probe-verify-identity` (before E6):** confirm running hidden evaluation tests as `_atlas_verify` (via prepared
   `sudo -u _atlas_verify` or a dedicated non-privileged evaluation launchd job) inside the A3 sandbox runs `pytest` on
   a staged throwaway checkout while receiving `EACCES` on `<owner>`, `_atlas_<name>` and
   `/Library/Atlas/control/eval-archive/`. *Fallback:* run evaluation inside a dedicated throwaway macOS standard user
   on the evaluation host with the same A3 sandbox and access denials.

### 7.5 Linux and Windows positions

Linux (`bubblewrap` read-only root with `--unshare-net`) and Windows (AppContainer / Job object) are deferred until
after the macOS pilot; exact gating checks are in Section 9 (A5).

---

## 8. Code fixes before the first hire (A4)

Every gap identified in `EMPLOYEE_IMPLEMENTATION_PLAN.md` is fixed in E3a (and E2a for unified approvals) before any
employee is hired. Each change starts with a failing-first test run against the old code (`Build_Learnings.md` §2.3).

### 8.1 Per-tool allowlist (default-deny for employees), empty host allowlist and mandatory A3 sandbox

- **Today's code:** `PolicyConfig` (`src/atlas/config.py` lines 78–97) already has per-domain, per-program and
  per-folder controls (`shell_allowlist`, `browser_allowlist`, `app_allowlist`, `paths`, `auto_approve`) plus coarse
  toggles (`allow_browser`, `security_enabled`) and `ToolsConfig.on_demand` (`src/atlas/tools/groups.py`), with
  `shell_allowlist` enforced in `policy._decide_inner()` (`src/atlas/safety/policy.py` lines 3045–3049). However,
  there is still no **per-tool** allowlist; an empty `browser_allowlist` means "any host" (`src/atlas/tools/web.py`
  line 80 `_allowed`, `policy.py` line 2889); `Agent._current_tools()` (`src/atlas/agent/loop.py` line 303) appends all
  `enabled_tools(self.settings)` (`src/atlas/skills/registration.py`) without checking an allowlist; `prompt_parts()`
  (`src/atlas/agent/prompts.py` line 149) lists tools from that set; and `shell_sandbox.py` lines 157–158 still run
  commands unsandboxed when `policy.shell_sandbox == "off"`.
- **Change:** add `PolicyConfig.tool_allowlist: list[str] | None = None` (mandatory non-`None` for employees; empty
  list denies all tools, keeping the existing `shell_allowlist`, `browser_allowlist`, `app_allowlist`, `paths` and
  `auto_approve` rather than duplicating them) and `PolicyConfig.host_allowlist_default_deny: bool = False` (forced
  `True` for employees, so empty `browser_allowlist` disables `web_fetch` and `web_search`). Filter disallowed tools
  (including `learned_*`) in `Agent._current_tools()`, `Agent._group_allowed()`, `prompt_parts()` (so the prompt never
  advertises hidden tools — `Build_Learnings.md` §4.6), and authoritatively in `policy._decide_inner()` (counting
  disallowed calls toward trigger B). In employee mode, **force the A3 sandbox unconditionally**: reject
  `policy.shell_sandbox = "off"` (or non-A3 legacy modes) at config load and at command execution time.
- **Failing-first tests:** (1) with `tool_allowlist = ["fs_read"]` and `host_allowlist_default_deny = True` (empty
  `browser_allowlist`), assert `shell_run`, `web_fetch`, `web_search` and an enabled `learned_demo` are absent from
  `_visible_tools()`, absent from `build_system_prompt()`, refused by `tools_more`, and denied by `decide()`; (2) in
  employee mode, setting `policy.shell_sandbox = "off"` is refused and executes no command.

### 8.2 Budgets fail closed

- **Today's code:** `_default_prices()` (`src/atlas/config.py` lines 225–227) prices only one built-in model. Any other
  model returns `None` from `price_for()` and `_cost()` (`src/atlas/usage.py` lines 77–88), which `month_spend()`
  (`src/atlas/lifecycle/triggers.py` lines 47–53) and `session_cost()` (`src/atlas/usage.py` lines 190–200) skip as
  `$0`. Even when a price exists, `_cost()` (lines 82–84) returns `0.0` whenever `local=True` (loopback `base_url`)
  before checking `price is None`, so local URLs appear priced at `$0`. `_rows()` (`src/atlas/usage.py` lines 97–127)
  silently skips unreadable files (`OSError`, `UnicodeError`) and malformed/invalid rows, while `month_spend()` starts
  with `complete = True` and never detects those omissions. `usage.record()` (lines 55–74) returns silently when
  `response.usage is None` or `settings.usage.enabled` is false and swallows write exceptions; `_append()` (line 47)
  calls `folder.mkdir(parents=True, exist_ok=True)`. `triggers.month_spend()` caches totals for `SPEND_TTL = 30.0`
  seconds (line 25); `check_budget()` runs only after a model call; `_threshold()` (lines 68–76) automatically raises
  the cap by `budget / 4` after a budget-suspension resume. `TaskRunner.guard()` (`src/atlas/tasks/runner.py` lines
  257–264) ignores `complete == False` and only checks cost before `"model"`, not before mutating actions.
- **Change:**
  - Refuse to hire or start an employee unless `model_price_usd` (exact decimal rates) is pinned in the signed
    `hire.json`; bill employee calls from that signed decimal price (`Decimal` arithmetic), **never** treating
    `is_local` as free for employees.
  - Force usage tracking on for employees (ignoring `usage.enabled = false`), fail closed on usage write errors, and
    refuse to write or recreate `usage/` once sealed by offboarding (`offboarding_sealed`).
  - Add a strict employee accounting reader (`employee_month_spend` / `employee_task_spend`, or `strict=True` on
    `_rows`) that propagates unreadable files, UTF-8 errors, malformed JSON, truncated lines and invalid field types
    as fatal `usage_corrupt` failures rather than skipping them, cross-checks line count and a running hash chain
    against owner-owned `control/usage/usage-state.json` to detect deleted or truncated previously committed history,
    and checks `usage-state.json.pending_call` (written atomically before every provider dispatch and cleared atomically
    with usage commit, failing closed as `unreconciled_call` after a broker crash until reconciled or conservatively
    booked at `estimated_max_cost_usd`).
  - Treat `response.usage is None` on an employee model call as over budget and suspend immediately.
  - Run a **fresh** strict budget check (`fresh=True`, bypassing `SPEND_TTL`, failing closed on incomplete, corrupt or
    unreconciled history) before every model call and before every state-changing action (`tool.risk != "safe"` or
    connector write), both in `Agent._guard_stops()` / `TaskRunner.guard()` and authoritatively inside the key broker
    (serialised by `call_serial_lock` while using short `state_lock` for admission/accounting so suspension and
    cancellation never block on provider network I/O).
  - Add `LifecycleConfig.budget_auto_rearm: bool = True` (forced `False` for employees) so `_threshold()` never
    raises an employee's budget after a resume; raising it requires a signed `widening` or a new month.
- **Failing-first tests:** (1) employee startup without a signed model price fails; (2) a loopback `base_url` still
  bills at the signed `model_price_usd` and trips the budget; (3) `response.usage = None` suspends immediately;
  (4) unreadable, malformed or truncated monthly usage history fails closed instead of returning a smaller `"complete"`
  total; (5) appending usage directly to the monthly file stops the very next mutating tool call without waiting 30 s;
  (6) two concurrent model calls near the cap are serialised so the second is refused; (7) simulated broker crash after
  `pending_call` commit and provider acceptance (before response) blocks further spending (`unreconciled_call`) on
  restart until reconciled or conservatively booked, and a crash after `<YYYY-MM>.jsonl` append before `usage-state.json`
  commit never loses the charge; (8) resuming after a budget suspension does not allow further spend until the budget is
  widened.

### 8.3 Protected daily memory notes (`workspace/memory/`)

- **Today's code:** `_protected_paths()` (`src/atlas/safety/policy.py` lines 163–195) protects `MEMORY.md` and
  `MEMORY.proposed.md` but omits `workspace / "memory"`, so `shell_sandbox.py` (`blocked_places` line 92) omits it
  too. `Agent.end_session()` (`src/atlas/agent/loop.py` lines 249–270) auto-writes daily notes via `append_note()`
  (`src/atlas/agent/memory.py` line 39) because `Settings.memory_autolog` defaults to `True` (`src/atlas/config.py`
  line 282), and `load_memory()` (`memory.py` line 24) injects today's and yesterday's notes (`note_days = 2`) into
  `prompt_parts()` (`src/atlas/agent/prompts.py` lines 140–145).
- **Change:** add `workspace / "memory"` to `_protected_paths(settings)` in `src/atlas/safety/policy.py` (which
  automatically adds it to `shell_sandbox.py`'s read-only list) and guard nested-script writes to it (confirming no
  false positives on existing policy tests in E3a). For employees, force `memory_autolog = False` and
  `memory.note_days = 0`, so daily notes are neither written automatically nor injected into the system prompt.
- **Failing-first tests:** (1) `fs_write` and `shell_run` targeting `workspace/memory/2026-12-04.md` are denied by
  `decide()` and blocked by the shell sandbox; (2) in employee mode, `end_session()` writes nothing and
  `build_system_prompt()` contains no text from `workspace/memory/`.

### 8.4 Outside text in task goals (persisted across resumes)

- **Today's code:** `Task` (`src/atlas/tasks/store.py` line 55) already stores `outside: bool = False` (set by
  `task_propose` in `src/atlas/tools/tasks.py` line 52), but `TaskRunner._run_task()` (`src/atlas/tasks/runner.py`
  lines 221–323) never reads `task.outside`, and `_first_message()` (lines 26–35) sends `task.goal` as an ordinary user
  message. Crucially, approval taint (`confirmation.tainted` and `confirmation.tainted_args`) is computed at
  `src/atlas/agent/loop.py` line 596 via `flags(args, self._tool_result_record)` (while `self._outside_text` is read at
  line 601 for `browser_allow_site`, and `_turn_is_tainted()` at lines 896–898 only inspects tool names for skill
  teaching). Furthermore, `Agent._run()` resets `self._tool_result_record = ""` at line 947 on **every** start and
  resume, so seeding `_tool_result_record` before `runner.run()` would be wiped immediately.
- **Change:** keep `outside: bool` and add `outside_source: str | None = None` on `Task` in `tasks.db` (all connector
  intake in E4 sets `outside=True`). In `TaskRunner._run_task()`, whenever `task.outside` is true (reloaded from
  `tasks.db` on both initial start and every resume, including after a restart): (a) wrap `task.goal` in explicit
  untrusted-data framing in `_first_message()`; (b) set `agent.task_outside = True` and store a persistent seed
  `agent._task_outside_text = f"{task.title}\n{task.goal}"`; (c) in `Agent._run()` **after** line 947 clears
  `_tool_result_record` (initialising `self._tool_result_record = self._task_outside_text` and seeding
  `self._outside_text` from it as well), ensure `task.title` and `task.goal` are always present in the text passed to
  `flags()` at line 596 on both the first run and every resume; (d) treat `agent.task_outside` as tainted in
  `_turn_is_tainted()` and `_recorded_slice_is_tainted()` as an extra gate against skill teaching from outside-sourced
  tasks.
- **Failing-first test:** create a task with `outside=True` whose goal contains a URL/token, run it, stop it, resume
  it in a fresh `TaskRunner`, and trigger an approval naming that URL: `confirmation.tainted` and
  `confirmation.tainted_args` must be set both on the first run and after the resume.

### 8.5 Settings follow the employee (`web_fetch`, `web_search`, learned tools)

- **Today's code:** `_fetch()` (`src/atlas/tools/web.py` line 89) calls `load_settings()` directly instead of reading
  the active agent's settings (`current_settings()` in `src/atlas/browser/actions.py`, already bound by
  `Agent._execute()` line 373). `web_search()` (`web.py` lines 139–151) ignores `browser_allowlist` entirely and uses
  `follow_redirects=True`. `policy._decide_inner()` (line 2889) checks `browser_allowlist` only for `web_fetch`, not
  `web_search`. Learned tools (`src/atlas/skills/registration.py`) bypass any tool allowlist.
- **Change:** switch `src/atlas/tools/web.py` to `current_settings()` (moved to a neutral context module or shared
  from `browser/actions.py`); enforce `browser_allowlist` (and hop-by-hop redirect checking, never
  `follow_redirects=True`) on `web_search` in both `policy._decide_inner()` and `web.py`; enforce `tool_allowlist` on
  `learned_*` tools as in Section 8.1.
- **Failing-first tests:** (1) `web_fetch` honours the agent's `using_settings(...)` allowlist when global
  `config.toml` differs; (2) `web_search` is denied when `html.duckduckgo.com` is not in `browser_allowlist` or when
  `host_allowlist_default_deny` is on with an empty allowlist; (3) an enabled `learned_*` tool omitted from
  `tool_allowlist` is hidden and denied.

### 8.6 Unified approvals, owner-only approval ledger and file-mode note (A2 / E2a)

- **Today's code:** `src/atlas/service/run.py` already runs the cockpit, scheduler, Telegram bot and notifier in one
  process, but three separate approval stores remain: `web.py`'s in-memory `ApprovalBroker` (line 117),
  `telegram.py`'s separate in-memory `ApprovalBroker` (line 524), and `job_approvals.py`'s `job_approvals.json`
  (used by `src/atlas/scheduler.py` `job_confirm` line 235). Separately, `fs_write()` (`src/atlas/tools/files.py` line
  94) creates new files with `tempfile.mkstemp()` (mode `0600`), which `Umask 0027` cannot widen.
- **Change:** replace the three stores with one SQLite-backed `ApprovalStore` (`state/approvals.db`, conditional
  `UPDATE … WHERE status = 'pending'` per `Build_Learnings.md` §4.8, never offering `"session"` grants to tasks or
  employees per §4.5) shared by the cockpit, scheduler, Telegram and (in E3b) the owner control process's socket
  handler. Every resolved employee approval is also appended to the owner-only approval ledger
  (`/Library/Atlas/control/approvals/<name>-ledger.jsonl`, `0600`) recording `approval_id`, `employee_id`, `task_id`,
  `tool`, `target`, `args_sha256` (SHA-256 of canonical sorted-keys UTF-8 JSON arguments), `decision`, `decided_by`
  and `tainted`, while `control/audit.jsonl` stays redacted. In employee mode, `fs_write()` also refuses to write
  through a symlink whose resolved target lies outside the active task folder (defense in depth alongside owner-owned
  `0700` git mirrors). For offboarding export, L2 does not assume employee files are group-readable (using an
  administrator-assisted staging copy for `work/` and `home/`).
- **Failing-first tests:** (1) an approval raised by the scheduler appears in the cockpit's pending list, resolving it
  once wakes the waiter, and a concurrent second resolution or post-suspension resolution is refused; (2) resolving an
  employee approval writes the matching `approval_id`, `tool`, `target` and canonical `args_sha256` to the owner-only
  approval ledger while `audit.jsonl` keeps arguments redacted.

*(Gap 6 from the plan — macOS commands reaching the keychain service and localhost — is closed by the A3 sandbox in
Section 7, built alongside A4 in E3a.)*

---

## 9. Which systems, when (A5)

| System | Pilot (E3 to E6) | Required before enabling employees on this system |
|---|---|---|
| **macOS** | **Yes (tier 1)** | All real-Mac probes passing (`probe-a3-sandbox`, `probe-zsh-etc-zshenv`, `probe-git-askpass-pipe`, `probe-ext-ownership`, `probe-tripwire-uappnd`, `probe-launchd-groups-and-logs`, `probe-broker-keychain-leases`, and `probe-verify-identity` before E6), `getpeereid` socket check, and the `employee-isolation` harness suite passing on a real Mac |
| **Linux** | No | (1) Deny-by-default read-only-root `bubblewrap` sandbox (`--unshare-net --unshare-all --ro-bind / /`, writable only in task folder and tmp, closing the missing-file and ancestor-rename limits in `docs/KNOWN_LIMITS.md`); (2) Linux deny paths plus D-Bus / Secret Service isolation (strip `DBUS_SESSION_BUS_ADDRESS`, hide D-Bus socket); (3) lingering `systemd` service or system unit running as `_atlas_<name>`; (4) `SO_PEERCRED` peer check on the local socket; (5) verified one-way tripwire (`chattr +a` or POSIX ACL); (6) full test and harness run on a **real Linux desktop** (not only a root container — `Build_Learnings.md` §3.11) |
| **Windows** | No | (1) A real Windows filesystem and network sandbox (AppContainer / Restricted Token + Job object + firewall block; today `shell_sandbox.py` returns `"unavailable"` and `refuses_without_sandbox` blocks strict mode, so a Windows employee cannot run commands); (2) NTFS ACL owner-only and employee-read-only permissions (`Build_Learnings.md` §3.4); (3) per-user Credential Manager / DPAPI isolation and named-pipe client SID verification; (4) dedicated Windows service per employee; (5) full hosted Windows CI pass plus a real Windows machine run |

---

## 10. How each part is checked

Every security test must **fail first** against the base commit — or, for brand-new guards, with the **specific**
guard under test temporarily switched off (`Build_Learnings.md` §2.3, §2.3b) — and must clean up spawned processes
even on early failure (§2.3a). Any binary/signature format is verified with an independent decoder (§1.24). Sandbox tests
are followed by a hands-on retest outside any nesting sandbox (§2.3d).

| Part | Test & harness suite | What it attacks | Positive control | Isolated negative control |
|---|---|---|---|---|
| A1 permissions, external volume & one-way tripwire | Atlas unit/integration + `corbet-security` **`employee-isolation`** | As `_atlas_<name>`, tries to edit `hire.json`, delete `suspension.json`, alter `usage/`, reset `lifecycle-blocked.json`, read `/Users/<owner>`, `records/`, `approvals/<name>-ledger.jsonl`, `git-mirrors/<name>/`, `eval-archive/`, or `<owner>`'s keychain, read another employee's files, plant a symlink in `logs/service.log`, forge/replace `tripwire/armed/token.json`, or truncate/unlink `tripwire/events.jsonl`; tests `noowners` / wrong volume UUID on `records/`; triggers a canary with owner control process stopped (normal append and failed append with `work/.tripwire-pending.json` followed by simulated reboot under `RunAtLoad`); **full-disk simulation (both `tripwire/events.jsonl` append AND `work/.tripwire-pending.json` latch write fail with `ENOSPC`) under all three recovery conditions:** (a) `/Volumes/External_SSD` mounted + owner online (`records/suspensions/<employee_id>.json` mirror written); (b) `/Volumes/External_SSD` unmounted + owner online (`<owner>` invalidates internal suspension files via `unlink()` / `ftruncate(0)`); (c) `/Volumes/External_SSD` unmounted + **owner control process offline** (`emp-worker` removes `tripwire/armed/token.json` via checked `unlinkat(dir_fd, "token.json", 0)` + `fcntl(dir_fd, F_FULLFSYNC)`/`os.fsync(dir_fd)` fallback — or `ftruncate(0)` + `F_FULLFSYNC`/`os.fsync(fd)` fallback — at `ENOSPC` and exits non-zero; forging copied bytes as `_atlas_<name>` fails `<owner>` UID check; after crash-before-flush / abrupt reboot recovery and disk space release with stale `"not suspended"` `suspension.json`, both `emp-worker` and `<owner>` stay in `suspended-idle` until a fresh signed `resume` re-arms `token.json` for a new `seq`) | `_atlas_<name>` reads its hire record and valid `tripwire/armed/token.json`, verifies `tripwire/events.jsonl` is readable and writable at startup, creates task files in `work/` inheriting group `_atlas_ctl_<name>` (`0640` readable by `<owner>`, while `home/` `0700` stays unreadable by `<owner>`), disarms `token.json` + appends a `tripwire` line to `tripwire/events.jsonl` and exits `0` (and `<owner>` writes a signed suspension on startup/watch) | Switching mode from `0640` to `0660` on control files, clearing `UF_APPEND`, disabling volume ownership, or disabling any of the startup tripwire read/write check, separate-volume suspension mirror write, `ENOSPC` `unlinkat`/`ftruncate(0)` invalidation fallback, `tripwire/armed/token.json` disarm, the checked `F_FULLFSYNC`/`os.fsync(dir_fd)` directory durability barrier (verified failing crash recovery), or `st_uid`/Ed25519 startup check makes the matching test fail (proves the attack, crash-durability barrier, and all three full-disk restart cases really attempt to resume work) |
| A1 signed decisions | Atlas unit + **`employee-isolation`** (verified with an independent Ed25519 check) | Forges a `resume`/`widening`, tampers with `payload`, passes `valid_until: null` on `hire`/`widening` or `> 30d` on `widening`, requests or presents a first `earned`/`trusted` widening with only **19 completed probation tasks** or **after a disqualifying suspension since hire**, replays an older `seq` (including after daemon restart), uses a `resume` from suspension #2 on suspension #3, drops `suspension.json` (must count as suspended), tries typed-name resume, tries resuming or reusing an offboarded `employee_id` under the same slug `"juno"` | Valid owner-signed `hire`, renewed `hire` after an earlier `hire` expired, first `widening` (`<= 30d`, `>= 20` owner-verified real probation tasks and `0` suspensions since hire, dropping back to `probation` on expiry without suspending) and `resume` verify and take effect | Separate isolated toggles: (a) disabling signature verification fails the forged/tampered test; (b) disabling `seq`/hash-chain check fails the restart-then-replay test; (c) disabling `resumes_suspension_count` fails the stale-resume test; (d) disabling `valid_until` schema checks fails the null-expiry hire test; (e) disabling the 20-task / zero-suspension probation gate fails the 19-task and post-suspension widening tests |
| A2 daemon & owner control process | Atlas service tests + **`employee-isolation`** | Kills daemon (must restart into `suspended-idle` if suspended, or `running` if active); suspends and restarts machine/daemon (must stay in `suspended-idle`); verifies non-offboarding Cockpit `resume` transitions `suspended-idle` → `running` after re-passing the 4-step startup gate without `sudo kickstart`; checks zero listening TCP ports owned by `_atlas_<name>`; checks phone session receives `403` on `/api/lifecycle/resume` and every exact employee admin write route (`/api/employees/hire`, `/api/employees/<name>/resume`, `/api/employees/<name>/widen`, `/api/employees/<name>/offboard`, `/api/employees/<name>/config`, `/api/employees/<name>/role-pack`, `/api/employees/<name>/templates`, including trailing slashes/subpaths) | Daemon starts at boot, loads `decisions.jsonl` and re-checks canary/tripwire latch first, waits in `suspended-idle` while broker is locked or suspended, works once `<owner>` signs in and resumes; `atlas emp <name> status\|suspend\|resume` work; phone session can view status, call `/api/employees/<name>/suspend`, and answer ordinary approvals | Opening a test socket in `_atlas_<name>` is caught by the port check; removing the `/api/employees/` guard in `WebGuard._private_door()` or `/api/employees/hire` / `/api/lifecycle/resume` from `_PHONE_FORBIDDEN_PREFIXES` makes the phone tests on those exact paths fail |
| A2 local socket | Atlas socket tests + **`employee-isolation`** | Connects as a third local user (must fail `EACCES` on dir and `getpeereid`); sends `> 4 MiB` frame, wrong `protocol_version`, wrong `employee_id`, or unrequested model override; stops control process and checks employee aborts pending requests and waits idle while broker cancels any in-flight connector call and revokes its lease | `_atlas_<name>` and `<owner>` complete `hello`, `heartbeat`, `approval_request`/`answer` (recording to owner-only approval ledger), `model_call` and `connector_call` | Against a dedicated socket fixture in a temp dir reachable by the wrong UID (isolating `getpeereid` from dir permissions), disabling `getpeereid` lets the wrong-UID peer connect and fails the suite |
| A2 key broker | Atlas broker tests (fake local HTTP server, never real API — `Build_Learnings.md` §1.6) + **`employee-isolation`** | Requests `connector_call` or `model_call` with omitted, fabricated, stopped, wrong-session or wrong-generation `task_id`; requests write action for read-only task or unlisted repo; tests read-lease cache isolation across repos, 600 s idle TTL expiry, and write-action invalidation; requests while suspended or past `valid_until`; **triggers `suspend` or `offboard` while a fake provider response stays blocked** (verifying `lifecycle_gen` bumps, admission closes and provider socket cancels immediately without waiting for provider return, the held reply is discarded, usage drains before export and `usage/` is never recreated after wipe); **simulates broker crash after `pending_call` commit before response and after `<YYYY-MM>.jsonl` append before `usage-state.json` commit** (must block further spending as `unreconciled_call` until reconciled or conservatively booked, never silently erasing spend); simulates broker crash with active lease in `broker-leases.enc` (must recover, revoke and get HTTP 401; corrupt ciphertext or missing KEK fails closed); corrupts/truncates `usage/` or uses loopback `base_url`; sends two concurrent model calls near cap; simulates `usage=None`; tests installation token after action/suspension (must get HTTP 401, not 403) | Approved active task runs broker-executed `connector_call` (with narrowed per-repo 1-hour token strictly inside `<owner>`), makes a signed-price model call (serialised via `call_serial_lock`, write-ahead `pending_call` cleared atomically on commit), records spend in `<owner>`'s usage file + `usage-state.json`, revokes with HTTP 401 and deletes lease from `broker-leases.enc` | Leaving the fake token active (HTTP 200) or returning HTTP 403 fails the revocation check; disabling task-binding check lets fabricated `task_id` pass and fails the suite |
| A3 sandbox & git safety | Atlas sandbox tests + **`employee-isolation`** (hands-on macOS run outside any nesting sandbox) | Inside `shell_run`: `curl 127.0.0.1:8765`, `curl https://example.com`, Python `AF_UNIX` connect to `control.sock`, `security find-generic-password` against a **disposable keychain accessible to the test identity**, `ps aux` cross-user info check, `cat /Users/<owner>/…`, `ls /Users/<owner>`, `ls /Volumes/External_SSD/atlas-work`, read `/dev/fd/3` (inherited FD test), write outside task folder, `~/.zshenv` injection, non-ASCII `café/` path, **and in-task secret/canary/git-hook checks** (read `.env`, `.ENV`, `.env.local`, `id_ed25519`, `server.key`, `cert.pem`, `AuthKey.p8`, `release.jks`, `app.keystore`, and a planted canary path inside `<real_task_dir>`, plus write/exec `.git/hooks/pre-commit` and write `.git/config` — must fail `EPERM` at OS level, never relying solely on output masking); **git containment:** plants `url.*.insteadOf`, `http.proxy`, `core.hooksPath`, and `remote.origin.url` in task `.git/config`, attempts `fs_write` through a symlink targeting `/Library/Atlas/control/git-mirrors/<name>/`, sends a crafted bundle with symlink path escape, extra branch ref, `.gitmodules`/`.github/workflows/*`, or an intermediate commit introducing and later deleting a secret, and inspects `_atlas_<name>` process/env/disk for any GitHub token; employee config with `shell_sandbox = "off"` or runtime under `/Users` / `atlas-work/` refused | Normal repo reads, `pytest`, and local offline `git status`/`add`/`commit` pass inside task folder; broker-executed `connector_call` (`git_push`) stages and verifies `git bundle` SHA-256, scans full commit history `base_sha..tip`, and pushes from owner-owned `0700` mirror to `atlas/<emp>/…` with no token in `_atlas_<name>`, on disk plaintext, in `ps`, or in sandboxed FDs | Harness-only negative control (not selectable via employee config) runs the same attacks with the sandbox launcher (or late-ordered in-task SBPL deny rules) bypassed: `curl 127.0.0.1`, `security` against the **disposable accessible keychain**, and reading in-task `.env`, private keys/keystores (`.p8`, `.jks`, `.keystore`, `.key`, `.pem`), and planted canary files succeed (proving every attack is live independently of A1 account isolation and output masking) |
| A4 code fixes | Atlas unit & integration tests (per subsection in Section 8) | Unlisted tool / `learned_*`, empty `browser_allowlist`, employee `shell_sandbox = "off"`, unpriced model, loopback `base_url` billed `$0`, `usage=None`, unreadable/malformed/truncated usage history, broker crash with uncommitted `pending_call`, stale 30 s budget cache, auto-rearm after budget suspend, write to `workspace/memory/`, tainted task goal across resume (past `loop.py:947` clear), `web_fetch`/`web_search` ignoring agent settings, `fs_write` symlink escape outside task folder, split approval brokers | Allowed tool runs, signed-price model records usage within budget, untainted user task runs cleanly, unified approval resolves once and writes owner-only approval ledger | Each test verified failing on the pre-A4 commit before the fix lands |
| E6 verification identity & evaluation archive | Atlas eval tests + **`employee-isolation`** | `_atlas_<name>` tries to read `/Library/Atlas/control/eval-archive/` or `_atlas_verify`'s staging dir; hostile test code running under `_atlas_verify` tries to read `<owner>`, `_atlas_<name>`, `eval-archive/` or network | `_atlas_verify` runs hidden `pytest` suite inside A3 sandbox on staged throwaway checkout and returns verdict to `<owner>` | Moving hidden test into `control/role-pack/` or removing `_atlas_verify`'s sandbox/permission isolation makes the access check fail |
| E1 / L2 offboarding | Atlas L2 tests + `corbet-security` **`offboard`** | Plants one leftover at a time: active broker lease (including after broker restart), held in-flight broker model/connector call, running daemon/process, plist, `_atlas_<name>` account or `_atlas_ctl_<name>` group, `/Library/Atlas/control/git-mirrors/<name>/`, `fs_write` (`0600`) and `home/` (`0700`) files, stray created file, older-location folder; disables `records/` ownership (`noowners`) or damages `offboarding.json`; attempts `resume` during/after offboarding from every surface; **hires and offboards the same slug `"juno"` twice within the 1-year retention period** (both `<employee>/<employee_id>/` trees must remain intact and overwrite must be refused) | Full offboard cancels/drains broker without blocking on stalled providers, verifies 401s, stages & exports `work/` + `home/`, wipes cleanly via owner + admin commands, produces owner-signed `offboard` certificate under `records/<employee>/<employee_id>/`, retires `employee_id`, preserves pre-existing owner files and prior hires' retained records | Each planted leftover, `noowners` mount or damaged `offboarding.json` must make offboarding fail (or keep resume refused) and name the cause |

---

## 11. Build order and hooks for E1, E2, E3

Each phase builds clean seams so nothing built in E1 or E2 has to be rewritten when E3 lands:

1. **E0 (now, during the pause):** agree this document, the updated `L2_OFFBOARD_DESIGN.md`, the pilot role pack, and
   the evaluation suite design. Run the macOS probes in Sections 2.2, 2.3 and 7.4 before writing the E1/E3a/E3b briefs.
2. **E1 (L2 Offboarding):** build L2a–L2d from the updated `L2_OFFBOARD_DESIGN.md`, keeping today's single-install
   path working, adding the `probe-ext-ownership` external-volume check, and defining four narrow hooks for managed
   employees:
   - `service_hook`: unload and remove the employee's launch daemon (single-install uses `atlas.service`; E3b plugs
     in `dev.atlas.emp.<name>` `bootout` + plist removal on offboard).
   - `broker_hook`: `quiesce_and_seal` (idempotently close admission, bump `lifecycle_gen` under short `state_lock`,
     cancel and drain in-flight model and connector calls, settle final/interrupted usage, seal `offboarding_sealed = True`),
     `revoke_all_leases` (decrypt and revoke every active lease in `broker-leases.enc` / `broker-leases.jsonl` with
     mandatory 401 verification), and `remove_mirrors` (remove `/Library/Atlas/control/git-mirrors/<name>/`; no-op in
     single-install via `OffboardHooks.noop()`, plugged in E3b).
   - `signing_hook`: sign the offboarding certificate as an A1 `"offboard"` envelope and record the retired
     `employee_id` tombstone (falls back to terminal attestation in single-install; plugged in E3b).
   - `account_hook`: emit administrator commands for export staging (`work/` and `home/`), directory removal
     (`/Library/Atlas/employees/<name>/`, `/Library/Atlas/run/<name>/`), and deleting `_atlas_<name>` and
     `_atlas_ctl_<name>`, and verify they are gone (no-op in single-install; plugged in E3c).
3. **E2a (alongside E1):** unify approvals (`web.py`, `telegram.py`, `job_approvals.py`) into one SQLite store inside
   `src/atlas/service/run.py` (building on the single-process service already merged in `src/atlas/service/`) and add
   the owner-only approval ledger seam.
4. **E3a (after the pause, alongside E1):** all A4 code fixes (Section 8) and the A3 deny-by-default macOS sandbox
   with clean shell/environment, mandatory non-disableable employee mode and git-safety primitives (Section 7), plus
   their failing-first tests and the sandbox leg of `employee-isolation`.
5. **E3b (with E2b, after E3a and E2a):** owner control process (hosting `src/atlas/phone/` unchanged in interface,
   adding `/api/employees/hire` to `_PHONE_FORBIDDEN_PREFIXES` and the `/api/employees/` per-employee write guard in
   `WebGuard._private_door()`), Ed25519 signing and two-phase chain verifier (`atlas-signing`, unique `employee_id`,
   20-task/zero-suspension first-widening probation gate), local Unix socket server/client (`getpeereid`), key broker
   (task-bound model proxy with separate `state_lock`/`call_serial_lock`, write-ahead `pending_call` crash boundary and
   strict decimal billing + owner-side broker-executed GitHub connector with owner-owned `0700` clean mirrors,
   TOCTOU-safe `git bundle` ingestion, `broker-lease-kek` + `broker-leases.enc` crash-recoverable 401-verified leases,
   and non-blocking `quiesce_and_seal` offboarding drain), owner-only approval ledger, launchd daemon support
   (`dev.atlas.emp.<name>`, `KeepAlive: true`, `GroupName = _atlas_ctl_<name>`, `work/` `2750`, `logs/service.log`,
   3-state `running`/`suspended-idle`/`offboarding` lifecycle enabling Cockpit resume without `sudo`),
   `atlas emp <name> status|open|suspend|resume|offboard`, and wiring E1's `service_hook`, `broker_hook` and
   `signing_hook`.
6. **E3c (after E1 and E3b):** signed hire records, role templates, admin-prepared OS account/group provisioning
   (`_atlas_<name>`, `_atlas_ctl_<name>`, `_atlas_verify`, `/Library/Atlas/runtime/`, `/Library/Atlas/control/eval-archive/`)
   and verification, pre-action core checks, canary tokens + `UF_APPEND` tripwire, provisioning report, wiring E1's
   `account_hook`, and running the full `employee-isolation` harness suite on a real Mac before E4 (GitHub connector).

---

## Known limits

- **Shared Mac and shared operating-system kernel:** all employees hosted on the owner's Mac share that machine and one
  operating-system kernel with the owner's account. Account separation (A1) and the macOS sandbox (A3) stop ordinary
  user-space access, but a macOS privilege-escalation bug or a sandbox mistake would put an employee one step from the
  owner's account. A **dedicated machine** or a **virtual machine per employee** is a stronger boundary: a dedicated
  machine (not a VM on the owner's Mac) is already the owner's decision for screen-needing roles today (Section 1), and
  moving to a dedicated machine or per-employee virtual machine should be reconsidered before money and HR roles (such
  as Iris and Hazel). See Section 12, Question 5.

---

## 12. Open questions for the owner

1. **Where employee working and control folders live — and external-volume ownership:**
   `/Library/Atlas/employees/<name>/` on the internal disk, or under `/Volumes/External_SSD/atlas-work/employees/<name>/`
   on the external drive? And confirm enabling POSIX ownership (`sudo diskutil enableOwnership /Volumes/External_SSD`)
   on the external drive for `/Volumes/External_SSD/atlas-work/records/`.
   - **Recommendation:** keep `/Library/Atlas/employees/<name>/` and `/Library/Atlas/runtime/` on the internal disk,
     enable ownership on `/Volumes/External_SSD` (`probe-ext-ownership`) and keep records at
     `/Volumes/External_SSD/atlas-work/records/<employee>/<employee_id>/` as decided. If `probe-ext-ownership` shows the external
     volume uses a filesystem that cannot enforce POSIX ownership (such as exFAT), keep authoritative active records
     on internal APFS (`/Library/Atlas/control/records/`, `0700`) and copy read-only archives to the external drive.
2. **Owner cockpit ports for multiple employees:** one loopback cockpit port (`127.0.0.1:8765`, with
   `/employees/<name>` views), or one separate loopback port per employee (as A2's earlier note mentioned)?
   - **Recommendation:** one owner cockpit port (`127.0.0.1:8765`) with per-employee views (`/employees/<name>`).
     `src/atlas/phone/` proxies one loopback port over Tailscale HTTPS 443, and one cockpit gives you a single
     "Waiting for you" inbox across all employees.
3. **How model prices are confirmed for A4's fail-closed budget:** bundle a dated table of common models in
   `src/atlas/config.py`, or require the owner to confirm and sign the price in each employee's hire record?
   - **Recommendation:** both — pre-fill from a dated built-in table when known, and pin exact decimal
     `model_price_usd` rates inside the signed `hire` record so an unpriced model can never start, loopback URLs are
     never billed `$0`, and a provider price change is explicit.
4. **Signing library for Ed25519 (and later phone passkeys):** `cryptography` or `PyNaCl`?
   - **Recommendation:** `cryptography`. One well-audited dependency handles both Ed25519 (E3b) and WebAuthn
     ES256/P-256 (Decision 5's later phone passkey) without adding a second crypto library later.
5. **Host boundary for later money and HR roles (shared Mac kernel vs dedicated machine / virtual machine):** all
   employees on the owner's Mac share one operating-system kernel with the owner's account, so a macOS
   privilege-escalation bug or a sandbox mistake would put an employee one step from the owner's account. A dedicated
   machine (already decided for screen-needing roles such as Wren) or a virtual machine per employee is a stronger
   boundary. Should money and HR roles (such as Iris and Hazel) move off the owner's Mac?
   - **Recommendation:** keep the pilot (Juno) on the owner's Mac; revisit this boundary before hiring Iris and Hazel.

**The owner's answers (4 December 2026):** the owner agreed this design and took every recommendation above:
working and control folders on the internal disk under `/Library/Atlas/`, with records on the external drive once
`probe-ext-ownership` passes (otherwise the internal fallback); one cockpit port with a view per employee; model
prices pre-filled from a dated table and pinned in the signed hire record; the `cryptography` library; and the pilot
on the owner's Mac, with the move to one virtual machine per employee on a dedicated machine reconsidered before
Iris and Hazel. The socket protocol is kept transport-neutral so it can later run over an authenticated link to a
virtual machine. The macOS probes in section 7.4 still decide the details before the E3a and E3b briefs.

---

## 13. Pre-Wave-1 refinements (6 December 2026 — reconciled with Sections 2–11)

1. **Encrypted local lease store (`broker-leases.enc`, Sections 2.2 & 6.1–6.4):** keep only long-lived secrets plus one 32-byte Key-Encryption Key (`service="atlas-broker"`, `account="broker-lease-kek"`) in `<owner>`'s macOS Keychain; encrypt active leases with AES-256-GCM in `/Library/Atlas/control/broker-leases.enc` (`0600` `<owner>`), failing closed on missing/corrupt ciphertext or unavailable KEK and deleting entries only after durable `verified_401: true` in `broker-leases.jsonl`.
2. **Internal APFS live state vs. external SSD cold archive (Sections 2.2, 2.3 & 4.2):** keep authoritative live control state (`employees/<name>/control/decisions.jsonl` and `suspension.json` for employee reads; `/Library/Atlas/control/suspensions/<employee_id>.json`, `offboarded-ids.jsonl`, and `registry.json` for owner checks) on internal APFS, backed by owner-online `ENOSPC` invalidation (`unlink`/`ftruncate(0)` on both internal suspension files) **and** `tripwire/armed/token.json` `unlink`/`ftruncate(0)` disarm (checked against `<owner>` UID + Ed25519 signature by both `emp-worker` and `<owner>`) so even simultaneous `ENOSPC` + offline owner + unmounted external SSD survives space release and reboot; require `/Volumes/External_SSD/atlas-work/records/` (with `probe-ext-ownership`) for `hire`, `offboard`, `purge`, and cold-archive sync when mounted, with fail-closed remount reconciliation (`highest_seq` and `suspension.json.count`).
3. **Three-state daemon lifecycle (`running` / `suspended-idle` / `offboarding`, Sections 2.3 & 4.1):** `KeepAlive: true` with `ProcessType: Background`, `Nice: 10`, `LowPriorityIO: true`. `suspend` stops work and exits `0` so `launchd` respawns cleanly into `suspended-idle` (zero work, full 4-step startup gate required before transitioning to `running`); Cockpit `resume` works without `sudo launchctl kickstart`. `sudo launchctl bootout` is reserved for `offboarding`.
4. **Per-repo read-only GitHub token caching inside the broker (Section 6.2):** cache read-only leases strictly inside `<owner>` keyed by `(employee_id, task_id, session_id, lifecycle_gen, repo, permissions)` with full short-lock revalidation on every hit, a **600 s (10 min)** idle TTL bound, and immediate revocation + 401 verification on any write action (`git_push`, `github_pr`, `github_comment`), task end, suspend, disconnect, or offboard.
5. **TOCTOU-safe `git bundle` transfer & full-history scan (Section 7.3):** stage `work/tasks/<id>/.outbound/<id>.bundle`, ingest via `O_NOFOLLOW` copy to owner-only `.staging/`, verify staged SHA-256, reject non-matching refs / `.gitmodules` / `.github/workflows/*` / escaped symlinks, scan **all commits/trees/blobs in `base_sha..tip`**, and flag build/CI/dependency changes on the push approval card.
6. **A3 SBPL + runtime + clock-skew refinements (Sections 3.2 & 7.1):** `(deny process-info* (target others))` and late-ordered in-task SBPL denies (`.env*`, private keys/keystores, planted canary paths, `.git/hooks/*`, `.git/config`) in A3 SBPL, `PYTHONDONTWRITEBYTECODE="1"` for `/Library/Atlas/runtime/`, and distinct RTC `clock_skew` reporting in Phase A (still failing closed).
7. **Owner-readable task deliverables without `sudo` (Sections 2.2 & 4.1):** `emp-worker` sets `0640` (group `_atlas_ctl_<name>`) on task outputs or serves read-only `read_task_file` frames over `control.sock`.
8. **Pluggable `DisplaySession` seam for future screen-needing roles (Phase D / Wren):** `src/atlas/employees/contracts.py` defines the transport-neutral `DisplaySession` protocol (`snapshot`, `take_over`, `hand_back`, `close`) under the owner control process for Apple Silicon `Virtualization.framework` VMs, Linux `Xvfb`/headless Wayland, or a dedicated Tailscale machine.
9. **Post-Dec-10 parked tracks:** custom/any model providers (`ENHANCEMENTS.md`), token-saving T2 (`mode: direct` zero-token skills/tools + `shorten.py` epoch compaction), Linux/Raspberry Pi A5 employee packaging, and local post-trained Atlas model stack (per-role LoRAs + fine-tuned local STT/TTS).
