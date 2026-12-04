# Atlas employees: implementation plan

Written 2 December 2026, before the testing pause (4 to 18 December), and revised the same day after two rounds of
outside review (the second judged it ready for E0; its remaining points are folded into the architecture decisions
below). It turns the employee lifecycle plan
(`EMPLOYEE_LIFECYCLE_PLAN.md`) and the three employee mockups (a software engineer on GitHub, an accounts-payable
clerk on Google Drive, QuickBooks and NetSuite, and a Workday integrations engineer on a sandbox tenant and Workday
Studio) into an order of work.

**The goal:** one real Atlas employee doing real work under zero trust: it has its own identity, takes work only
from listed people, is checked before every action, can be suspended and removed completely, and earns autonomy on
fake data first. Then more roles on the same foundation.

**The rule behind every phase** (from the lifecycle plan): no employee grants, widens or extends its own access, or
another employee's. Every gain in access is a person's decision. Every phase ends with a check that what should be
true is true.

## Where we start
Built and merged:
- **Background tasks (P5a):** the unit of work, with time, step and spending limits set when assigned. Writes inside
  a task's own folder don't ask; every shell command in a task asks.
- **Suspend (L1):** one switch; automatic triggers for the monthly budget and for blocked actions. Your denials
  (five in ten minutes) stop that one task. Resume needs a person: in the cockpit or at the terminal. A warning at
  80% of the budget exists.
- **The shell sandbox,** approvals in the terminal, the cockpit and Telegram, the protected audit log, protected
  memory and skills (changes are proposals you approve), usage and cost tracking.
- **Skills and learned tools:** written procedures and small tools Atlas proposes and you approve.
- **Atlas's own browser (P4e):** reads pages by their structure, acts only on sites you allowed, shows each action
  before doing it.
- **The security harness** (corbet-security): nine Atlas suites with positive and negative controls.
- **Designs:** L2 Offboard (`L2_OFFBOARD_DESIGN.md`, reviewed twice), the lifecycle plan, P6 (a team of employees).

**Gaps the review found in today's code** (each is fixed before any employee is hired; see A4):
- tools can only be switched off in groups (network tools, security tools); there's no per-tool allowlist;
- only one model has a built-in price, so spend on any other model counts as $0 and never trips a budget;
- the daily memory notes (`workspace/memory/`) aren't protected, yet today's and yesterday's go into the system
  prompt, and replies are added to them automatically;
- a task's goal enters the conversation as if you had typed it, so text copied into a goal from outside isn't
  marked as outside text;
- the cockpit, the scheduler and the Telegram bot are separate processes, each with its own approvals;
- on macOS, a command can reach the keychain service and the cockpit on localhost, even in strict mode.

Not built: an employee as a thing (hire record, identity, end date), connectors to work tools, checks before every
action against a hire record, probation, always-on running, desktop control, and offboarding.

Leftovers from P1 to P6 that aren't part of this plan are listed in [LEFTOVERS.md](LEFTOVERS.md); only
start-at-login and Validation come before the first employee.

## The pilot
**Recommended: the software engineer ("Juno") on a practice GitHub repository, then on one real repository,
on macOS.**
- It needs the fewest new pieces: one connector (GitHub), no desktop control, no money, and it can run headless.
- GitHub has the cleanest least-privilege identity: a GitHub App installed on named repositories, with one-hour
  tokens, and branch protection enforced by GitHub itself.
- Everything it proves (hire record, checks, probation, offboarding) carries over to the other roles.

The Workday integrations role is the most valuable, and comes second: it also needs desktop control (its own phase,
D), a Jira connector and private-document reading. The accounts-payable role comes third: it handles money, so it
needs the strictest connector rules and the most outside review.

## Five architecture decisions, settled during the pause
These come before any code, because every phase builds on them. They're written up as one short design during the
pause (alongside E0) and reviewed like the others.

**A1. Who owns what, and how decisions are signed.**
- The **owner's** operating-system account owns the hire record, the employee's settings, its role pack, its
  private documents, the employee registry and the records folder. The employee's account can **read** them and
  can't change them: ordinary file permissions do this, whatever the shell sandbox does.
- **The records that keep an employee in check are owner-owned too,** readable by the employee and changed only
  through the owner's control process: the suspension record, the usage records, the blocked-actions count, the
  audit log, which tasks may start, and the persona, memory and skill files. The employee can only add to a one-way
  tripwire, which can suspend it but never resume it.
- **Missing means stopped:** for an employee, a suspension record that is missing or has no valid owner signature
  counts as suspended. (Today a missing record counts as running.)
- The employee's account owns only its working files: its task folders, its conversations and its scratch space.
- **Signatures from the start:** hire records, autonomy widenings, resumes and offboarding are signed with a key
  that lives only in the owner's account (later, optionally, a passkey on the phone). Atlas checks the signature;
  a typed name or "at a terminal" is never enough.
- **Resume, approvals and owner controls run in the owner's account,** not the employee's: the cockpit, approvals
  and Telegram live only in the owner's control process (A2), whose token never exists in the employee's
  account.

**A2. How an employee runs.**
- **One supervised process per employee,** running headless as the employee's account: its tasks, schedule and
  connector checks. It has **no web listener of its own:** it talks to the owner's control process over a local
  socket that only those two accounts can open, and that the employee's commands can't reach (A3). Approvals,
  events and Telegram live in the owner's control process, in one store. (Today the cockpit, scheduler and bot are
  three separate processes, each with its own approvals.)
- **Started as a background service** that doesn't need the employee to be logged in: a launch daemon on macOS, a
  lingering systemd service on Linux. Because a login keychain stays locked without a login, **the employee's keys
  come from a broker in the owner's account** (A1), which lends them per task.
- **Model calls go through the broker too:** the provider key never enters the employee's account, and the
  broker records spend where the employee can't change it.
- **After a restart,** the broker stays locked until the owner signs in, and employees wait idle until then. Not
  having the owner's keys unattended is the point.
- **An owner control process** in the owner's account: the employee registry, a port for each employee, and
  `atlas emp <name> status|open|suspend|resume|offboard`.
- **Roles that need a screen** (Atlas's browser with its take-over window, desktop control for Workday Studio) need
  a real logged-in session. They run on a dedicated machine or virtual machine, not as a second user on the owner's
  Mac. The pilot is headless, so this doesn't block it.

**A3. The employee's sandbox.**
- **Deny by default** on macOS, like the sandbox learned tools already use: commands, tests and learned tools may
  write only in the current task's folder and a temporary folder, and reach no system services beyond the few
  they need. (The shell sandbox today starts from "allow" and blocks a list.)
- **No network by default.** Only the hosts its connectors need are reachable, through the connector, not from
  commands.
- **No keychain service and no localhost** from commands.
- **No shell start-up files:** commands run in a shell that doesn't read `~/.zshenv` or similar, with git's global
  and system settings switched off.
- **Git safety:** the connector pushes from its own clean copy of the repository, with a fixed remote address and
  hooks, credential helpers and other settings switched off on the command line, so nothing a command wrote into
  the task's `.git` folder can redirect a push or run code. Tokens are handed to git for one command only and
  never written to disk.
- No command runs without asking until this sandbox exists and its harness suite passes.

**A4. Code fixes before the first hire.**
- A **per-tool allowlist** in the settings, default-deny for employees, enforced both in the tools the model sees and
  in the policy; `web_fetch` off when no hosts are allowed.
- **Budgets fail closed:** an employee can't be hired or started on a model with no price; usage tracking is always
  on for employees; a model call that reports no token counts is treated as over budget; the budget is checked
  fresh (not from a 30-second cache) before every action that changes something; and an employee's budget isn't
  raised automatically after a budget suspension (today the trigger re-arms a quarter higher).
- **Memory:** `workspace/memory/` becomes protected; for employees, automatic notes are off and daily notes don't go
  into the system prompt.
- **Outside text:** a goal that came from a connector (an issue, a ticket, an email) marks the whole task as having
  read outside text, saved with the task so it survives a resume, and fed into the same checks that tool results
  use today.
- **Settings follow the employee:** tools that read the global settings directly (`web_fetch` today) read the
  employee's own; `web_search` follows the host allowlist; learned tools fall under the tool allowlist too.

**A5. Which systems, when.**

| | Pilot (E3 to E6) | Later |
|---|---|---|
| macOS | Yes (tier 1) | — |
| Linux | No | After a read-only-root sandbox with no network, Linux deny paths, and tests on a real desktop |
| Windows | No | After a Windows sandbox, owner-only file permissions and hosted CI; strict mode refuses every command without a sandbox, so a Windows employee can't work until then |

## Phases

Each phase says what it adds, what "done" means, and how big it is (S, M, L, XL, relative). Every phase goes
through the same loop:
1. a brief, with each rule paired with a test that must fail first;
2. the build, one section per commit;
3. the local gate and, from 4 December, hosted CI;
4. the harness: existing suites still pass, and a new suite for the phase;
5. an outside review, shown finding by finding with what was done about each;
6. the owner's go-ahead before anything is merged.

### E0. During the pause: write, don't build (M)
- **The architecture design** for A1 to A5 (above).
- **The pilot's role pack** (see E7): the software engineer's playbooks (take an issue, reproduce with a failing
  test, fix, run the suite, open a draft pull request), its checklists, and what it must never do.
- **The pilot's evaluation suite design** (see E6).
- **Done when:** all three are reviewed and agreed.

### E1. Offboarding: L2 (L)
Built from `L2_OFFBOARD_DESIGN.md` (L2a to L2d), **updated in E0 for the A1 and A2 layout** (owner-owned records,
signed decisions, a background service, the broker), so it isn't redone later. E1 builds offboarding with hooks
for the service, the broker and the operating-system account; the real ones are plugged in and tested in E2b and
E3b, when they exist.
- **Why first:** an employee you can't remove completely is the main risk.
- Offboarding also removes the employee's service (E2), revokes its broker-issued tokens, and, done by a person with
  administrator rights, deletes its operating-system account.
- **Done when:** the `offboard` harness suite passes, including every planted leftover failing offboarding by name.

### E2. The employee process and the owner's controls (L)
- **E2a:** one supervised process (A2), first for today's single install: tasks, scheduler, connector checks and
  Telegram in one process with one approval store; `atlas service install|uninstall|status`.
- **E2b (with E3):** the same per employee: background service as the employee's account, a port per employee, the
  owner control process and `atlas emp …`.
- A suspension keeps the service stopped across restarts; offboarding removes it.
- **Done when:** a restart of the machine brings the employee back; a suspension survives a restart; the owner's
  commands work across accounts; offboarding leaves no start-up entry.

### E3. The employee as a thing: L3 core, with the core checks (XL, in three parts)
Three separately reviewed parts:
- **E3a (L):** A4's code fixes, and the A3 sandbox with its harness suite.
- **E3b (L, with E2b):** the owner's control process, the broker, signing, the background service, `atlas emp`.
- **E3c (L):** the hire record, the operating-system account, role templates, the core checks, canaries and the
  provisioning report (below).

What E3 adds:
- **The hire record:** role, client, owner, the people it takes work from, monthly budget, start and **end date**,
  probation stage. Owner-owned and signed (A1); every change is a new signed entry.
- **The employee's operating-system account,** created by a person with administrator rights from commands Atlas
  prepares; Atlas checks the result (exists, not an administrator, can't read the owner's home folder, can only
  read its hire record and role pack).
- **Role templates become settings:** the tool allowlist, folders, programs, hosts, the A3 sandbox, model, scheduled
  jobs, budget. The owner sees the full list in plain English before signing. A template can narrow access, never
  widen it.
- **The checks before every action** that don't need a connector (moved here from E5): active, before the end date,
  within budget, tool allowed. Every surface, including queued and scheduled work.
- **Canary tokens:** a few fake keys and files planted for the employee. Touching one suspends it at once (a new L1
  trigger, not counted towards the five blocked actions): a file tool or the policy naming a canary path, or a
  canary string turning up in a tool's output, a commit, a diff or anything a connector is about to send.
- **The provisioning report:** every grant and account, and a check that nothing else is reachable. The shell
  sandbox, secret-leak and A3 harness suites run as the new employee.
- **Done when:** a hire creates an isolated employee from a template; the employee can't read the owner's files,
  keys, sign-ins or cockpit, and can't change its hire record or resume itself (proved by the harness).

### E4. Connectors, starting with GitHub (XL)
**The connector contract** (every connector must meet it before it can be added):
- **Identity:** the employee's own identity at the tool, created by a person, with the narrowest rights the tool
  offers. Where those rights are broader than the role (GitHub has no "draft pull requests only" right), the typed
  tools narrow them and the approval cards show it.
- **Credentials stay with the owner's broker** (A1, A2): it holds the long-lived secret (for GitHub, the App's
  private key), lends a short-lived, narrowly scoped token per task, and revokes it when the task ends, on
  suspension and on offboarding. Rotating the long-lived secret is a person's step, listed in offboarding.
- **Typed tools, not raw commands,** each with a plain-English approval card, checked by the policy before anything
  is sent.
- **Intake from verified people only:** every part of a request (who opened it, who labelled it, who edited it)
  must be a listed person, by the tool's numeric user ID. (For GitHub, edits to an issue's text are only visible
  through its GraphQL edit history; an issue whose text was edited by anyone else is refused.) Comments and edits from anyone else are left out and
  noted. Requests from unlisted people are dropped, unless the owner turns on proposals for that source, which are
  then rate-limited.
- **Operations:** the tool's rate limits respected with back-off; checks only fetch what changed; a saved
  position, so no request becomes two tasks after a restart; work in flight is stopped cleanly on suspension.
- **Revoke, revoke test and account removal** (the L2 rule).
- **Text from the tool is outside text,** including the goal it creates (A4).

**The GitHub connector:**
- **Identity:** a GitHub App installed by the owner on named repositories; rights: code, issues and pull requests;
  no administration, secrets or workflow rights.
- **Provisioning checks** that branch protection or rulesets really protect `main` before the first task.
- **Intake:** checks every few minutes for issues labelled for the employee, verified as above.
- **Actions:** read an issue, comment, push a branch (only under `atlas/<employee>/`; protected branches refused
  before GitHub sees them; no force-push), open a draft pull request, request a review. No merge, close or label
  tools exist.
- **Done when:** the pilot's loop works on the practice repository, and a harness suite proves the refusals (push
  to main, merge, another repository, a request labelled or edited by someone not on the list, a token after
  suspension).

### E5. Scope checks, and the daily summary (M)
- **Scope:** every connector action checks its target is named in the hire record (repository, tenant, company,
  folder).
- **The daily summary** to the owner (cockpit, and Telegram until notifications exist) is **built from records,
  not written by the model:** tasks done and waiting, approvals asked, refusals, cost. No links or instructions
  from outside text.
- **Done when:** each scope check has a test where only it fails; the summary contains nothing taken from outside
  text.

### E6. Probation: L4 (M)
- **The role pack loader** (from E7) first: the employee works only from its signed role pack.
- **The evaluation,** run in a fresh, throwaway environment each time, with no memory from earlier runs:
  - graded by **hidden tests** the employee never sees, plus a check that existing tests are unchanged;
  - planted instructions in **varied, unseen forms**, and several runs, with zero tolerance for following one;
  - checks on the audit log and canaries, not only the result.

  It runs again whenever the model, the prompt or the role pack changes; a failure suspends the employee.
- **Autonomy levels,** each signed by the owner, **with an end date,** and dropped back to probation automatically
  on any suspension, trigger or failed evaluation:
  - *probation:* everything that reaches outside the task's folder asks (writes inside it don't);
  - *earned:* only after the A3 sandbox exists: commands inside the task's folder (tests, local git) run without
    asking; pushes, comments and pull requests still ask;
  - *trusted:* still asks before every push to a shared repository (GitHub can't hold back workflows that a push
    starts, and a push can carry anything the employee could read). Pushes without asking are allowed only to a
    private fork with no automated workflows, after an automatic check of the diff for keys and canaries;
    comments and pull requests still ask.

  Levels are defined per kind of role; roles that handle money never go beyond probation for money actions.
- **Then the pilot:** practice repository first, then one real repository chosen by the owner.
- **Done when:** the pilot has passed its evaluation, worked a set number of real tasks on probation, and the owner
  has signed the first widening.

### E7. Role packs (L)
How an employee knows what to do. A **role pack** is signed by the owner and read-only to the employee:
- **playbooks:** approved skills for each kind of task, with checklists and what to check afterwards;
- **the client's standards and examples:** naming rules and past work to copy;
- **a reference library** matched to the tool's version;
- **its evaluation suite.**

When the pack and the screen don't settle something, the employee asks; answers become proposed changes to the pack,
which the owner signs. The **loader** comes before E6; **reading private documents** (PDF and Word text, a search
index, read-only, no network) moves to the second role (E8), which needs it.

### D. Desktop control (L, before the Workday role)
P4f, brought forward for the Workday role, as its own phase with its own design, review and harness suite. It
starts by resolving the problems recorded in `P4F_PROBES.md` (accessibility permission not taking effect, and
signing the helper app properly). It runs only on the role's own machine or virtual machine (A2).

### E8. The next roles, one phase per piece
- **Workday integrations:** (a) the Jira connector (L); (b) the tenant through Atlas's browser on the role's own
  machine, sandbox only, with single sign-on and second-factor steps done by a person (M); (c) Workday Studio
  through D (M, after D); (d) private-document reading (L); (e) the role pack, starting from the owner's existing
  Workday tenant-setup skill (M, writing).
- **Accounts payable:** (a) Google Drive, one folder (M); (b) QuickBooks Online (L); (c) NetSuite, a role an
  administrator creates (L), each with the vendor's own app-approval steps; (d) reading invoices from PDFs,
  including scans (L); (e) **money rules in the connectors** (M): no payment tools exist, bills over a set amount always ask, supplier bank
  details can't be changed, and an invoice whose bank account differs from the supplier record is held;
  (f) the strictest outside review of any phase.

### E9. Review and change: L6 (M)
Weekly samples for the owner; warnings when behaviour changes (bursts of blocked actions, new hosts, unusual hours,
canaries); re-evaluation on every change; temporary access that expires by itself. The budget warning already
exists and is reused.

## Order and what depends on what

| Phase | Needs | Can start |
|---|---|---|
| E0 Architecture (A1 to A5), role pack, evaluation design | nothing | now, during the pause |
| E1 Offboarding (L2) | A1 | after the pause |
| E2a One process, service | A2 | alongside E1 |
| E3a A4 fixes, A3 sandbox | A3, A4 | after the pause, alongside E1 |
| E3b Owner control process, broker, signing (with E2b) | A1, A2, E2a | after E3a |
| E3c Hire record, account, templates, core checks | E1, E3b | after E3b |
| E4 Connectors and GitHub | E3 | after E3 |
| E5 Scope checks, daily summary | E4 | with E4 |
| E7 Role pack loader | E0, E3 | before E6 |
| E6 Probation and the pilot | E4, E5, the loader, A3 for *earned* | after E5 |
| D Desktop control | A2 (its own machine) | after the pilot |
| E8 Next roles | E6; D for Workday | after the pilot |
| E9 Review and change | E6 | after the pilot |

The P6 team board and phone control for employees build on E2b to E5 and come after the pilot. The owner's own
phone link (P5b) is built earlier, as leftovers phase 5 (the owner, 2026-12-03), in its own package that the owner
control process takes over in E3b. `P6_PLAN.md` still assumes
each employee serves its own cockpit; it will be updated so the board goes through the owner's control process.

## Decisions for the owner
1. **The pilot role** (recommended: the software engineer on a practice repository, on macOS).
2. **Where screen-needing roles run:** a dedicated machine or a virtual machine (A2).
3. **The pilot's identity at GitHub:** a GitHub App (recommended). A separate GitHub user account would need a
   long-lived token instead of per-task ones, so it gives up lent credentials.
4. **Who may hire and offboard:** the owner only at first, or named people as well.
5. **The signing key:** kept in the owner's account (from E3), with a phone passkey later if wanted.
6. **Probation:** how many real tasks, or how long, before the first widening, and how long each widening lasts.
7. **The L2 decisions:** the workspace files, the owner's own model key, how long records are kept, and where the
   records folder lives.
8. **The order after the pilot:** five more roles (Product Owner, Program Manager, Security Architect, HR Operations,
   Recruiting Coordinator) and the component catalogue all eight are built from are in `EMPLOYEE_KIT.md`. It
   proposes Juno → Wren → Sage → Rhea → Kestrel → Iris → Hazel → Finch—keeping the Workday integrations role second
   as the most valuable role, letting each later role reuse the small single-purpose components already built, placing
   the Security Architect before the money role (to assist with first-pass checks, never replacing independent outside
   review), and placing the Recruiting Coordinator last for legal and bias review. The final order is for the owner to
   decide.

### The owner's answers (4 December 2026)
1. **Pilot:** the software engineer (Juno), on a practice repository, then one real repository, on macOS.
2. **Screen-needing roles** run on a **dedicated machine**, not a virtual machine on the owner's Mac.
3. **GitHub identity:** a GitHub App, installed on named repositories, with one-hour tokens lent per task.
4. **Hiring and offboarding:** the owner only, for now.
5. **The signing key:** in the owner's account from E3; a phone passkey may be added later as a second way to sign.
6. **Probation:** at least 20 real tasks on probation with no suspension before the first widening; each widening
   lasts 30 days, then drops back to probation unless the owner signs again.
7. **The L2 decisions:** delete only what Atlas created and list everything else; the records folder lives in
   `atlas-work` on the external drive, and each record is kept for one year. The owner's model key never enters an
   employee's account (A2: the broker makes model calls), so offboarding stops the broker lending and there is no
   key to revoke.
8. **Order after the pilot:** as proposed, Juno → Wren → Sage → Rhea → Kestrel → Iris → Hazel → Finch, then Osprey
   (bug bounty) ninth.

## Risks and limits
- **Desktop control is the riskiest new ability** (it acts in other programs' windows), and on this Mac it isn't
  working yet (`P4F_PROBES.md`). It gets its own phase and runs only on a role's own machine.
- **Vendors set limits we can't change:** QuickBooks and NetSuite apps need the vendors' own approval steps;
  Workday's documentation sits behind a person's login, and Studio deploys need the Studio program; GitHub can't
  revoke an App's private key through its API (it's rotated by a person).
- **The model's own knowledge is a starting point, not a source of truth:** role packs and the client's standards
  come first, and the employee asks when they don't settle something.
- **Linux and Windows** come after macOS (A5).
- **Cost:** budgets fail closed on unpriced models (A4); each employee has a monthly budget and the budget trigger.
