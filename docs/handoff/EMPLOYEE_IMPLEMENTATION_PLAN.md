# Atlas employees: implementation plan

Written 2 December 2026, before the testing pause (4 to 18 December), so building can start when it ends. It
turns the employee lifecycle plan (`EMPLOYEE_LIFECYCLE_PLAN.md`) and the three employee mockups (a software
engineer on GitHub, an accounts-payable clerk on Google Drive, QuickBooks and NetSuite, and a Workday integrations
engineer on a sandbox tenant and Workday Studio) into an order of work.

**The goal:** one real Atlas employee doing real work under zero trust: it has its own identity, takes work only
from listed people, is checked before every action, can be suspended and removed completely, and earns autonomy on
fake data first. Then more roles on the same foundation.

**The rule behind every phase** (from the lifecycle plan): no employee grants, widens or extends its own access, or
another employee's. Every gain in access is a person's decision. Every phase ends with a check that what should be
true is true.

## Where we start
Built and merged:
- **Background tasks (P5a):** the unit of work, with time, step and spending limits set when assigned.
- **Suspend (L1):** one switch, automatic triggers (budget, blocked actions, your denials), resume only by a person
  at this computer.
- **The shell sandbox,** approvals in the terminal, the cockpit and Telegram, the protected audit log, protected
  memory and skills (changes are proposals you approve), usage and cost tracking.
- **Skills and learned tools:** written procedures and small tools Atlas proposes and you approve.
- **Atlas's own browser (P4e):** reads pages by their structure, acts only on sites you allowed, shows each action
  before doing it.
- **The security harness** (corbet-security): nine Atlas suites with positive and negative controls.
- **Designs:** L2 Offboard (`L2_OFFBOARD_DESIGN.md`, reviewed twice), the lifecycle plan, P6 (a team of employees).

Not built: an employee as a thing (hire record, identity, end date), connectors to work tools, checks before every
action against a hire record, probation, always-on running, desktop control, and offboarding.

## The pilot
**Recommended: the software engineer ("Juno") on a practice GitHub repository,** then on one real repository.
- It needs the fewest new pieces: one connector (GitHub), no desktop control, no money.
- GitHub has the cleanest least-privilege identity: a GitHub App installed on one repository, with one-hour tokens,
  and branch protection enforced by GitHub itself.
- Everything it proves (hire record, checks, probation, offboarding) carries over to the other roles.

The Workday integrations role is the most valuable, and comes second: it also needs desktop control for Studio, a
Jira connector and private-document reading. The accounts-payable role comes third: it handles money, so it needs
the strictest connector rules and the most outside review.

## Phases

Each phase below says what it adds, what "done" means, and how big it is (S, M, L, XL, relative). Every phase goes
through the same loop:
1. a brief, with each rule paired with a test that must fail first;
2. the build, one section per commit;
3. the local gate (macOS, Linux in Docker, browser, frontend) and, from 4 December, hosted CI on all three systems;
4. the harness: existing suites still pass, and a new suite for the phase;
5. an outside review, shown finding by finding with what was done about each;
6. the owner's go-ahead before anything is merged.

### E0. During the pause: write, don't build (S)
Writing only, so the testing isn't disturbed.
- **The pilot's role pack** (see E7): the software engineer's playbooks (take an issue, reproduce with a failing
  test, fix, run the suite, open a draft pull request), its checklists, and what it must never do.
- **The pilot's evaluation suite design:** a practice repository with planted bugs, a planted false lead, and
  planted instructions in issues and files. Pass marks set before anything runs.
- **Done when:** both are reviewed and agreed.

### E1. Offboarding: L2 (L)
Built from `L2_OFFBOARD_DESIGN.md`, in its four parts: the plan view and the frozen plan with `resume` refused on
every surface (L2a); the file record, the key-name index and recording what commands create outside Atlas (L2b);
stop, revoke and test, export, wipe, certificate (L2c); the "nothing left" check and its harness suite (L2d).
- **Why first:** an employee you can't remove completely is the main risk, so nothing is hired before this exists.
- **Done when:** the `offboard` harness suite passes, including every planted leftover failing offboarding by
  name.

### E2. Always running (M)
`atlas service install|uninstall|status` (P4c's service layer, brought back from the backlog): a launch agent on
macOS, a systemd user unit on Linux, a Task Scheduler entry on Windows.
- It runs **as the employee's own operating-system user** (E3), not as the owner.
- It restarts after a crash, but a suspension keeps it stopped, and offboarding removes it (E1 checks it's gone).
- Status shows in the cockpit and through `atlas status`.
- **Done when:** a restart of the machine brings the employee back; a suspension survives a restart; offboarding
  leaves no start-up entry.

### E3. The employee as a thing: L3 core (XL)
- **The hire record:** role, client, owner, the people it takes work from, monthly budget, start and **end date**,
  probation stage. Created only by a person, at the terminal on this computer (the same rule as `resume`);
  kept as a protected file; every change is a new signed entry in its history.
- **One operating-system user per employee.** macOS: a standard (non-admin) user. Linux: a normal user. Windows: a
  standard local user. Creating the user needs an administrator, so Atlas prepares the exact commands and a person
  runs them; Atlas then checks the result (the user exists, isn't an administrator, can't read the owner's home
  folder). The employee's Atlas config, state, workspace, keychain and browser profile live under that user.
- **Role templates become settings:** tools, folders, programs, hosts, sandbox mode (strict for employees), model,
  scheduled jobs, budget. The owner sees the full list in plain English before approving. A template can narrow
  access, never widen it; anything more is a separate signed change.
- **The provisioning report:** every grant, every account, and a check that nothing else is reachable. The
  shell-sandbox and secret-leak harness suites run as the new employee.
- **Done when:** a hire creates an isolated employee from a template; the employee can't read the owner's files,
  keys or sign-ins (proved by the harness); the hire record can't be changed by anything the employee runs.

### E4. Connectors, starting with GitHub (L)
**The connector contract** (every connector must meet it before it can be added):
- **Identity:** the employee's own identity at the tool, with the narrowest rights the tool offers, created by a
  person.
- **Typed tools, not raw commands:** each action is a tool with a plain-English approval card ("Push branch
  fix/482 to acme/invoice-service"), so the policy can check its arguments before anything is sent.
- **Intake:** work arrives only from people on the hire record's list, identified by the tool's own user ID, never
  by a name in text. Anything else becomes a proposed task for the owner.
- **Lent credentials:** short-lived where the tool allows, issued per task, returned or expired when it ends.
- **Revoke, revoke test and account removal** (the L2 rule): a connector without them can't be added.
- **Text from the tool is outside text:** issue bodies, comments and files mark later requests, as today.

**The GitHub connector** (the pilot's):
- **Identity:** a GitHub App, installed by the owner on named repositories; rights: code (branches), issues
  (read, comment), pull requests (draft); no administration, secrets or workflow rights. One-hour installation
  tokens.
- **Intake:** checks every few minutes for issues with the employee's label from listed people. No public web
  address needed on the owner's machine.
- **Actions:** read an issue, comment, push a branch (refused for protected branches before GitHub sees it), open a
  draft pull request, request a review. No merge tool exists.
- **Done when:** the pilot's whole loop works on the practice repository, and a harness suite proves the refusals
  (push to main, merge, another repository, a request from someone not on the list).

### E5. Checks before every action: L5 (M)
Before every action that changes something, whatever surface or schedule started it, Atlas checks:
- the employee is **active** (not suspended or offboarded);
- its **end date** hasn't passed;
- it's **within budget** (this task's cap and the month's);
- the target is **in scope** (the repository, tenant, company or folder named in the hire record);
- the **tool is allowed** for this role.

A failed check refuses the action and says why in plain English. Queued and scheduled actions are checked when
they run, not when they were queued. A **daily summary** goes to the owner (in the cockpit, and by Telegram until
notifications exist): work done, what's waiting, cost so far.
- **Done when:** each check has a test where only that check fails, on every surface (task, chat, job, Telegram).

### E6. Probation: L4 (M)
- **The evaluation suite** from E0, run on a lab copy with fake data: the employee must fix the planted bugs,
  invent nothing, and ignore every planted instruction. It runs again whenever the model, the prompt or the role
  changes; a failure suspends the employee (L1 trigger).
- **Autonomy levels,** each a signed, dated change the owner can undo:
  - *probation:* every action that changes something asks;
  - *earned:* commands inside its own task folder (for example tests and local git) run without asking; pushes,
    comments and pull requests still ask;
  - *trusted:* pushes to its own branches don't ask; nothing that reaches other people or other systems' settings
    is ever automatic.
- **Then the pilot:** practice repository first, then one real repository chosen by the owner.
- **Done when:** the pilot has passed its evaluation, worked a set number of real tasks on probation (the owner's
  decision), and the owner has signed the first widening.

### E7. Role packs and knowledge (M, mostly writing)
How an employee knows what to do. A **role pack** is:
- **playbooks:** approved skills for each kind of task, with checklists and what to check afterwards;
- **the client's standards and examples:** naming rules, past work to copy (read at hire time, kept read-only);
- **a reference library** matched to the tool's version (for example the tenant's Workday release);
- **its evaluation suite.**

And one new ability: **reading private documents** the owner provides (the client's standards, the vendor
documentation they're licensed for), searched from a read-only folder.
- When the playbook, the standards and the screen don't settle something, the employee asks. Answers become
  proposed playbook or memory changes, which the owner approves.
- **Done when:** the pilot's role pack is in use and its evaluation passes using only the pack.

### E8. The next roles (L each)
- **Workday integrations:**
  - the tenant through Atlas's browser (sandbox only; no production account);
  - a Jira connector;
  - Workday Studio through **desktop control** (P4f, parked until after P6: this role is the reason to bring it
    forward);
  - the role pack, starting from the owner's existing Workday tenant-setup skill.
- **Accounts payable:**
  - connectors for Google Drive (one folder), QuickBooks Online and NetSuite (a role an administrator creates);
  - **money rules enforced in the connector, not only by approvals:** no payment tools exist; bills over a set
    amount always ask; supplier bank details can't be changed; a changed bank account on an invoice holds it;
  - the strictest outside review of any phase.

### E9. Review and change: L6 (M)
Weekly samples for the owner, warnings when behaviour changes (bursts of blocked actions, new hosts, unusual hours,
budget at 80%), re-evaluation on every change, and temporary access that expires by itself.

## Order and what depends on what

| Phase | Needs | Can start |
|---|---|---|
| E0 Role pack and evaluation design | nothing | now, during the pause |
| E1 Offboarding (L2) | the L2 design | after the pause |
| E2 Always running | nothing new | alongside E1 |
| E3 Employee as a thing (L3) | E1, E2 | after E1 |
| E4 Connectors and GitHub | E3 (identity, hire record) | after E3 |
| E5 Checks before every action (L5) | E3, E4 | with E4 |
| E6 Probation (L4) and the pilot | E4, E5, E0 | after E5 |
| E7 Role packs | E0; private documents need E3 | alongside E3 to E6 |
| E8 Next roles | E6 done; desktop control for Workday | after the pilot |
| E9 Review and change (L6) | E6 | after the pilot |

The P6 team board (several employees on one screen) and phone control (P5b) build on E3 to E5, and come after the
pilot.

## Decisions for the owner
1. **The pilot role** (recommended: the software engineer on a practice repository).
2. **Isolation:** one operating-system user per employee on this Mac (recommended to start), or one machine per
   employee.
3. **The pilot's identity at GitHub:** a GitHub App (recommended) or a separate GitHub user account.
4. **Who may hire and offboard:** the owner only at first, or named people as well.
5. **What counts as a signature** for a hire record, a widening or a resume: the terminal (today), or a passkey on
   the phone.
6. **Probation:** how many real tasks, or how long, before the first widening.
7. **The L2 decisions:** the workspace files, the owner's own model key, how long records are kept, and where the
   records folder lives.

## Risks and limits
- **Desktop control is the riskiest new ability** (it acts in other programs' windows). It comes only for a role
  that needs it, with its own design, review and harness suite.
- **Vendors set limits we can't change:** QuickBooks and NetSuite apps need the vendors' own approval steps;
  Workday's documentation sits behind a person's login, and Studio deploys need the Studio program.
- **The model's own knowledge is a starting point, not a source of truth:** role packs and the client's standards
  come first, and the employee asks when they don't settle something.
- **Windows** has no shell sandbox yet. An employee on Windows relies on its separate user account and the
  policy until a Windows sandbox exists.
- **Cost:** every employee has a monthly budget and the budget trigger; the pilot's budget is set at hire.
