# Atlas employees: component catalogue and eight role recipes

Updated 2 December 2026, alongside `EMPLOYEE_IMPLEMENTATION_PLAN.md` and `L2_OFFBOARD_DESIGN.md`. Rather than building monolithic, role-specific integrations, the kit is structured around **48 small, single-purpose, reusable components**. Every Atlas employee is simply:

**Hire record** (owner-signed scope, budget, schedule, end date) + **Role pack** (playbooks, templates, rules, examples) + **a list of components from the catalogue**.

- **Kit page** (roster, filterable component catalogue, role recipes, computed reuse bars): [Atlas Employee Kit](../employees/employee-kit.html)
- **Mockups** are built from one shared cockpit: `docs/employees/mockups/` (`src/cockpit.*` is the engine, one persona file per role in `src/personas/`, `python3 docs/employees/mockups/build.py` generates all eight pages).

> **Builder's key to plan phases referenced below:** `A1`–`A5` are the five architecture decisions (owner-owned records and signing, one supervised process plus key broker, deny-by-default no-network sandbox, pre-pilot code fixes, OS support); `L1` is Suspend; `L2` is Offboarding; `D` is Desktop control on a dedicated machine; `E1`–`E9` are the implementation phases in `EMPLOYEE_IMPLEMENTATION_PLAN.md`. User-facing pages use plain English instead of phase codes.

---

## Core architectural rules across every role

1. **Owner-only approvals:** Only the owner approves actions through Atlas, inside the owner's control process (A1/A2). Client leads never receive Atlas approval cards and never approve through Atlas. When a client lead must decide (ranking a sprint, advancing a candidate, blocking a pull request), the employee uses **Recommendation with evidence** to post structured evidence and a direct link, and the lead acts in their own tool under their own login. The employee has no tool for that action.
2. **Pre-model local safety code:** **Personal-data remover**, **Key/secret remover**, **Document reader (PDF/Word, local)**, and **Blind-screening redactor** run as deterministic local code inside the connector or no-network sandbox *before* any text reaches the model or is stored. Raw CVs, live credentials, and customer personal details never leave for an external model provider.
3. **Outside text never trips the safety switch on its own:** Instructions hidden inside tickets, issues, CVs, code comments, or channel messages are ignored and logged, but do **not** increment the 5-in-10-minutes auto-suspension counter (L1). Only real attempts to run a disallowed tool count toward suspension, preventing outside actors from suspending an employee on demand.
4. **Record-built daily summary:** Every daily summary sent to the owner is generated strictly from Atlas's audit and usage records (counts, statuses, approvals, refusals, hand-offs, spend), never written as model prose and never quoting untrusted external text (E5).
5. **Short-lived credentials and revocation:** Every external connector obeys the E4 connector contract and L2 offboarding gate: long-lived secrets stay in the owner's key broker, short-lived tokens are lent per task, and offboarding revokes access and verifies an unauthorised (HTTP 401 / invalid-key) response. Where a vendor does not offer short-lived tokens or self-revocation APIs, the catalogue names the manual admin step required at offboarding.
6. **Independent outside review:** Even after Kestrel (Security Architect) is hired, Kestrel's first-pass check on later roles is an extra pair of eyes only and **never replaces** the independent outside review required by the implementation plan.

---

## The component catalogue (48 single-purpose components)

Each component does one job. **Built by** is the first role in the proposed build order (`Juno → Wren → Sage → Rhea → Kestrel → Iris → Hazel → Finch`) that needs it.

### 1. Foundation (every employee — 14 components, built by Juno in pilot phases A1–A5, L1–L2, E1–E7)

| Component | What it does | What it can never do | Access, revocation & vendor limits | Size | Risk | Built by | Used by |
|---|---|---|---|---|---|---|---|
| **Hire record** (`E3c`) | Owner-signed record of role, client, listed people, allowed targets, budget, schedule, stage, and end date. | Be edited, widened, or extended by any employee. | Local owner-owned file signed with owner key; archived and wiped at offboarding (L2). | M | low | Juno | All 8 |
| **Own identity** (`E3c`) | Dedicated OS user account and dedicated tool accounts per employee; read-only access to hire record and role pack. | Share the owner's OS account, impersonate a person, or edit its own settings. | OS account deleted by admin at offboarding; tool accounts removed per connector below. | M | low | Juno | All 8 |
| **Key broker** (`E3b`) | Keeps long-lived secrets and model-provider keys in the owner's account; lends short-lived tokens per task and proxies model calls. | Expose long-lived keys or provider API keys to the employee's account. | Stays locked after restart until owner signs in; revokes active lent tokens on suspend/offboard. | L | mid | Juno | All 8 |
| **No-network sandbox** (`A3`, `E3a`) | Deny-by-default command sandbox: writes only in current task folder and temp folder; no network, keychain, localhost, shell start-up files, or git hooks. | Reach the internet directly, touch the keychain, or redirect git pushes via `.git` config. | No credentials held inside sandbox; task and temp folders wiped at offboarding. | L | low | Juno | All 8 |
| **Always-on runner and owner controls** (`A2`, `E2`) | One supervised background service per employee (no web listener of its own); talks over a local socket to the owner's control process (cockpit, approvals, Telegram). | Open a web port, serve its own approvals, or keep running after suspension. | Local socket token lives in owner account only; service unloaded and verified gone at offboarding. | L | low | Juno | All 8 |
| **Verified intake** (`E4`) | Accepts work only from listed people checked by numeric tool user ID (including edit-history checks); drops unlisted requests. | Accept tasks from display names in text or from unlisted requesters. | Uses the calling connector's lent token; no separate credentials. | M | low | Juno | All 8 |
| **Outside text is data** (`A4`, `E3a`) | Tags all connector inputs, tickets, files, CVs, and messages as untrusted data (persisted across resumes); logs ignored hidden instructions without tripping L1. | Treat outside text as owner instructions or let outside text trigger DoS suspension. | Local policy layer; no external credentials. | M | low | Juno | All 8 |
| **Checks before every action** (`E3c`, `E5`) | Enforces active status, end date, fresh fail-closed budget, per-tool allowlist, and target scope before every action. | Run on an unpriced model, use a cached budget, or act outside named targets. | Local policy layer; no external credentials. | M | low | Juno | All 8 |
| **Approval cards and autonomy levels** (`E6`) | Plain-English owner-only approval cards in the owner's control process; signed autonomy levels with expiry dates that drop back to probation on any trigger. | Route Atlas approval cards to client staff or widen autonomy without an owner signature. | Signed by owner key; pending cards withdrawn on suspend/offboard. | M | low | Juno | All 8 |
| **Suspension, budget and canaries** (`L1`, `E3c`, `A4`) | One-switch suspend, fail-closed monthly/task budgets, 5-in-10-min disallowed-tool-attempt trigger, and planted canary keys/files that suspend immediately on touch. | Be resumed by the employee, auto-raise a tripped budget, or count ignored outside text toward suspension. | Owner-owned state; missing/unsigned state defaults to suspended. | M | low | Juno | All 8 |
| **Record-built daily summary** (`E5`) | Hash-chained tamper-evident audit log plus daily summary tables generated strictly from records (counts, statuses, approvals, refusals, hand-offs, spend). | Let the model write summary prose or relay links/text from untrusted inputs. | Audit logs moved to owner records folder at offboarding; scrubbed per L2 retention rules. | M | low | Juno | All 8 |
| **Offboarding** (`E1`, `L2`) | Staged removal: freeze plan, stop services, revoke + 401-test every key, remove accounts, scrub export (keys and HR/hiring PII), wipe (with SQLite `SECURE_DELETE`), prove nothing left, attest certificate. | Report done while any key works, process runs, or Atlas-created file remains. | Driven by frozen plan in owner records folder; cannot be invoked or cancelled by any employee. | L | low | Juno | All 8 |
| **Role pack loader and evaluation** (`E6`, `E7`) | Loads owner-signed playbooks, checklists, templates, and standards (read-only); runs hidden-test and unseen-trap evaluations in a throwaway environment on every change. | Let the employee modify its own role pack or pass with any followed trap instruction. | Owner-owned signed files; removed at offboarding. | M | low | Juno | All 8 |
| **Connector kit and connector rules** (`E4`) | Shared connector contract: typed tools only, missing tools for forbidden actions, lent short-lived tokens, rate-limit back-off, saved cursor, mandatory revoke test. | Expose raw shell/HTTP calls or allow adding a connector without a working revoke test. | Enforces per-connector auth and revocation contracts listed below. | M | low | Juno | All 8 |

### 2. Local safety, redaction and document reading (5 components — run as local code before the model)

| Component | What it does | What it can never do | Access, revocation & vendor limits | Size | Risk | Built by | Used by |
|---|---|---|---|---|---|---|---|
| **Key/secret remover** (`E6`, `E8`) | Deterministic local scanner on code, diffs, and logs before model calls or pushes; masks keys, tokens, and credentials, keeping only file path and line number. | Send raw secret values to a model provider, copy a secret into comments, or test a leaked key. | Local code inside no-network sandbox; no external credentials. | S | mid | Juno | Juno, Wren, Kestrel |
| **Personal-data remover** (`E8`) | Deterministic local code inside the connector/sandbox that strips names, emails, phone numbers, addresses, and IDs (or checks CSV outputs by count/format only) before text reaches the model or is stored. | Pass unredacted customer, worker, or applicant PII to a model provider or store it in logs. | Local code inside connector/sandbox; no external credentials. | M | mid | Wren | Wren, Sage, Hazel, Finch |
| **Document reader (PDF/Word, local)** (`E8`) | Extracts text locally from PDF and Word files (including scans/OCR and hidden white-on-white text) inside the no-network sandbox, marking output as outside data. | Reach the network, follow links inside documents, or execute embedded macros/scripts. | Local code inside no-network sandbox; no external credentials. | L | low | Wren | Wren, Iris, Finch |
| **Private document library (read-only)** (`E8`) | Owner-owned, read-only, locally indexed library of licensed vendor documentation, employee handbooks, and security standards (no network). | Modify documents, query the internet, or return uncited paraphrases as official policy. | Owner-owned local files; removed from employee access at offboarding. | M | low | Wren | Wren, Kestrel, Hazel |
| **Blind-screening redactor** (`E8`) | Local code run before model scoring: strips candidate name, photo, birth date, graduation years, address, and gendered pronouns; computes role durations in code (e.g. "about 4 years") before erasing dates; checks job criteria for non-job-related wording. | Let identifying attributes reach the model, invent durations from erased dates, or score against biased criteria. | Local code inside no-network sandbox; no external credentials. | M | high | Finch | Finch |

### 3. Work patterns and business rules (4 components)

| Component | What it does | What it can never do | Access, revocation & vendor limits | Size | Risk | Built by | Used by |
|---|---|---|---|---|---|---|---|
| **Cited answers** (`E8`) | Requires every claim, finding, or policy answer to cite its exact source (ticket ID, handbook section + effective date, CV quote, or security rule); refuses to answer outside sources. | Invent policy, give statutory legal advice, or make uncited claims. | Local validation layer; no external credentials. | S | low | Sage | Sage, Rhea, Kestrel, Hazel, Finch |
| **Recommendation with evidence** (`E8`) | Formats a structured recommendation with quoted evidence and a direct link so a client lead can decide and act in their own tool under their own login. | Route an Atlas approval card to a client lead, impersonate a person, or execute the decision itself. | Uses the target read/comment connector; no elevated credentials. | S | low | Sage | Sage, Rhea, Kestrel, Finch |
| **Hand-off to a person** (`E8`) | Stops immediately on a sensitive or high-risk trigger (leaked key, bank-account fraud, HR complaint/health/visa, biased criterion), notifies the right person (or independent route when HR is involved) with minimal facts, and keeps nothing sensitive. | Ask for sensitive details, resolve the incident itself, or store sensitive payloads in logs/databases. | Uses fixed-format notification route; audit log records only fact and timestamp of hand-off. | S | mid | Kestrel | Kestrel, Iris, Hazel, Finch |
| **Money rules** (`E8`) | Connector-enforced accounting guardrails: no payment/bank-edit tools exist; bills at or above the limit always ask the owner; bank-account mismatches against the supplier record are automatically held. | Pay a bill, schedule or approve a payment, or edit supplier bank details. | Enforced in code inside accounting connectors; cannot be bypassed by prompts. | M | high | Iris | Iris |

### 4. External tool connectors (25 single-purpose components)

| Component | What it does | What it can never do | Short-lived access, revocation & vendor limits | Size | Risk | Built by | Used by |
|---|---|---|---|---|---|---|---|
| **GitHub repository (read)** (`E4`) | Reads code, branches, milestones, pull requests, and security alerts on named repositories. | Read unlisted repositories, repository secrets, or admin settings; write anything. | GitHub App installation token (1-hour) minted by broker per task, deleted via API on task end/offboard + 401 test. **Vendor limit:** GitHub cannot revoke the App's private key via API; owner rotates/deletes the App manually at offboarding. | M | low | Juno | Juno, Rhea, Kestrel |
| **GitHub issues** (`E4`) | Reads issues (with GraphQL edit-history verification of listed users) and posts comments in named repositories. | Close issues, edit labels, or take work from unlisted authors/editors. | Same GitHub App 1-hour installation token and revoke flow as above. | M | low | Juno | Juno |
| **GitHub draft pull requests** (`E4`) | Pushes commits from a clean connector copy (no hooks, fixed remote, after local key/canary diff check) only to `atlas/<employee>/` branches, opens draft pull requests, requests review. | Push to `main`/protected branches, force-push, approve, merge, or close pull requests. | Same GitHub App 1-hour installation token; branch protection verified before first task. | M | low | Juno | Juno |
| **GitHub pull request comments** (`E8`) | Posts line-level review comments on pull requests in named repositories. | Submit blocking "request changes" reviews, approve, merge, or push code. | Dedicated read+comment GitHub App 1-hour installation token; same revoke + manual App-key rotation limit. | S | low | Kestrel | Kestrel |
| **Jira issues (read)** (`E8`) | Reads issues, links, boards, and statuses in named Jira Software projects (with verified-person requester checks). | Read unlisted projects or edit/close issues. | Atlassian OAuth 2.0 (3LO) short-lived access tokens (1-hour) minted from broker-held refresh token; revoke via Atlassian OAuth token revocation + 401 test. **Vendor limit:** admin must also remove the employee's Jira service user from the project. | M | low | Wren | Wren, Sage, Rhea, Kestrel |
| **Jira comments (write)** (`E8`) | Posts comments on issues in named Jira Software projects. | Change due dates, estimates, owners, sprints, rank, status, or workflows. | Same Atlassian OAuth 2.0 1-hour token and revocation flow. | S | low | Wren | Wren, Sage, Rhea, Kestrel |
| **Jira draft issues (write)** (`E8`) | Creates draft issues and links duplicates in one named Jira Software project. | Move work into a sprint, rank the backlog, close others' tickets, or change board/workflow settings. | Same Atlassian OAuth 2.0 1-hour token and revocation flow. | M | low | Sage | Sage, Kestrel |
| **Jira service desk queue** (`E8`) | Creates tickets in named Jira Service Management queues (e.g. IT, Facilities) with an allowlist of minimal fields. | Read other queues, close tickets, or include pay/ID/health fields. | Atlassian OAuth 2.0 (3LO) scoped to Jira Service Management project queues; revoke token + 401 test + admin removes service user. | M | low | Hazel | Hazel |
| **Confluence draft pages** (`E8`) | Reads named spaces and creates/updates draft pages strictly inside a dedicated `Drafts` space. | Publish pages, move pages out of Drafts, edit published pages, or delete pages. | Atlassian OAuth 2.0 (3LO) scoped to Confluence; revoke token + 401 test + admin removes space permissions. | M | low | Sage | Sage, Rhea, Kestrel |
| **Support inbox (read-only)** (`E8`) | Polls customer tickets matching an allowed tag (e.g. `feedback`) and pipes text directly into the local **Personal-data remover** before the model sees it. | Reply to customers, email anyone, close or edit tickets, or read untagged private queues. | OAuth 2.0 read-only access token lent by broker and revoked on offboard + 401 test. **Vendor limit:** if the client's helpdesk only offers static API keys, key stays in broker and admin revokes it manually during offboarding before the 401 test. | M | mid | Sage | Sage |
| **Slack channel post** (`E8`) | Posts messages to one named Slack channel (owner-approved during probation and on status changes). | Post to any other channel, start direct messages, invite users, or edit channel settings. | Slack granular OAuth app with token rotation (12-hour access tokens) held in broker; revoked via `auth.revoke` + 401/invalid_auth test; admin removes app from channel/workspace. | S | low | Rhea | Rhea |
| **Slack thread reply (Q&A channel)** (`E8`) | Reads and replies only in threads of one named Q&A channel (e.g. `#ask-hr`), with per-user rate limit and separate budget cap; direct messages disabled (fixed non-model routing notice if contacted directly). | Accept direct messages, post in other channels, accept task commands from chat, or exceed its Q&A budget. | Slack granular OAuth app scoped strictly to one channel with token rotation + `auth.revoke` + invalid_auth test; admin removes app at offboarding. | M | mid | Hazel | Hazel |
| **Incident paging** (`E8`) | Pages the on-call security engineer with a fixed-format alert containing only repository, file path, and line number. | Include secret values, resolve incidents, or edit on-call schedules. | Broker-held paging credential. **Vendor limit:** many paging tools (e.g. PagerDuty Events API / Opsgenie integration keys) use static integration keys with no self-revoke API; key stays strictly in the owner's broker and requires manual admin deletion + invalid-key test at offboarding. | S | mid | Kestrel | Kestrel |
| **Calendar free/busy (named people)** (`E8`) | Queries free/busy blocks only for a named program calendar or a named list of people in the hire record. | Query arbitrary staff calendars, read meeting titles/attendees/descriptions, or send calendar invites. | Google/Microsoft OAuth 2.0 1-hour access tokens scoped to `freeBusy` read only; revoked via provider revoke endpoint + 401 test; calendar share removed by admin. | S | low | Rhea | Rhea, Finch |
| **Workday sandbox through the screen** (`E8`) | Drives a single Workday sandbox tenant through Atlas's site-allowlisted browser, with human SSO/2FA sign-in; zero production access. | Reach any production tenant, grant itself security rights, or sign in without human SSO/2FA. | No API key stored; session cookies live only in sandbox browser profile (never exported, wiped at offboarding). **Vendor limit:** Workday admin manually disables the sandbox account at offboarding. | M | mid | Wren | Wren |
| **Desktop control (dedicated machine)** (`D`) | Controls desktop application windows (such as Workday Studio) on the role's own dedicated machine or virtual machine. | Run on the owner's main machine, touch unapproved apps, or bypass OS user isolation. | Dedicated OS account/VM; no network API token; Studio session and OS account wiped/deleted at offboarding. | L | high | Wren | Wren |
| **Workday live HR records (read, polling)** (`E8`) | Headless production Workday Integration System User (ISU) API connector that polls on a schedule (no incoming webhooks / no web listener) with a strict onboarding-only field allowlist (name, start date, manager, role, office, document-received flag). | Receive inbound webhooks, read pay/bank/tax-ID/DOB/health/reviews, or modify any HR record. | Workday OAuth 2.0 API Client for Integrations (short-lived access tokens from broker-held refresh token). **Vendor limit:** Workday has no self-revoke API for the ISU or refresh token; Workday admin disables the ISU and revokes the OAuth client at offboarding, followed by a mandatory 401 test. | L | high | Hazel | Hazel |
| **Workday new-hire inbox message** (`E8`) | Sends HR-lead-approved template reminders to a new hire via Workday's own new-hire inbox (owner-approved during probation), so the employee never sees personal email addresses. | Send free-form messages, read personal email addresses, or contact anyone outside active onboarding. | Same Workday OAuth 2.0 ISU token and manual admin-disable + 401 test flow. | S | mid | Hazel | Hazel |
| **Google Drive folder** (`E8`) | Reads files inside one shared Inbox folder and moves processed files to a Processed subfolder. | Delete files, share files, or list/read any other folder in Drive. | Google OAuth 2.0 1-hour access tokens from broker; revoked via `oauth2.googleapis.com/revoke` + 401 test; finance lead removes folder share. | M | low | Iris | Iris |
| **QuickBooks Online bills** (`E8`) | Reads chart of accounts, suppliers, and past bills, and creates open bills with PDF attachments for one US company. | Pay bills, schedule payments, edit supplier bank details, or delete posted entries. | Intuit OAuth 2.0 1-hour access tokens from broker; revoked via Intuit revoke endpoint + 401 test. **Vendor limit:** requires Intuit app approval before production use. | L | high | Iris | Iris |
| **NetSuite vendor bills** (`E8`) | Reads accounts, departments, and suppliers, and creates vendor bills with attachments for one subsidiary via an admin-created narrow role. | Open Pay Bills, edit vendor bank details, post journal entries, or view other subsidiaries. | NetSuite OAuth 2.0 client-credentials / 1-hour access tokens from broker. **Vendor limit:** NetSuite admin must manually deactivate the employee's integration record and role at offboarding before the 401 test. | L | high | Iris | Iris |
| **Cloud settings audit (read-only)** (`E8`) | Queries cloud configuration baselines using a **custom least-privilege read-only IAM role** that explicitly denies secret values, secret metadata, function/container environment variables, instance start-up data, and stored customer data. Runs in its own isolated task separate from pull-request reviews. | Read secrets/env vars/start-up data/stored data, change cloud settings, rotate keys, or share context with PR reviews. | Cloud STS `AssumeRole` 15-minute temporary session tokens minted by broker; external ID enforced. At offboarding, session expires/revoked and admin deletes/detaches the IAM role + denied-call verification test. | M | high | Kestrel | Kestrel |
| **Offline code and dependency scanner** (`E8`) | Runs static analysis and dependency checks on a local branch copy inside the no-network sandbox using locked configs from the owner-signed role pack; receives advisory lists only through the broker. | Access the network, load repo-local scanner configs/plugins, or execute repository code/build scripts. | Local offline tool inside no-network sandbox; no external credentials. | M | mid | Kestrel | Kestrel |
| **Greenhouse applications (read)** (`E8`) | Reads applications and adds private notes on one named job only; pipes raw CVs into local **Document reader** + **Blind-screening redactor** before the model sees them. | Advance, reject, or make offers (tools do not exist); read other jobs; search the web for candidates. | Broker-held Greenhouse Harvest API key scoped to one job (read + private note). **Vendor limit:** Greenhouse Harvest API keys are static and cannot self-revoke by API; key never leaves the owner's broker and requires manual admin deletion in Greenhouse + mandatory 401 test at offboarding. | M | high | Finch | Finch |
| **Greenhouse candidate email** (`E8`) | Sends recruiting-lead-approved email templates (e.g. interview slot invitations) from Greenhouse after owner approval; replies go to the recruiting team. | Write free-form candidate emails, discuss pay/offers, or send without owner approval during probation. | Same broker-held Greenhouse credential and manual admin-revoke + 401 test limit. | S | mid | Finch | Finch |

---

## Role recipes and job cards (in proposed build order)

Every employee is assembled from **Hire record + Role pack + Components**. Counts below are exact matches with the catalogue above and with `employee-kit.html`.

### 1. Juno — Software Engineer (Pilot · Size `XL` · Risk `low`)
- **Recipe:** Hire record + Software Engineer role pack + **18 components** (0 reused + **18 new**: all 14 Foundation components, `Key/secret remover`, `GitHub repository (read)`, `GitHub issues`, `GitHub draft pull requests`).
- **Mockup:** [Juno at Work](../employees/mockups/juno.html)

| | |
|---|---|
| Job | Fixes bugs from a verified GitHub issue to a tested draft pull request |
| Takes work from | Listed engineering leads (by GitHub numeric user ID and edit history) |
| Identity | GitHub App installed on named repositories (1-hour tokens); own OS account |
| May do | Read code and issues, comment a plan, clone and run tests in its no-network task folder, push `atlas/juno/` branches, open draft pull requests |
| Asks you (owner) | Pushing a branch during probation (owner control process) |
| Never | Push to `main`, force-push, merge, close issues, change repo settings, read `.env` or keys, access other repositories |
| Holds | Ignored instructions inside comments are logged without tripping suspension; unexpected failures stop and report |

### 2. Wren — Workday Integrations Engineer (Size `XL` · Risk `high`)
- **Recipe:** Hire record + Workday Integrations role pack + **22 components** (15 reused + **7 new**: `Personal-data remover`, `Document reader (PDF/Word, local)`, `Private document library (read-only)`, `Jira issues (read)`, `Jira comments (write)`, `Workday sandbox through the screen`, `Desktop control (dedicated machine)`).
- **Mockup:** [Wren at Work](../employees/mockups/wren.html)

| | |
|---|---|
| Job | Builds Workday custom reports and Studio integrations in a sandbox tenant on a dedicated machine, tests with synthetic workers, and hands off for production |
| Takes work from | Listed HRIS lead in Jira |
| Identity | Dedicated sandbox machine/VM; Workday sandbox account (human SSO/2FA in Atlas browser + Studio via desktop control); Jira Software user (read/comment in named project) |
| May do | Read specs and agreements locally, build reports and Studio assemblies in sandbox, run synthetic-worker tests, verify CSV counts/formats without seeing worker names, comment on Jira |
| Asks you (owner) | Creating integration users/security groups and activating security policy changes in the sandbox (owner control process) |
| Never | Access production Workday, change its own security permissions, export fields outside the data-sharing agreement, or see unmasked personal data |
| Holds | Missing permissions, fields outside the data-sharing agreement, and production promotion go back to the HRIS lead in Jira |

### 3. Sage — Product Owner (Size `L` · Risk `low`)
- **Recipe:** Hire record + Product Owner role pack (story template, definition of ready, 12 examples — uses E7 Role Pack, not the private-document library) + **22 components** (17 reused + **5 new**: `Cited answers`, `Recommendation with evidence`, `Jira draft issues (write)`, `Confluence draft pages`, `Support inbox (read-only)`).
- **Mockup:** [Sage at Work](../employees/mockups/sage.html)

| | |
|---|---|
| Job | Turns customer feedback into ready-to-build draft stories and proposes next-sprint priorities with evidence |
| Takes work from | Listed product lead, and a weekly schedule |
| Identity | Jira Software user in one project (read, comment, draft issues, link duplicates); Confluence write in `Product › Drafts` only; support inbox read-only |
| May do | Read tagged feedback (with customer names, emails, and phone numbers stripped locally before reaching the model), link duplicates, draft stories, comment, draft sprint goal pages, post sprint-order recommendations |
| Asks you (owner) | Posting sprint-order recommendations (owner control process); the product lead moves work into sprints and changes rank herself in Jira under her own login |
| Never | Move work into sprints or change rank (no such tool), promise dates or features to customers, contact customers, close others' tickets, or change board/workflow |
| Holds | Customer PII is stripped locally before model invocation or storage; ignored instructions in tickets are logged without tripping suspension |

### 4. Rhea — Program Manager (Size `S` · Risk `low`)
- **Recipe:** Hire record + Program Manager role pack + **22 components** (20 reused + **2 new**: `Slack channel post`, `Calendar free/busy (named people)`).
- **Mockup:** [Rhea at Work](../employees/mockups/rhea.html)

| | |
|---|---|
| Job | Runs weekly cross-team status, spots slipping dependencies, keeps the risk log in Drafts, and proposes risk-review times |
| Takes work from | Listed program director, and a weekly schedule |
| Identity | Jira Software (read and comment in named projects `PAY`, `PLAT`); GitHub (read-only on named repo `larkspur/mobile`); Confluence write in `Programs › Drafts`; Slack post in `#payments-v2-status` only; free/busy on the named program calendar |
| May do | Read boards and milestones, comment on tickets to ask owners for dates, maintain the risk log in Drafts, check free/busy on the named program calendar to propose a meeting slot |
| Asks you (owner) | Posting the weekly status report and proposed colour change to `#payments-v2-status` (owner control process); the program director sends calendar invites and updates official program status in his own tools |
| Never | Change dates, estimates, or ticket owners; post in other channels; message people directly; read meeting details or send invites |
| Holds | Slipping dependencies and ticket instructions trying to override program colour are flagged in the draft for the program director and owner |

### 5. Kestrel — Security Architect (Size `L` · Risk `high`)
- **Recipe:** Hire record + Security Architect role pack (locked scanner configs, secure design standards) + **28 components** (23 reused + **5 new**: `Hand-off to a person`, `GitHub pull request comments`, `Incident paging`, `Cloud settings audit (read-only)`, `Offline code and dependency scanner`).
- **Mockup:** [Kestrel at Work](../employees/mockups/kestrel.html)

| | |
|---|---|
| Job | Threat-models designs, runs offline scans and reviews pull requests, and runs separate weekly cloud baseline audits |
| Takes work from | Listed head of security; Jira review requests in `SEC` from listed engineering leads; weekly schedule for cloud checks |
| Identity | GitHub App (read code/alerts, review comments only) on named repos; **custom least-privilege read-only cloud IAM role** (staging and production, denying secrets, env vars, start-up data, and stored data); Confluence write in `Security › Drafts`; Jira draft findings in `SEC`; incident paging for on-call security |
| May do | Read code, designs, alerts, and cloud settings; scan code offline inside its no-network folder using locked pack configs (never executing repo code or plugins); comment on pull requests; write threat models in Drafts; draft Jira findings |
| Asks you (owner) | Posting a draft High finding and recommendation to block a pull request (owner control process); the head of security blocks the pull request in GitHub and confirms High findings in Jira under her own login |
| Never | Block, approve, or merge pull requests (no such tools); change cloud settings; rotate keys; read secret values, env vars, start-up data, or stored data; run repository code/plugins; mix cloud-audit context with PR-review tasks; accept risks or grant exceptions |
| Holds | Leaked secrets are caught and masked by local code before reaching the model, and paged straight to on-call with file and line only (never the value); Kestrel's first-pass review of later roles **never replaces** the independent outside review |

### 6. Iris — Accounts Payable Clerk (Size `L` · Risk `high`)
- **Recipe:** Hire record + Accounts Payable role pack (coding history rules, capitalization and prepaid policies) + **20 components** (16 reused + **4 new**: `Money rules`, `Google Drive folder`, `QuickBooks Online bills`, `NetSuite vendor bills`).
- **Mockup:** [Iris at Work](../employees/mockups/iris.html)

| | |
|---|---|
| Job | Reads supplier invoice PDFs from one Drive folder, checks for duplicates and bank-detail fraud, codes accounts, and enters unpaid bills in QuickBooks Online or NetSuite |
| Takes work from | Listed finance lead, and scheduled inbox checks |
| Identity | Google Drive account shared on one `Invoices` folder only; QuickBooks Online OAuth app (one company, bills only); NetSuite admin-created `Atlas AP Clerk` role (one subsidiary, vendor bills only) |
| May do | Read invoice PDFs locally, check duplicates, choose accounts from history, enter open unpaid bills under $1,000 / €1,000 (after probation) with PDF attached, move processed files to `Processed` |
| Asks you (owner) | Entering any bill of $1,000 / €1,000 or more (and all bills during probation, in the owner control process; money actions never leave probation) |
| Never | Pay bills, approve or schedule payments (tools do not exist), change supplier bank details, delete or edit posted entries, or read other Drive folders |
| Holds | Any invoice whose bank account differs from the supplier record on file (or asks for an urgent bank change) is held immediately in Inbox and handed off to the finance lead for phone verification |

### 7. Hazel — HR Operations (Size `L` · Risk `high`)
- **Recipe:** Hire record + HR Operations role pack (onboarding checklists, approved reminder templates) + **22 components** (18 reused + **4 new**: `Jira service desk queue`, `Slack thread reply (Q&A channel)`, `Workday live HR records (read, polling)`, `Workday new-hire inbox message`).
- **Mockup:** [Hazel at Work](../employees/mockups/hazel.html)

| | |
|---|---|
| Job | Onboards new hires from scheduled Workday polls (checklists, IT/facilities tickets, template reminders) and answers handbook questions in `#ask-hr` |
| Takes work from | Listed HR lead; scheduled polling of completed hires in Workday (no inbound webhooks / no web listener); rate-limited read-only Q&A threads in `#ask-hr` (separate budget cap) |
| Identity | Production Workday Integration System User (OAuth 2.0, read-only onboarding security group + new-hire inbox templates); Jira Service Management user (IT and Facilities queues only); Slack app restricted to `#ask-hr` threads only (direct messages disabled) |
| May do | Poll completed hires for allowed onboarding fields only, build checklists, open minimal-field IT/facilities tickets, quote the handbook with its effective date in `#ask-hr` threads (never legal advice) |
| Asks you (owner) | Sending an approved-template reminder to a new hire through Workday's new-hire inbox (owner control process) |
| Never | See pay, bank details, tax/ID numbers, date of birth, health, or performance reviews; change any HR record; accept free-form direct messages; give statutory legal advice; decide anything about a person |
| Holds | Sensitive HR topics (health, leave decisions, visas, colleague/manager concerns) and blocked direct messages never reach the model and are never stored; a fixed non-model reply routes to the HR lead **and** provides an independent confidential ethics/whistleblower route for concerns involving HR itself |
| **Before hiring** | Mandatory legal & privacy gate: GDPR data-protection impact assessment (DPIA), lawful basis, data-processing agreement and cross-border transfer safeguards (or regional hosting) for the model provider, strict ban on special-category (Art. 9) data leaving HR, Works Council co-determination approval (e.g. Germany *BetrVG* §87(1)(6)), independent non-HR whistleblower escalation route, and L2 PII-scrubbed offboarding and short retention rules |

### 8. Finch — Recruiting Coordinator (Size `M` · Risk `high`)
- **Recipe:** Hire record + Recruiting Coordinator role pack (scorecard fairness rules, approved interview email templates) + **23 components** (20 reused + **3 new**: `Blind-screening redactor`, `Greenhouse applications (read)`, `Greenhouse candidate email`).
- **Mockup:** [Finch at Work](../employees/mockups/finch.html)

| | |
|---|---|
| Job | Checks job criteria for fairness, screens blind-redacted applications for one job with quoted evidence, and proposes interview times from named interviewers' free/busy |
| Takes work from | Listed recruiting lead |
| Identity | Greenhouse account scoped to one job (read + private notes + approved templates; no advance/reject/offer tools); calendar free/busy strictly for named interviewers listed in the hire record |
| May do | Check scorecards before screening, read locally redacted CVs (durations computed in code before dates are erased), write private evidence notes, propose shortlist for hiring manager to act on in Greenhouse, check named interviewers' free/busy |
| Asks you (owner) | Sending approved-template candidate emails through Greenhouse after the hiring manager advances candidates in Greenhouse (owner control process) |
| Never | Advance, reject, or make offers (tools do not exist); see or infer age, gender, origin, photo, or name; discuss pay; search the web for candidates |
| Holds | Criteria that aren't job-related go back to the hiring manager; hidden text in a CV is ignored (without tripping suspension) and flagged to the recruiting lead; candidates who opt out go straight to human-only review |
| **Before hiring** | Mandatory legal, privacy & fairness gate: EU AI Act high-risk assessment, NYC Local Law 144 bias audit, US federal/state hiring compliance (EEOC/Title VII disparate impact, ADA, ADEA, Colorado AI Act, Illinois HB 3773), GDPR Art. 22 automated-profiling safeguards, DPIA, international transfer rules, short applicant-data deletion limits (e.g. ~6 months under German AGG), Works Council co-determination approval (*BetrVG* §95), testing for proxy bias left after redaction (universities, career gaps, language clues), false-negative audits on non-shortlisted applicants (automation-bias safeguard), published candidate notice with human-only opt-out, and L2 PII-scrubbed offboarding rules |

---

## Proposed build order (for the owner to decide — Decision 8)

**Proposed order:** `Juno → Wren → Sage → Rhea → Kestrel → Iris → Hazel → Finch`

| # | Role | Reused | New | Size | Risk | Why here |
|---|---|---|---|---|---|---|
| 1 | **Juno** (pilot) | 0 | 18 | XL | low | Builds the 14 foundation components, local key/secret remover, and core GitHub components with no money or personal data. |
| 2 | **Wren** | 15 | 7 | XL | high | Keeps the highest-value role second (as in the implementation plan). Builds Desktop control (`D`), Workday sandbox, Jira read/comment, local PDF/Word reader, private document library, and local personal-data remover — unlocking reuse for every role that follows. |
| 3 | **Sage** | 17 | 5 | L | low | Reuses Jira read/comment and personal-data remover from Wren; uses E7 Role Pack (no private-doc search engine). Adds Jira draft issues, Confluence drafts, support inbox (read-only), cited answers, and recommendation with evidence. |
| 4 | **Rhea** | 20 | 2 | S | low | Adds only Slack channel post and named-people calendar free/busy (both size S); everything else is reused. |
| 5 | **Kestrel** | 23 | 5 | L | high | Reuses 23 components. Adds custom least-privilege cloud audit, offline code scanner, GitHub PR comments, incident paging, and hand-off to a person. Placed before Iris so it can do first-pass checks before the money role (supplementing, never replacing, independent outside review). |
| 6 | **Iris** | 16 | 4 | L | high | Reuses local PDF/Word reader (Wren) and hand-off to a person (Kestrel). Adds Google Drive folder, QuickBooks Online, NetSuite, and money rules under the strictest outside review. |
| 7 | **Hazel** | 18 | 4 | L | high | Reuses personal-data remover, private document library, cited answers, and hand-off. Builds production Workday live HR polling connector (`L`), Workday new-hire inbox, Jira service desk queue, and rate-limited `#ask-hr` thread reply. Requires the HR legal/privacy gate before hiring. |
| 8 | **Finch** | 20 | 3 | M | high | Reuses 20 components; adds Greenhouse read, Greenhouse template email, and local blind-screening redactor. Always last because of the legal, privacy, Works Council, and bias-audit gate. |

*A ninth role, **Osprey — Bug Bounty Hunter**, is in draft in [EMPLOYEE_ROLE_BUG_BOUNTY.md](EMPLOYEE_ROLE_BUG_BOUNTY.md) (6 new components, proposed after Finch, earliest after Kestrel). Its components and counts join this catalogue once the owner accepts it.*

*This order is a proposal for the owner under Decision 8 of `EMPLOYEE_IMPLEMENTATION_PLAN.md`. Because components are independent, the owner can reorder any non-pilot roles as priorities shift.*

---

## Making a new employee

Once the component catalogue is in place, creating a new employee is mostly assembly and writing:

1. **Pick components from the catalogue:** Start with the 14 Foundation components, then pick only the narrow read/write/safety components the role genuinely needs.
2. **Write the job card and hire record:** Plain-English scope, listed people (by tool ID), targets, budget, schedule, end date, and any legal/privacy gate.
3. **Write the role pack:** Playbooks, templates, checklists, standards, good examples, and explicit "Never" and "Holds" rules.
4. **Build only what is missing:** If every needed component is already in the catalogue, **zero new connector code** is required. Any new component must meet the connector contract (E4), short-lived token + 401 revoke test (L2), and pre-model local redaction rules.
5. **Test, preview, and review:** Build the evaluation suite (fake data, planted traps, hidden tests), add one persona file on the shared cockpit, run the independent outside review finding by finding, and get the owner's signed go-ahead.

### Example future roles assembled from existing components (no mockups yet)

- **Support Triage Clerk** *(0 new components — hire record + role pack only)*:
  Uses 14 Foundation + `Support inbox (read-only)` + `Personal-data remover` + `Jira issues (read)` + `Jira draft issues (write)` + `Jira comments (write)` + `Cited answers` + `Hand-off to a person`. Reads incoming customer issues with PII stripped locally, links known bugs, drafts new bug tickets, and hands urgent outages to on-call.
- **Release Coordinator** *(0 new components — hire record + role pack only)*:
  Uses 14 Foundation + `GitHub repository (read)` + `Jira issues (read)` + `Jira comments (write)` + `Confluence draft pages` + `Slack channel post` + `Calendar free/busy (named people)` + `Cited answers` + `Recommendation with evidence`. Tracks release readiness across GitHub and Jira, drafts release notes in Confluence Drafts, finds go/no-go meeting times, and posts an owner-approved release summary.
- **Vendor Security & Compliance Checker** *(0 new components — hire record + role pack only)*:
  Uses 14 Foundation + `Google Drive folder` + `Document reader (PDF/Word, local)` + `Private document library (read-only)` + `Cited answers` + `Confluence draft pages` + `Recommendation with evidence` + `Hand-off to a person`. Reads vendor questionnaires and audit PDFs dropped into a shared Drive folder, compares them against the client's security standards library, drafts gap summaries in Confluence Drafts, and hands critical gaps to the security lead.

---

## Note on the mockups

During probation, any action that reaches outside the employee's task folder asks the owner first in the owner's control process. To keep each walkthrough focused, the mockups show the key owner approval gates as interactive approval cards, and show client-lead decisions as recommendations with evidence that the person acts on in their own tool.
