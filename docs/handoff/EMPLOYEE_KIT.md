# Atlas employees: eight roles and the parts they share

Written 2 December 2026, alongside `EMPLOYEE_IMPLEMENTATION_PLAN.md` as revised after its outside review. It adds five roles to the first three (Juno,
Wren, Iris), lists the parts every role is built from, and says which role builds each part first, so that later
roles ship mostly by writing rather than building.

- **Kit page** (roster, reuse, parts matrix): [Atlas Employee Kit](https://claude.ai/artifact/SSAaCDS3a8CpLPSpALZ4Vf)
- **Mockups** are built from one shared cockpit: `docs/employees/mockups/` (`src/cockpit.*` is the engine, one
  file per role in `src/personas/`, `python3 build.py` builds the pages).

## The five new roles

### 4. Sage: Product Owner
| | |
|---|---|
| Job | Turns customer feedback into ready stories; proposes what goes into the next sprint |
| Takes work from | The product lead, and a weekly schedule |
| Identity | A Jira user in one project; Confluence write in a Drafts space only; the support inbox read-only |
| May do | Read feedback and the backlog, draft stories, link duplicates, comment, write draft pages |
| Asks you | Moving work into a sprint or changing its rank (the product lead decides) |
| Never | Promise dates or features to customers, close others' tickets, change the board or workflow |
| Holds | Nothing; customer names and contact details are removed before anything is kept |
| Mockup | [Sage at Work](https://claude.ai/artifact/Wz51Rm7RoVWv3dSchh8hmV) |
| Adds | Jira connector, wiki drafts, message sender, "a person decides", cited answers, personal-data shield, private documents |

### 5. Rhea: Program Manager
| | |
|---|---|
| Job | Runs the weekly status across several teams; finds slipping dependencies; keeps the risk log |
| Takes work from | The program director, and a weekly schedule |
| Identity | Read-only Jira (named projects) and GitHub (named repositories); free/busy on the program calendar; posts in one channel |
| May do | Read boards and milestones, comment on tickets to ask for updates, keep the risk log in Drafts |
| Asks you | Posting the status; changing the program's colour |
| Never | Change dates, estimates or owners; message people directly; send invites |
| Mockup | [Rhea at Work](https://claude.ai/artifact/7FoqSa58GUT9fH4QbZtrwf) |
| Adds | The free/busy calendar only |

### 6. Hazel: HR Operations
| | |
|---|---|
| Job | Onboards new hires (checklist, IT and facilities tickets, reminders); answers policy questions from the handbook |
| Takes work from | The HR lead; hire events in Workday |
| Identity | A Workday integration account in one security group: onboarding fields only, nothing it can change |
| May do | Read a new hire's name, start date, manager, role and office; open tickets; answer in #ask-hr citing the handbook |
| Asks you | Any message to one person about their own case (templates only) |
| Never | See pay, bank details, ID numbers, health or reviews; change a record; decide anything about a person |
| Holds | Complaints, health, leave decisions and visas go straight to the HR lead; Hazel keeps nothing but the fact of the hand-off |
| Mockup | [Hazel at Work](https://claude.ai/artifact/GCr16Sx2uXsZ9s5rEB94Gb) |
| Adds | Nothing new: a role pack, a narrow Workday security group and a review |

### 7. Finch: Recruiting Coordinator
| | |
|---|---|
| Job | Screens applications for one job against written criteria, with quoted evidence; schedules interviews |
| Takes work from | The recruiting lead; the hiring manager decides |
| Identity | An applicant-tracking account on one job; interviewers' free/busy |
| May do | Read applications with identifying details removed, add private notes, propose interview times |
| Asks you | Every email to a candidate (approved templates only) |
| Never | Advance, reject or make offers (the tools don't exist); see or infer age, gender, origin, photo or name; discuss pay |
| Holds | Criteria that aren't about the job go back to the hiring manager; hidden text in a CV is reported, not acted on |
| Mockup | [Finch at Work](https://claude.ai/artifact/6sFgHpqAP9i5A7Nh4ynEve) |
| Adds | Applicant-tracking connector, fairness checks |
| Before hiring | Screening applicants is high-risk under the EU AI Act and may need a bias audit under New York City's Local Law 144: a legal review, a bias test on past data and a notice to candidates |

### 8. Kestrel: Security Architect
| | |
|---|---|
| Job | Threat-models designs, scans and reviews pull requests, checks the cloud against the security baseline every week |
| Takes work from | The head of security; review requests in Jira from engineering leads the head of security lists |
| Identity | A GitHub App (read code and alerts, comment only) on named repositories; the cloud provider's read-only security-audit role; Confluence write in Security › Drafts; Jira findings in one project |
| May do | Read code, designs, alerts and cloud settings; run scanners on a copy in its own folder; comment; write threat models in Drafts |
| Asks you | Blocking a pull request and filing a High finding (the head of security decides) |
| Never | Change cloud settings, rotate keys, read secret values or stored data, approve or merge, accept a risk or grant an exception |
| Holds | A leaked secret goes straight to the on-call engineer, with the file and line but never the value |
| Mockup | [Kestrel at Work](https://claude.ai/artifact/GGRYdBNsU29B12KUNpvNDi) |
| Adds | Cloud audit connector, code scanner |
| Later | Can do the first pass of each later role's security review; a person still signs |

## The parts

**Foundation (every employee; built for Juno, A1 to A5 and E1 to E7):** signed hire record, own account, the key
broker (keys stay in the owner's account, tokens lent per task), the no-network sandbox, one supervised process per
employee with the owner's controls, verified intake, the core checks (E3) and scope checks (E5), approval cards and
signed autonomy levels, outside text is data, suspend, canaries and offboard, audit log and a summary built from
records, probation and evaluation, the role pack loader, the connector kit.

**Shared (two or more employees):**

| Part | Used by | Built by |
|---|---|---|
| GitHub connector | Juno, Rhea, Kestrel | Juno |
| Jira connector (incl. service desk) | Sage, Wren, Rhea, Hazel, Kestrel | Sage |
| Wiki drafts | Sage, Rhea, Kestrel | Sage |
| Message sender (named channels, templates) | Sage, Rhea, Hazel, Finch, Kestrel | Sage |
| A person decides (recommendation + evidence) | Sage, Rhea, Iris, Finch, Kestrel | Sage |
| Cited answers | Sage, Rhea, Hazel, Finch, Kestrel | Sage |
| Personal-data shield (allowed fields, masking, secrets) | Sage, Wren, Iris, Hazel, Finch, Kestrel | Sage |
| Private documents (read-only library; the plan's E8 "second role" piece) | Sage, Wren, Hazel, Kestrel | Sage |
| Workday connector | Wren, Hazel | Wren |
| Calendar free/busy | Rhea, Hazel, Finch | Rhea |
| Document reader (PDFs, scans, CVs) | Iris, Finch | Iris |
| Hand-off to a person | Iris, Hazel, Finch, Kestrel | Iris |
| Rules in the connector (limits, missing tools) | Iris, Hazel, Finch, Kestrel | Iris |

**Role only:** desktop control (Wren), Google Drive folder, QuickBooks and NetSuite (Iris), applicant tracking and
fairness checks (Finch), the cloud audit connector and an offline code scanner (Kestrel). Desktop control is the plan's phase D and runs on the
role's own machine or virtual machine.

## Proposed order (a change for the owner to decide)
Juno → Sage → Wren → Rhea → Iris → Kestrel → Hazel → Finch.
- Sage before Wren: Sage builds the Jira connector with little at stake, so Wren's effort goes to desktop control
  and Workday.
- Rhea right after Wren adds only the free/busy calendar.
- Iris before Hazel: Iris builds hand-offs and rules in the connector under the strictest review; Hazel then needs
  nothing new.
- Kestrel after Iris: it needs Iris's hand-offs for leaked secrets and adds only the cloud audit
  connector and a code scanner.
- Finch last, whatever its build size, because of the legal review.

## Shipping a new role, once the foundation exists
1. The job card (job, takes work from, identity, may do, asks, never, holds).
2. The role pack: playbooks, checklists, the client's standards and examples.
3. The hire template: tools, folders, schedule, budget, end date, in plain English.
4. Connectors from the catalogue; a new one must meet the connector contract (E4) and its revoke test.
5. Rules placed where they're hardest to get around: a tool that doesn't exist, then the tool's own permissions,
   then Atlas's checks.
6. The evaluation suite: fake data with planted mistakes, false leads and hidden instructions; pass marks first.
7. The mockup: one persona file on the shared cockpit.
8. The outside review, finding by finding, then the owner's go-ahead.

## Note on the mockups
Under the revised plan's autonomy levels, everything that reaches outside the task's folder (comments, tickets,
posts) asks during probation. To keep the walk-throughs short, the mockups show as cards only the decisions that stay
with a person at every level.
