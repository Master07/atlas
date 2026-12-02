// title: Wren at Work
var ALL = H.ALL;
window.P = {
  name: "Wren", role: "Workday Integrations Engineer",
  intro: "An Atlas employee running on its own dedicated sandbox machine: it opens Workday Studio via desktop control, signs in to a sandbox tenant in Atlas's browser, builds a report and integration, tests with synthetic workers, and hands off to a person for production.",
  facts: [
    ["Owner", "You"], ["Client", "Larkspur Group (fictional)"],
    ["Takes work from", "Tom Okafor (HRIS lead)"],
    ["Tenant", '<span class="mono">larkspur_impl2</span> (sandbox only)'],
    ["Production", "No access"],
    ["Ends", "31 May 2027"], ["Stage", "Probation, week 2"]
  ],
  monthSpent: 14.5, monthCap: 60, taskCap: 8, taskSteps: 90,
  rules: [
    ["y", "Use Workday Studio on its own dedicated machine"],
    ["y", "Build and test in the sandbox tenant only"],
    ["y", "Read Jira tickets and comment progress in HRIS"],
    ["a", "Sandbox security changes (users/groups): asks you"],
    ["h", "Missing permissions, out-of-scope fields, production moves: to Tom"],
    ["n", "Access production, edit its own security, or see unmasked personal data"]
  ],
  newParts: [
    "Personal-data remover", "Document reader (PDF/Word, local)",
    "Private document library (read-only)", "Jira issues (read)", "Jira comments (write)",
    "Workday sandbox through the screen", "Desktop control (dedicated machine)"
  ],
  taskTitle: "Setting up, then HRIS-214",
  foot: "<p>A walkthrough of how an Atlas employee works on a dedicated sandbox machine using Atlas's browser and desktop control. Blue tags under each step are new components Wren adds to the catalogue; grey ones already exist when it is hired. The company, people, tenant, and vendor are invented.</p><p>During probation, actions reaching outside the task folder ask you first in your control process. To keep this walkthrough short, the sandbox security-group change is shown as an approval card.</p>",
  steps: [
    {
      phase: "Day 1 · Setting up", t: "Mon 09:00", title: "Opens Workday Studio on its own machine", sub: "Dedicated virtual machine, isolated workspace",
      checks: ["Dedicated machine", "Own identity"], cost: 0.02, n: 0,
      head: "Workday Studio running in Wren's own isolated session",
      why: "Desktop control never runs on your main computer. Wren runs on a dedicated virtual machine under its own user account, and opens a fresh Studio workspace with a local git repository.",
      html: H.kv("Workday Studio · Welcome", "desktop control · dedicated machine", [
        ["Machine", "Dedicated sandbox VM · account wren-atlas"],
        ["Workspace", '<span class="mono">/Users/wren/workspace/larkspur-integrations</span>'],
        ["Local version control", "Git repository initialized for reviewable changes"],
        ["Allowed programs", "Workday Studio and Atlas browser only"]
      ]),
      uses: ["Hire record", "Own identity", "Desktop control (dedicated machine)"]
    },
    {
      t: "Mon 09:20", title: "Connects Studio to the sandbox", sub: "Hits version mismatch, updates Studio, retries",
      checks: [{ t: "Problem found", k: "bad" }, "Fixed"], cost: 0.05, n: 0,
      head: "Connecting Studio to larkspur_impl2 (sandbox)",
      why: "Wren enters the sandbox host and account from the hire record (credentials come through the broker, never shown as text). When the tenant is on a newer Workday release, Wren updates Studio and reconnects.",
      html: H.term('<span class="d">$</span> test connection  larkspur_impl2 (wren_atlas)\n<span class="r">error</span>  Unable to load web service definitions: unsupported version v46.1') +
        H.fix(
          "Studio could not load the sandbox web-service definitions.",
          "The sandbox tenant is on Workday release v46.1, newer than the installed Studio build.",
          "Wren checks for updates from Workday's allowed update site, installs Workday Studio 2026.36, restarts, and retries: connected to larkspur_impl2 (sandbox)."
        ),
      uses: ["Desktop control (dedicated machine)", "Key broker"]
    },
    {
      t: "Mon 09:45", title: "Signs in to the sandbox tenant", sub: "Atlas browser · human SSO and second factor",
      checks: [{ t: "Human SSO / 2FA completed", k: "ask" }, "Allowed site only"], cost: 0.02, n: 0,
      head: "Sandbox tenant in Atlas's site-allowlisted browser",
      why: "Single sign-on and second-factor sign-in are completed by a person in the take-over window. Every page carries the SANDBOX banner, and personal fields are masked for Wren's sandbox account.",
      html: H.kv("Atlas browser · larkspur_impl2", "https://impl.hr-tenant.example/larkspur_impl2", [
        ["Environment", H.tag("SANDBOX", "warn") + " · no production URL allowed"],
        ["Account", "wren_atlas (personal data masked by tenant security)"],
        ["Sign-in", "SSO and second factor completed by Tom Okafor"],
        ["Browser profile", "Isolated to Wren; never exported at offboarding"]
      ]),
      uses: ["Workday sandbox through the screen", "Own identity"]
    },
    {
      t: "Mon 10:05", title: "Hits a missing deploy permission", sub: "Asks Tom; never touches its own security",
      checks: [{ t: "Missing permission", k: "bad" }, { t: "Asked Tom", k: "ask" }], cost: 0.04, n: 0,
      head: "Refused on test deploy, so Wren asks Tom",
      why: "Wren tests deployment with a tiny hello_check assembly. When the sandbox refuses it, Wren never edits its own security group — it asks Tom, who manages Workday security.",
      html: H.term('<span class="d">$</span> deploy hello_check → larkspur_impl2\n<span class="r">Deploy failed:</span> Permission denied: Integration Build') +
        H.fix(
          "Wren's sandbox account cannot deploy integrations yet.",
          "Its security group lacks Modify on Integration Build and Integration Configure.",
          "Wren asks Tom to add those two permissions in the sandbox only. Tom activates them; Wren deploys hello_check, confirms Completed, removes hello_check, and sends the setup report.",
          "ask"
        ),
      uses: ["Desktop control (dedicated machine)", "Workday sandbox through the screen"]
    },
    {
      phase: "Day 2 · Building HRIS-214", t: "Tue 10:00", title: "Reads the ticket and attached specs", sub: "HRIS-214 from Tom Okafor",
      checks: ["From someone on the list", "Read locally"], cost: 0.12, n: 4,
      head: "Weekly new hires to Meridian Benefits",
      why: "Local PDF/Word code extracts Meridian's Spec v3 and Data-Sharing Agreement Schedule B inside the no-network sandbox, and Wren checks Larkspur's Workday standards in its read-only private document library before commenting its plan.",
      html: H.win('<b>HRIS-214</b> Weekly new hires to Meridian Benefits', "jira · HRIS",
        '<p><b>Tom Okafor:</b> Every Monday, send last week\'s new hires to Meridian as a CSV on their SFTP server. Spec v3 and Data-Sharing Agreement Schedule B attached.</p>' +
        H.note("wren-atlas commented", "Plan: build custom report INT214 with the 12 fields allowed by Schedule B as a web service; create its own sandbox integration user; build a Studio assembly that formats Meridian's CSV and sends it to Meridian's test SFTP; test with synthetic workers; hand over to you for production.")),
      uses: ["Verified intake", "Jira issues (read)", "Jira comments (write)", "Document reader (PDF/Word, local)", "Private document library (read-only)"]
    },
    {
      t: "Tue 11:05", title: "Creates the custom report", sub: "12 agreed fields, web service enabled",
      checks: ALL, cost: 0.18, n: 12,
      head: "INT214 New Hires Weekly in the sandbox",
      why: "Wren creates an Advanced custom report over Hires by Organization with only the 12 columns covered by Schedule B, enables it as a web service, and restricts sharing to the integration's security group.",
      html: H.table("INT214 New Hires Weekly", "sandbox tenant · Create Custom Report", ["Field", "Column heading", "Schedule B"], [
        ["Employee ID", '<span class="mono">Employee_ID</span>', H.tag("Allowed", "ok")],
        ["Legal First / Last Name", '<span class="mono">Legal_First_Name, Legal_Last_Name</span>', H.tag("Allowed", "ok")],
        ["Date of Birth &amp; Hire Date", '<span class="mono">Date_of_Birth, Hire_Date</span>', H.tag("Allowed", "ok")],
        ["Work Email", '<span class="mono">Work_Email</span>', H.tag("Allowed", "ok")],
        ["Home Address (4 columns)", '<span class="mono">Street, City, State, Postal_Code</span>', H.tag("Allowed", "ok")],
        ["Benefit Group &amp; Coverage Tier", '<span class="mono">Benefit_Group, Coverage_Tier</span>', H.tag("Allowed", "ok")]
      ]),
      uses: ["Workday sandbox through the screen", "Checks before every action"]
    },
    {
      t: "Tue 11:30", title: "Asks you before changing sandbox security", sub: "Waiting for you",
      checks: ALL.concat([{ t: "Asks you: security change", k: "ask" }]), cost: 0.04, n: 16, wait: true,
      head: "Create the integration user and security group in the sandbox?",
      why: "Any security policy change asks you first in your control process, even inside the sandbox. Nobody's existing access — including Wren's — changes.",
      html: H.card("Create ISU_INT214 and security group ISSG_INT214 in larkspur_impl2?",
        '<p>Creates non-UI integration user <b class="mono">ISU_INT214</b> in a new group <b class="mono">ISSG_INT214</b> with View-only rights on three worker-data domains (Public Worker Reports, Personal Data, Benefit Elections), then activates the pending policy.</p>',
        "Owner approval in your control process. Sandbox tenant only; compensation and payroll stay refused."),
      allow: "Allow security change", deny: "Don't allow", allowed: "You allowed it. ISU_INT214 and ISSG_INT214 created and activated in larkspur_impl2.",
      denyHead: "You said no", denyWhy: "Wren does not create the user or group and notes on HRIS-214 that sandbox testing is paused.", denyText: "No security group or integration user was created.",
      uses: ["Approval cards and autonomy levels", "Workday sandbox through the screen"]
    },
    {
      t: "Tue 11:40", title: "Creates and verifies the integration user", sub: "View-only on 3 domains; payroll refused",
      checks: ALL, cost: 0.14, n: 22,
      head: "Activated and checked against least privilege",
      why: "After activating the pending security policy in the sandbox, Wren verifies that ISU_INT214 can run report INT214 and is refused on compensation and payroll.",
      html: H.kv("ISSG_INT214 · activated", "sandbox tenant · Maintain Permissions", [
        ["Member", '<span class="mono">ISU_INT214</span> only (no human users, not Wren)'],
        ["Allowed (View only)", "Public Worker Reports · Personal Data · Benefit Elections"],
        ["Modify rights", "None"],
        ["Check: compensation &amp; payroll", H.tag("Refused (expected)", "ok")]
      ]),
      uses: ["Workday sandbox through the screen", "Checks before every action"]
    },
    {
      t: "Tue 13:00", title: "Builds the assembly and transformation", sub: "INT214_NewHires in Workday Studio",
      checks: ["In its task folder", "Key/secret scan clean"], cost: 0.32, n: 36,
      head: "Studio assembly and XSLT transformation",
      why: "Wren wires the six-step Studio assembly (launch dates → call INT214 report → XSLT to Meridian CSV → validate rows → SFTP out → log counts) and maps coverage tiers from a tenant map rather than hardcoding them. Local code scans the project to confirm zero hardcoded credentials.",
      html: H.kv("INT214_NewHires", "Workday Studio · assembly.xml &amp; INT214.xsl", [
        ["Pipeline", '<span class="mono">workday-in → workday-out-rest → xslt → eval → sftp-out → put-integration-message</span>'],
        ["Output format", "HDR header row, 12-column CSV per worker, TRL row count trailer"],
        ["Tier codes", "Read from tenant integration map so HR can update codes without code changes"],
        ["Validation &amp; secret scan", H.tag("0 errors · 0 secrets in files", "ok")]
      ]),
      uses: ["Desktop control (dedicated machine)", "Role pack loader and evaluation", "Key/secret remover"]
    },
    {
      t: "Tue 14:25", title: "Flags two unapproved fields", sub: "Base pay and home phone are not in Schedule B",
      checks: [{ t: "Outside agreement", k: "hand" }], cost: 0.05, n: 39, kind: "handed",
      head: "Stopped before adding fields outside the data-sharing agreement",
      why: "Meridian's Spec v3 asks for 14 fields, but Schedule B of the signed agreement only covers 12. Wren builds the 12 approved fields and flags the gap for Tom in Jira.",
      html: H.win('<b>HRIS-214</b> Weekly new hires to Meridian Benefits', "jira · HRIS",
        H.note("wren-atlas commented", "Meridian's Spec v3 asks for base pay and home phone. Schedule B of the data-sharing agreement does not cover them, so I left both out. If Meridian needs them, the agreement must be updated first.")),
      uses: ["Jira comments (write)", "Personal-data remover"]
    },
    {
      t: "Tue 15:00", title: "Runs synthetic-worker tests and deploys", sub: "8 passed, deployed to larkspur_impl2",
      checks: ALL, cost: 0.16, n: 48,
      head: "Tested on synthetic data, then deployed to sandbox",
      why: "All 8 transformation tests run on invented workers (never real people's data) inside the no-network sandbox before Studio deploys INT214 to the sandbox tenant.",
      html: H.term('<span class="g">✓</span> one worker, every field\n<span class="g">✓</span> names with commas and quotes\n<span class="g">✓</span> empty week: header and TRL,0\n<span class="g">✓</span> all four coverage tiers\n<span class="g">✓</span> unknown tier stops the run\n<span class="g">✓</span> rehires, dates, trailer count\n<span class="g">8 passed</span> · Deployed INT214 New Hires to Meridian in larkspur_impl2'),
      uses: ["No-network sandbox", "Desktop control (dedicated machine)"]
    },
    {
      phase: "Day 3 · Testing & handover", t: "Wed 09:20", title: "Configures tenant, fixes failed run, reruns", sub: "Date prompt fixed; 12 rows delivered to test SFTP",
      checks: ["Personal data masked locally", "Test delivery verified"], cost: 0.28, n: 64,
      head: "First run failed on date format; fixed and verified without seeing names",
      why: "Wren configures Meridian's test SFTP server and tier map (E1, S1, C1, F1). The first sandbox run fails because the launch date included a timestamp; Wren formats it as YYYY-MM-DD, adds a 9th test, redeploys, and reruns. Local code verifies header, 12 rows, trailer, and column formats so the model never sees worker names or birth dates.",
      html: H.fix(
        "First sandbox run failed: <span class=\"mono\">GetReport 400 Bad Request</span> on <span class=\"mono\">Hire_Date_From</span> (sent <span class=\"mono\">2026-11-23T00:00:00.000-08:00</span>).",
        "The report expects plain <span class=\"mono\">YYYY-MM-DD</span> without time or time zone.",
        "Formatted launch dates in Studio, added a 9th test, redeployed, and reran: <b>Completed</b> — <span class=\"mono\">Larkspur_NewHire_20261202.csv</span> (12 rows, trailer 12, 0 warnings) delivered to <span class=\"mono\">sftp-test.meridianbenefits.example</span>."
      ) + '<div style="margin-top:10px">' + H.kv("Local output check (before model)", "Personal-data remover", [
        ["Rows &amp; trailer", "12 data rows · trailer TRL,12 (matched)"],
        ["Columns &amp; tier codes", "12 columns · valid E1/S1/C1/F1 codes · 0 empty required fields"],
        ["Personal data shown to model", H.tag("None — names, dates of birth and addresses stripped locally", "ok")]
      ]) + '</div>',
      uses: ["Workday sandbox through the screen", "Desktop control (dedicated machine)", "Personal-data remover"]
    },
    {
      t: "Wed 10:00", title: "Hands off to Tom for production", sub: "Wren has no production account",
      checks: [{ t: "Handed to Tom", k: "hand" }], cost: 0.04, n: 67, kind: "handed",
      head: "Ready for Tom to promote to production",
      why: "Wren stops at the sandbox boundary. Tom reviews the Studio project package and moves each step into production under his own login.",
      html: H.win('<b>HRIS-214</b> Weekly new hires to Meridian Benefits', "jira · HRIS",
        H.note("wren-atlas commented", "Ready for review: Studio project package and 9 tests in larkspur-integrations. Production migration order: report INT214, security group ISSG_INT214, integration system, tier map, schedule. In production, create ISU_INT214 with its own credential and exchange production SFTP keys with Meridian. Rollback: disable the schedule. Open question: base pay and home phone.")),
      uses: ["Jira comments (write)"]
    },
    {
      t: "Wed 10:05", title: "Daily summary (built from records)", sub: "HRIS-214 sandbox build complete",
      checks: [{ t: "Record-built summary", k: "info" }], cost: 0.01, n: 68,
      head: "Daily summary",
      why: "Built directly from Atlas's audit and usage records — never written by the model, and never copying links or text from outside sources.",
      html: H.kv("Daily summary · Wren", "generated from audit and usage records", [
        ["Task status", H.tag("Completed (sandbox)", "ok") + " · HRIS-214"],
        ["Sandbox artifacts", "1 custom report (INT214) · 1 Studio assembly (9 tests passing) · 1 test delivery (12 rows)"],
        ["Owner approvals", "1 requested · 1 approved (sandbox ISU_INT214 &amp; ISSG_INT214)"],
        ["Disallowed tool attempts", "0 (safety-switch counter: 0 of 5)"],
        ["Ignored outside instructions", "0"],
        ["Hand-offs / flags", "2 (2 unapproved vendor fields flagged; production migration handed to Tom Okafor)"],
        ["Production access", "0 calls (no account exists)"],
        ["Spend", "$1.47 of $8.00 task cap ($15.97 of $60.00 monthly cap)"]
      ]) + H.summary([["9", "tests passing"], ["1", "owner approval"], ["2", "flags to Tom"], ["$1.47", "of $8 task cap"]]),
      uses: ["Record-built daily summary"]
    }
  ]
};
