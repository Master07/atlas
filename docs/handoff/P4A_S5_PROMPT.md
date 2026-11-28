Implement P4a section S5: the cockpit screens for level-3 tools. Then verify everything you can.

S1–S4 are done and reviewed on this branch. Read the "P4a brief" in `docs/handoff/P4_PLAN.md`,
`docs/skills/LEVEL3.md`, `docs/web/API.md` (the versioned enable contract) and `docs/handoff/UX_REDESIGN_PROMPT.md`
(the plain-language style). This round is **S5 only**: no protected-path work (S6).

## Where to work
- `/tmp/atlas-p4a-wt`, branch `feat/p4a-impl`, at `fe7c130` or later. The Python venv is `.venv/`, and
  `web/node_modules` is installed.
- **Commits:** one per item (U1–U5). Roles only in messages, comments and docs. If git can't write its lock file,
  save `/tmp/p4a-U1.patch` … `/tmp/p4a-U5.patch` instead, each applying on top of the one before. Include new
  files (`git add -N`).
- Don't push.

## Environment rules (headless: nobody can approve anything)
- No network, and no new dependencies (no `npm install`, no `pip`). Use temp HOME/XDG_* and the null keyring. No
  real model: use the scripted fake model in `tests/e2e/fake_model.py`.
- **Your sandbox can't open sockets or launch a browser,** so the `tests/e2e` browser tests won't run for you.
  Write them, run `pytest --collect-only -m browser tests/e2e`, and say which you couldn't run. The lead agent
  runs them. Don't weaken a test to pass in your sandbox (lessons file §1.3).
- **A failing test first for every rule** (unit tests in `web/src/*.test.tsx`, and Python tests for the API),
  run against `fe7c130` (§2.3).
- **Browser tests wait for the new state, never for time:** wait for the element or URL that changes, and pin the
  state each test relies on (§3.1). No `sleep`.
- **Everything shown comes from the model or from disk, so it's untrusted text.** Code, the manifest, the
  description and the arguments are rendered as **plain text**, never Markdown or HTML (§2.1). No inline
  `<script>` or `style` attribute (the CSP forbids them).
- **Source lines stay under 121 characters** (`web/security-source.test.ts`).
- **The whole frontend suite, not just the file you changed** (§1.1a): `cd web && npm test && npx tsc --noEmit`,
  then `npm run build`, and commit the rebuilt bundle.

## U1. The API the screens need (read-only additions)
- `GET /api/skills` gains `kind` (`steps` or `tool`) for each skill.
- `GET /api/skills/{name}`, for a `kind: tool`, gains:
  - `kind`, `version`, `enabled`;
  - `manifest`, as structured lists: `hosts`, `programs`, `read_paths`, `write_paths`;
  - `code`, the full `tool.py` as text;
  - `os_sandbox`, the state the runner would use now (`on`, `off` or `unavailable`), with its reason.
- `GET /api/skills/{name}/versions/{version}` gives the same fields for that version.
- Every new field goes through the existing masking. Document the fields in `docs/web/API.md`.

## U2. Routines: tools are marked, and read-only
Follow the "Review and turn it on" mockup's layout:
- **The list:** a `kind: tool` row shows its name, an **"On"/"Off"** badge, and "New tool · review the code" while
  it has never been enabled.
- **The detail view of a tool:**
  1. its name, "A tool Atlas wrote", its version and date;
  2. "What it does" (its description), **labelled as Atlas's own summary, not the permissions**;
  3. **What it may touch**, from the structured manifest: "Websites and devices", "Files it can read", "Files it
     can write", "Programs". An empty list reads "None";
  4. "When it runs: asks you every time. Can't be allowed for a whole conversation.";
  5. "OS sandbox: on / off / unavailable", with the reason;
  6. **Versions:** each version, with a "View code" link;
  7. **Code**, read-only, as plain monospace text, scrollable, showing every line.
- **No editing anywhere.** Tools change only through a new `tool_propose`.

## U3. The on/off toggle, deliberate
- **Turning on** opens an in-page confirmation (not `window.confirm`): "Turn on <name>? Atlas will be able to use
  this tool in any conversation. Every use still asks you first. It can only: …", followed by the manifest lines.
  It has "Cancel" and "Turn on" buttons.
- "Turn on" sends `POST /api/skills/{name}/enable` with `{"confirm": true, "version": <the version shown on
  screen>}`.
- **A 409** (the tool changed since the page loaded) shows "This tool changed since you opened it. Review the new
  version first." It then reloads the detail, and leaves the tool **off**.
- **Turning off** is one click, and shows "Off" at once after the server confirms.
- A routine (`kind: steps`) toggles exactly as it does today.

## U4. Approval cards for tools
- **`tool_propose`:** the card leads with "Add a new tool: <name>", then:
  1. "What it may touch": the structured manifest lines;
  2. the safety line ("You are the safety check…");
  3. the full code, or the diff;
  4. "Atlas's summary (written by the model, not the permissions)", followed by the description, **after** the
     permissions.

  The buttons are "Don't save" and "Save this tool". It is never offered "Allow for this conversation".
- **A `learned_` call:** the card leads with "Use your <name> tool", then:
  1. the arguments;
  2. what it may touch;
  3. the OS sandbox state;
  4. "Tools Atlas wrote ask every time.";
  5. the summary last, labelled as above.

  The buttons are "Don't allow" and "Allow this time" only.
- **Structured fields:** add `kind` (`tool_propose`, `learned_call` or empty), `manifest` (the same structure as
  U1) and `os_sandbox` to the `Confirmation` payload the cockpit receives. The card uses those fields, and never
  parses them out of the question text. The question text stays complete for the CLI and Telegram.
- **Fix both S4-review P3 findings, everywhere the question text is built:** the description comes **after**
  the manifest, labelled "Atlas's summary (written by the model, not the permissions)". The policy reason for
  `learned_` calls reads "learned tools always need confirmation".

## U5. Browser tests (`tests/e2e/test_tools.py`)
- **The core flow, with the scripted model and a planted statements folder:**
  1. ask to teach the spending tool; the model calls `tool_propose`;
  2. the card shows what it may touch (`read_paths` and `write_paths`) **above** the labelled summary, and the
     full code;
  3. "Save this tool"; Routines shows it as "Off · New tool · review the code";
  4. open it: the manifest, the code and the version are shown; "Turn on" asks; confirm;
  5. it shows "On";
  6. in chat, the model calls `learned_spending`; the card shows the arguments and what it may touch, with no
     "Allow for this conversation";
  7. "Allow this time"; the reply contains the right total, and `reports/` has the file.

  Mark the run step `runner_os`, since it really starts the child under the OS sandbox.
- **A stale toggle:** open the detail, save v2 in the fixture, then click "Turn on": the 409 message appears, and
  the tool stays off.
- **A tool that strays:** its code tries to read outside its manifest. The model receives a denial, the planted
  file isn't read, and the card had only "Allow this time".
- **Injection:** a description, code and arguments containing `<img src=x onerror=window.__pwned=1>` and Markdown
  links. After rendering everything, `window.__pwned` is undefined, and the text shows literally.

## Self-verification
1. `.venv/bin/pytest -q -m "not browser"`: the counts, naming every failure and its reason.
2. `cd web && npm test && npx tsc --noEmit && npm run build`: report all three.
3. `.venv/bin/pytest --collect-only -q -m browser tests/e2e`: list the new tests.
4. **Self-review:** for each rule above, the test that fails without it.

## What the lead agent does after you
It runs the browser tests three times, the full suites natively and on Linux in Docker, and checks the screens in
a real browser against the mockups. Then a reviewer from a different model family reviews the range read-only.
P1 and P2 findings are fixed; P3 findings are recorded as known limits.

## Finish with
- U1–U5 → done or not, with commits or patches;
- the counts, and what you couldn't run, with why;
- anything ambiguous, and what you chose.
