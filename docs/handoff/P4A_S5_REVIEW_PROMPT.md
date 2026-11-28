Review P4a section S5, the cockpit screens for level-3 tools, for security and correctness. **Read-only: don't
edit, commit or push anything.** You're in a throwaway copy, and anything you write there is discarded.

## What to review
- The range `d63ae53..HEAD`:
  - U1: API fields;
  - U2: the Routines tool view;
  - U3: the versioned on/off toggle;
  - U4: the approval cards and the structured `Confirmation` fields;
  - U5: the browser tests, plus the lead's fixes to them.
- The spec: `docs/handoff/P4A_S5_PROMPT.md`, `docs/skills/LEVEL3.md` and `docs/web/API.md`.

## Already verified by the lead agent
- The patches match the builder's tree.
- The four new browser tests pass three times in a row, after two test fixes:
  - the fake model's `call()` now takes `name` positionally;
  - the core flow answers the tool's own file-write card.
- The frontend suite and the type check pass, apart from Markdown speed tests under machine load.
- **Already known, don't re-report:** when a running tool asks to write a file (an inner `ctx` operation), the
  approval card shows raw JSON rather than plain language. In the browser tests the path also appears masked,
  because the macOS temp folder name looks like a key. A normal workspace path shows in full. This will be
  fixed.

## What to look for, most important first
1. **Rendering untrusted text:**
   - every place the cockpit shows a tool's code, description, `when_to_use`, manifest, arguments or result:
     can any of them render as HTML or Markdown, run script, add a link, or break the layout so that the
     permissions are hidden or misread?
   - can the description visually impersonate the permissions block (for example by starting with "What it may
     touch")?
2. **The toggle:**
   - can a tool be turned on without the user seeing the version that gets enabled (stale state, double
     clicks, the confirmation dialog left open while the tool changes, the keyboard)?
   - does a 409 always leave it off?
3. **The approval cards:**
   - is "Allow for this conversation" ever offered for `tool_propose` or a `learned_` call?
   - do the structured fields (`kind`, `manifest`, `os_sandbox`, `description`, `code`) always come from the
     server's own data, never from the model's arguments?
   - could a crafted `tool_propose` argument make the card show different permissions from the ones that would
     be saved?
4. **The API:** do the new read fields expose anything outside the skill itself (other files, the parent's
   paths, secrets)? Is the masking applied?
5. **The browser tests:** do they really assert the new state (lessons file §3.1), and would each one fail if
   its rule broke?

## Rules
- **Reproduce every finding** with a unit test, a browser-free API probe (FastAPI `TestClient`), or reading the
  rendered DOM in a test. Paste the exact input and output.
- Use harmless effects only. Use a temp HOME and the null keyring. No network and no real model.
- **Severity by what the finding adds over the legitimate interface** (lessons file §2.1c):
  - **P1:** a tool gets saved or enabled with permissions the user didn't see, or script runs in the cockpit;
  - **P2:** the user is likely to misread what they approve;
  - **P3:** hardening.

  The stop rule: P1 and P2 get fixed; P3 is recorded.
- Name roles only, never model or product names.

## Finish with
- the findings, each with its severity, repro, output and a suggested fix;
- what you found sound;
- your verdict: whether S6 can proceed.
