# Redesign the Atlas cockpit for everyday people

## Who this is for
Atlas is a personal assistant that runs on the user's own computer. It can read and write files, run commands, use
a web browser, add reminders and do repeated tasks. **Before it does anything that changes something, it asks.**

The cockpit is its web app. Today it reads like a developer tool. Redesign its **experience and wording** so a
teacher, an artist, an accountant or a parent can use every feature without help. Developers lose nothing: the
technical detail is still there, one click away.

**The test of success:** a non-technical person, with no explanation, can:
1. sign in;
2. ask for something;
3. understand what Atlas wants to do and decide whether to allow it;
4. find yesterday's conversation;
5. teach Atlas a routine and run it again;
6. see what Atlas has done;
7. change which AI model it uses.

## Keep every function that exists today
Nothing may be removed. Every item below must still be reachable. The current names are in brackets.
- **Sign in** with the login link, or by pasting the code. **Sign out.**
- **Conversations:** start one, write, see Atlas's replies and what it did step by step, see when it's busy. [Chat,
  New session]
- **Requests for your OK:** what Atlas wants to do, the full details (file, command, web address), why it's asking,
  the time left to answer, and *Allow this time* / *Allow for this conversation* (only where offered) /
  *Don't allow*. Plus a warning when a web address carries text Atlas read from a file or page. [Approval cards,
  taint warning, Allow once / Allow for this session / Deny]
- **One place for everything waiting for you:** requests from conversations, from scheduled tasks, and proposed
  changes to Atlas's memory, with the change shown before and after. [Approvals: Live / Jobs / Memory]
- **Past conversations:** list, open, delete. [History]
- **Routines** that Atlas has learned:
  - list, open, see past versions;
  - switch on and off;
  - **try it without doing anything**, which shows each step and whether it would run, need your OK or be blocked;
  - **teach a new one**, which happens through the conversation, with your approval.

  [Skills, dry-run test, Teach a skill]
- **Scheduled tasks:** what runs when, when it next runs, how it went last time. [Schedules]
- **What Atlas remembers:** its memory note, and any proposed change waiting for your OK. [Memory]
- **Activity:** everything Atlas did, with when, which conversation, what kind of action, whether it was done,
  asked or blocked, how long it took, and whether it worked. It never shows the content itself. [Audit log]
- **Settings, read-only for now:**
  - the AI model in use;
  - the folders Atlas may use, and the places it may never touch;
  - which keys are set up and where they're kept, never the keys themselves;
  - which file to edit to change things;
  - the results of Atlas's self-tests.

  [Settings / Policy, field-test summary]
- **Live updates**, plus a clear notice when they're reconnecting.

## Words: plain language everywhere
Use these names unless you find clearer ones. Put the technical term in a tooltip or under **Show details**,
never in the main label.

| Today | Say instead |
|---|---|
| Cockpit | Atlas |
| Session / New session | Conversation / New conversation |
| Approvals | Waiting for you |
| Live / Jobs / Memory (tabs) | From conversations / From scheduled tasks / Memory changes |
| Allow once / Allow for this session / Deny | Allow this time / Allow for this conversation / Don't allow |
| confirm / allow / deny (badges) | Needs your OK / Done automatically / Blocked |
| History | Past conversations |
| Skills / Teach a skill / skill_propose | Routines / Teach Atlas a routine / "Atlas wants to save a new routine" |
| Dry run / Test | Try it without doing anything |
| Schedules / jobs | Scheduled tasks |
| Memory / MEMORY.md | What Atlas remembers |
| Audit log | Activity |
| Settings / Policy / allowed roots / deny paths | Settings / What Atlas may use / Folders Atlas can use / Places Atlas never touches |
| Provider · model | AI model (for example "OpenAI · GPT-5 mini") |
| Workspace | Atlas's folder |
| Token / login URL | Login link / login code |
| Tool names (`fs_write`, `shell_run`, `web_fetch`, `browser_open`, `reminder_add` …) | What they do: "Save a file", "Run a command", "Read a web page", "Open a web page", "Add a reminder" … |
| Tainted / taint | "This web address includes text Atlas read from a file or page. Check it isn't sending your information somewhere you don't expect." |
| 409 / busy | "Atlas is still working on this conversation. Wait for it to finish." |
| Errors | Say what went wrong and what to do next, in one or two sentences. No status codes, stack traces or raw exception names. |

**Rules for the words:**
- Write as a helpful person would talk.
- Use short sentences and active voice.
- A button says exactly what happens.
- Never "Something went wrong" without the next step.

## Design the moments that matter most
1. **The first run:**
   - a short welcome that explains, in three sentences, what Atlas can do and that it always asks first;
   - three example requests to click (for example "Summarise the notes in my Atlas folder", "Remind me to call
     Sam at 4", "Read this web page and give me the key points");
   - where your files go (Atlas's folder).
2. **A request for your OK.** This is the heart of the product, so design it carefully:
   - **What:** a plain-language sentence, e.g. "Atlas wants to **save a file** called *summary.md* in your Atlas
     folder."
   - **Why it's asking,** in one plain sentence.
   - **What could change:** "This creates a new file" / "This runs a program on your computer" / "This sends a
     web address to another site".
   - **The details** (full path, command, web address split into parts, the raw arguments) behind **Show
     details**, but **always one click away, never hidden.** For a web address, show the site name prominently.
   - **The warning,** when present, is unmissable and explains itself. **Never show anything that says "safe" or
     "verified" when there's no warning:** the absence of a warning isn't a guarantee.
   - **The time left,** shown as words ("Answer within 4 minutes") with the ring as a visual.
   - **Buttons in plain words,** with *Don't allow* as easy to hit as *Allow*. Keyboard shortcuts are shown on
     hover.
   - **After answering,** the request shrinks to one line: "You allowed this · 10:42".
3. **Atlas working:** show the steps as a simple timeline ("Reading *notes.md*… ✓ Saving *summary.md*… waiting for
   your OK"), not raw tool chips. Each step expands to the full detail.
4. **Something failed:** show it in the conversation, with what to try next. That covers the model being
   unreachable, a missing key, a blocked action, or a web page that wouldn't open. **A failed reply must never
   leave an empty screen.**
5. **Empty states:** every screen explains itself when empty, and offers the next action ("No routines yet.
   Teach Atlas a routine").
6. **Teaching a routine:** a guided path. Describe it, Atlas does it once while you watch, you review the steps in
   plain words, then you save it. Saving always shows exactly what will be saved, and asks.
7. **Changing the AI model:** Settings shows the current model, and how to change it in plain steps, including
   adding a key safely. (Editing is read-only in this phase. Design the read-only view so a later editable version
   slots in.)

## Layout and look
- **Keep the current structure:** navigation on the left, the conversation in the middle, the details panel on
  the right.
- **Reduce visible chrome:**
  - the right panel shows only what matters now (requests waiting, what Atlas is doing);
  - the rest goes under **Details**.
- **Navigation, in this order:**
  1. **Ask Atlas** (conversations)
  2. **Waiting for you** (with a count)
  3. **Past conversations**
  4. **Routines**
  5. **Scheduled tasks**
  6. **What Atlas remembers**
  7. **Activity**
  8. **Settings**
- Recent conversations are listed under "Ask Atlas", with readable titles that never get clipped.
- **Light and dark themes,** following the computer's setting.
  - Good contrast; colour is never the only signal. Every status has a word and an icon.
  - Larger default text (16 px) and generous click targets (at least 40 px).
- **Works at phone width:** the navigation becomes a menu, and the details panel becomes a sheet.
- **Accessible:** keyboard reachable, visible focus, screen-reader labels, `aria-live` for new replies and
  requests, and reduced motion respected.
- A **"Show technical details"** switch in Settings, for developers. It shows raw tool names, arguments and ids
  everywhere.

## Hard rules: these don't change
- **Security stays exactly as it is:**
  - a strict Content Security Policy with no `unsafe-inline` and no `eval`;
  - no `innerHTML`/`dangerouslySetInnerHTML`;
  - all untrusted text rendered as text;
  - the login token read once and never stored or shown;
  - signing out clears everything;
  - no new way to run a tool without the same approval rules.
- **Approvals keep every decision they have today.** "Allow for this conversation" appears only where the system
  offers it, and never for commands or security scans.
- **Nothing is ever shown as "safe".** Warnings are advisory, and the wording says so.
- **The full details of any action are always reachable from its request.** Simplifying the words must never hide
  what Atlas will actually do.
- **The backend API doesn't change** unless a design truly needs it. If it does, list the change, and update
  `docs/web/API.md` and its tests.

## Deliverables
1. **A short design spec** (`docs/web/UX_V3.md`):
   - the user goals;
   - the final names table;
   - the request-for-your-OK anatomy;
   - every screen's purpose and empty state;
   - the error and empty-state copy;
   - before/after screenshots or mockups for each screen.
2. **An updated clickable prototype** (`docs/ui-flow/atlas-flow.html`), or design frames, covering the first run, a
   request for your OK, a failure, teaching a routine, and every screen.
3. **The implementation** in `web/`:
   - existing frontend tests updated, plus new tests for the new copy and states;
   - the build committed.
4. **The browser tests** (`tests/e2e/`) updated to the new names: all passing, none weakened, and new ones for
   the first run and the "failure shows in the conversation" moment.
5. **A usability check:** for each of the seven success tasks at the top, the exact clicks a first-time user takes,
   and anything that still needs explaining.
