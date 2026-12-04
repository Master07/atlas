# Cockpit redesign: things Atlas doesn't have yet

Companion to [`atlas-cockpit-redesign.html`](atlas-cockpit-redesign.html), started on 2 December 2026. The
prototype only shows what Atlas really does today, apart from the items marked **planned** in it. This file keeps
everything else in one place, so you can review it and decide what to add later. It lists:

- ideas from the first prototype that were taken out because Atlas can't do them;
- what the prototype shows as planned;
- the small server changes the rebuild would need.

Each item says what it is, why it isn't there, and what adding it would take.

## Shown in the prototype as planned

| Item | Where in the prototype | What adding it would take |
|---|---|---|
| **Employees** (Juno first, then seven more roles) | Employees screen, marked "Not built yet" | The whole employee plan: `docs/handoff/EMPLOYEE_IMPLEMENTATION_PLAN.md` and `EMPLOYEE_KIT.md`, from phase E0 onwards. |
| **Voice inside the cockpit** (built) | Microphone button (now live); Settings → Voice | Built in leftovers phase 8: the button records in the browser and the computer turns the recording into text in the message box, unsent. Setup and limits: `docs/web/VOICE.md`. Not yet tried on a real phone. |
| **Speaking in your own voice** | Not shown | Works today through the online voice-cloning option (`tts_backend = "sag"` with your voice ID). Using macOS Personal Voice, or a cloning model that runs on this Mac, needs a new speech option. |
| **Editing scheduled jobs in the cockpit** | Scheduled jobs: "editing them here comes later" | Jobs are read from the settings file today. Needs a safe way to write `[[jobs]]` from the cockpit, with your approval. |
| **Editing settings in the cockpit** | Settings: "Change them there" | Settings are read-only in the cockpit today (only browser sites can be removed). Each change would need to be approved, and to go into the audit log. |

## Taken out of the first prototype (Atlas can't do these)

| Idea from the first prototype | Why it was taken out | What adding it would take |
|---|---|---|
| **"Always allow for this folder"** on approvals | Atlas only offers "allow this exact action for this conversation", and only for some kinds of request. Folder rules live in the settings file. | A new kind of permission: folder-wide, saved and removable, with its own audit trail. A safety decision; review it carefully. |
| **"Give guidance" while Atlas is working** | You can't steer a running turn; a second message waits until Atlas finishes. | Letting a running conversation accept a message between steps, without that message skipping any checks. |
| **Teaching by watching you work** (the "Atlas is observing" screen) | Teaching happens in a conversation; Atlas can't watch your screen to learn a task. | Screen or app observation, with consent each time. It would also need the personal-data remover (employee-kit part) before anything goes to the model. |
| **"Names, totals and account numbers are not kept"** | Nothing removes personal data today; only keys Atlas knows about are hidden. | The personal-data remover from the employee kit, run before the model. |
| **"Never remember this"** on memory suggestions | **Built.** Tick a line and choose Never suggest this. The line is left out of later suggestions. Matching is a whole line, exactly. | A list of things Atlas must not suggest again. |
| **Export of the activity log** | **Built.** Activity has Export on the computer. The file has no contents of the actions. A phone cannot download it. | A download of the content-free audit log (kinds of details only, never the details). |
| **Search and notifications buttons** | Neither exists. | A search across conversations, and a place for notifications (task finished, budget warning, suspended). |
| **"+" (attach a file) in the message box** | Not built. | See "Ideas for later" below. |
| **"Run with inputs"** for a skill | Skills are started from a conversation, not run on their own from this screen. | A "run this skill now" action that opens a conversation with the inputs filled in. |
| **"+ Schedule task"** | See "Editing scheduled jobs" above. | As above. |
| **Choosing "Read" or "Read and act"** when Atlas asks for a new website | **Built.** A card that asks to act has Allow reading only. That saves reading, and an action on the site still asks. | Letting the approval answer change the level (for example, allow "Read" when Atlas asked for "Read and act"). |
| **Highlighting the exact suspicious words** in text Atlas wants to type | Atlas only knows that something came from outside text, not which words. (For web addresses it marks the values after “?” when they may hold outside text, and the prototype shows that.) | Tracking which words came from where, through every step. |
| **Mail, Calendar and Contacts tools** | These are blocked on purpose (built-in deny list). | A deliberate decision to allow them, with their own approvals. |

## Shown in the prototype; needs a small server change

The rebuild would need these. They're small, but they don't exist in the server today.

| Shown in the prototype | Missing today |
|---|---|
| Home: "Atlas works in `~/Atlas/workspace`" | **Built.** The settings feed names the workspace, and Home shows it. |
| Settings: "Sandbox for programs: Standard…" | **Built.** Settings says whether programs run in a sandbox on this computer. |

Already available, so no change is needed:
- the dry-run "name = value" box (the page turns it into the inputs Atlas expects);
- the link from a waiting task to its tab on "Waiting for you";
- this month's spending against the budget (read from the suspension check).

## Ideas for later that came up in review

| Idea | What adding it would take |
|---|---|
| **A "+" button to attach files** in the message box (in the first prototype) | Uploading a file into the workspace from the cockpit, with the usual approval to read it. |
| **Highlight only the part of a web address that came from outside text** | Atlas knows only that the query might hold outside text, not which value, so today every value is marked. Needs tracking per value. |
| **Name the scheduled job on its approval card, and show "waiting for you" on the job's line** | **Built.** The card names the job the scheduler started, and the job's line says Waiting for you while that approval is pending. |
| **Filter activity by kind of action** (for example "anything with files") | **Built.** Activity can be filtered by kind, and the computer can export a log with no action contents. |
| **Show how long a background task has really worked** (minutes, not counting pauses) | Tasks record when they started, not their working time; the prototype shows the start time and the limit instead. |
| **Show the "warn at" level** for the budget in Settings | **Built.** Settings shows the share of the monthly cap that raises a warning, and the amount, when a cap is set. |

## Keep these when rebuilding (real cockpit states the prototype doesn't draw)

The prototype is the look and the layout; these parts of today's cockpit must not be lost in the rebuild:
- loading states on every screen, and a general dismissible error banner;
- the "screenshot" approval card (Atlas asking to take a screenshot);
- skills that can't run on this computer, and their validation errors;
- the "this tool changed since you opened it" error when turning a tool on;
- every approval keyboard shortcut and the tests that check approvals stay safe.

## Left out on purpose (don't add without a reason)

- **Today's totals in Activity** ("42 actions today"): the log is read a page at a time and has no daily counts.
- **The calendar month as a spending period:** spending is reported over the last 1, 7, 30 or 90 days.
- **"Show the window"** for Atlas's browser: Atlas already brings its window to the front when it needs you.
- **Which conversation the browser belongs to:** one browser tab is shared by all conversations, so the banner says only which site it's on.
- **Step count and cost per conversation** in the side panel: not recorded per conversation today.
