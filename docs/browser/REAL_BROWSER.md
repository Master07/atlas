# Atlas's own browser

Atlas can work on websites for you in a browser window of its own, while you watch: read your bill, fill in a form,
start a project on a site like lovable.dev. It only uses sites you've allowed, it asks before every click and every
bit of typing, and it never types your passwords.

## How it works for you

1. **You ask:** "Open lovable.dev and start a new project called Navneet's Portfolio."
2. **Atlas asks for the site the first time.** A card says "Let Atlas read and act on lovable.dev in its browser".
   You choose **Allow this time** or **Don't allow**. A site you allow stays allowed until you remove it in
   **Settings → Sites Atlas can use in its browser**. There are two levels:
   - **Read:** Atlas opens and reads pages.
   - **Read and act:** Atlas can also click, type and choose, and still asks you each time.
3. **Atlas's window opens.** It's a separate Chrome profile that belongs to Atlas, not your everyday Chrome. None of
   your other logins are in it.
4. **You sign in yourself.** Press **Take over** in the cockpit's banner, sign in in Atlas's window, then press
   **Hand back**. While you have it, Atlas waits, and you can go anywhere. Your sign-in stays in Atlas's profile for
   next time.
5. **Atlas works step by step.** Every click, every bit of typing and every choice shows a card first:
   - a screenshot of the page with the element outlined in red;
   - what it will click, or exactly what it will type;
   - the page's address;
   - a warning when the action pays, sends, posts, deletes or downloads.
6. **You stay in control.** **Stop** (next to Send) stops Atlas, and so does closing Atlas's window. **Close** in the
   banner closes the window.

## What Atlas never does

- **Type a password, a one-time code, or card or bank details.** It recognises these fields from the page itself
  (their type and hints, even when they're labelled harmlessly) and asks you to type them in its window.
- **Show those values to the model.** If you've typed a password into Atlas's window, the page Atlas reads has it
  replaced with "(hidden)".
- **Go to a site you haven't allowed.** That covers links, redirects, pop-ups, new tabs, forms and scripts. The
  attempt is stopped inside the browser before anything is sent, and Atlas is told what was stopped. Text on a page
  can't allow a site: if Atlas asks for a site that a page mentioned, the card says so.

  A site you allowed still runs its own code: its scripts, images and analytics can contact other hosts, as in
  any browser. Atlas doesn't stop that. Blocking it would break real sites, and that site already has what's on
  its own pages and what you approved typing into it. Allow only sites you trust with that.
- **Act when no one is watching.** Scheduled jobs may read sites you allowed, but never click, type or ask for a
  new site.
- **Let anything read its profile.** The browser folder (`state/browser`) is off limits to every tool, like
  `~/.ssh`.
- **Download files.** Downloads are refused for now.

## How it's protected (for the curious)

- **The guard.** Chrome's own interception (the `Fetch` protocol) runs on Atlas's tab and pauses every page request,
  each redirect hop included. A request for a site you haven't allowed is cancelled before it leaves. The
  pre-build probes showed that the simpler request routing misses redirects, so the guard doesn't rely on it.
- **Pop-ups and new tabs** are closed at once while Atlas is in control. Atlas works in one tab.
- **Element references.** Atlas reads each page as an accessibility snapshot, in which every element has a
  reference such as `e7`, and acts on those references. Just before acting, it checks that the element is still
  the one you approved. If the page changed, nothing is clicked.
- **Grants** live in `state/browser/sites.json`. A grant for `lovable.dev` covers `www.lovable.dev`, but never
  `notlovable.dev` or `lovable.dev.evil.test`. Shared hosting domains (`github.io`, `lovable.app`, …) can't be
  allowed whole.

## Limits

See `docs/KNOWN_LIMITS.md` ("Atlas's own browser").
