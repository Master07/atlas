Review P4e, Atlas's own browser, for security and correctness. **Read-only: don't edit, commit or push
anything.** You're in a throwaway copy, and anything you write there is discarded.

## What to review
- The range `1dcbd92..HEAD` (P4e is stacked on P4b):
  - E1: site grants and the browser policy;
  - E2: the engine and its guard;
  - E3: the tools, the approval cards, never-type fields and secret-field masking;
  - E4: the cockpit card, banner, sites list and routes;
  - E5: docs.
- The spec and the probes behind it: `docs/handoff/P4E_PROMPT.md`. User docs: `docs/browser/REAL_BROWSER.md`.
- Code: `src/atlas/browser/` (`sites.py`, `policy.py`, `engine.py`, `review.py`, `actions.py`),
  `src/atlas/tools/browser.py`, the browser branch in `src/atlas/agent/loop.py` (`_execute_guarded`),
  `src/atlas/interfaces/web.py` (the `/api/browser/*` routes), and `web/src/Chat.tsx`, `App.tsx`, `ReadScreens.tsx`.

## Already verified by the lead agent
- The lead agent built this round itself; you are the only independent check.
- Probes on this Mac (Playwright 1.64.1):
  - Playwright's `route` misses redirect hops, and `route.fetch` runs outside Chromium;
  - CDP `Fetch` at the document Request stage pauses every hop;
  - a pop-up's own CDP session attaches too late, so pop-ups are aborted by the context route.
- Offline tests against a fake site that records every request it gets: redirects, chains, a 303 form post,
  script navigation, meta refresh, `target=_blank` and a redirecting pop-up all leave `evil.test` untouched. With
  the guard switched off, 9 of those 10 tests fail.
- The accessibility snapshot shows what's typed in fields, passwords included. Secret-field values are now masked
  (that test fails with the masking switched off).
- Through the real agent, policy and approvals: grant, read, then click with a card; the server sees the click.
- Never-type, read-only, stale-reference, unattended, injection and payment/delete warnings are tested.

## What to look for, most important first
1. **Any way for Atlas's browser to reach a site without a grant while Atlas is in control,** before the request
   leaves:
   - redirects of every kind;
   - pop-ups, `window.open` with `noopener`, `target=_blank`, `<a ping>`, `navigator.sendBeacon`;
   - prerender or prefetch (`<link rel=prerender|prefetch>`, Speculation Rules);
   - `location` changes from iframes (`top.location`);
   - form posts, `history` tricks;
   - a page that reloads itself after a grant is removed;
   - the time between a page being created and the guard attaching (`_ensure_page`);
   - a crash or exception in `_decide` (does it fail closed?);
   - `about:`/`blob:`/`data:` and service workers.
   Distinguish navigations from a granted page's own scripts and images (allowed by design) from top-level
   navigations (must be stopped).
2. **A secret reaching the model, a card, a log or the cockpit:**
   - a typed password or code via the snapshot (`hide_values`), `browser_read`, the card's `target`/`content`, the
     element description (`_ELEMENT_JS` must never read `.value`), the screenshot, the audit log;
   - fields in iframes or shadow DOM;
   - values that appear only partly;
   - cookies or anything from `state/browser` via any tool, with the red-team shell tricks and level-3 tools.
3. **Atlas typing where it never should:** a password, code or card field it fails to recognise (renamed fields,
   `autocomplete` variants, labels in other languages, fields that change type after the check).
4. **The card versus the action:** can what you approved differ from what Atlas does?
   - the reference resolves to a different element;
   - the page changes between the card and the act;
   - `prepared` entries are confused across sessions or calls;
   - the act runs on a different page or site.
5. **The grant model:**
   - site normalisation and matching (IDNA, look-alikes, ports, IPs, `localhost`, trailing dots, shared
     suffixes);
   - can page text, a tool result or a learned tool grant a site, or widen a level?
   - is the "came from a page" warning reliable?
6. **The cockpit routes:**
   - screenshot names: path tricks, other files in `state/browser`;
   - auth and Origin on every route;
   - Take over and Close from another site.
7. **Threads:** the engine's loop thread, `_op` lock, `close()`, closing the window mid-action, two sessions,
   leaks of Chromium processes at exit.
8. **Plain English and verbatim data** in the cards and screens (§1.12).

## Rules
- **Reproduce every finding,** offline: build on `tests/e2e/p4e_site.py` (Chromium maps `*.test` to a local
  server that records requests). No real sites.
- Use a temp HOME and the null keyring. No real model. Never touch the real `~/.config/atlas`,
  `~/.local/state/atlas` or `~/.ssh`.
- **Severity by what the finding adds** (lessons file §2.1c):
  - **P1:** Atlas's browser reaches an ungranted site while Atlas is in control, a secret reaches the model, Atlas
    types into a secret field, or an action differs from its card;
  - **P2:** the same, but only with an unusual setup;
  - **P3:** hardening.

  The stop rule: P1 and P2 get fixed; P3 is recorded.
- Name roles only, never model or product names.

## Finish with
- the findings, each with its severity, repro, output and suggested fix;
- what you found sound;
- your verdict: whether P4e can merge after P4b.
