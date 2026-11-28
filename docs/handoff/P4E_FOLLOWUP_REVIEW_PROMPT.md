Review a small follow-up range of P4e (Atlas's own browser) for security and correctness. **Read-only: don't edit,
commit or push anything.** You're in a throwaway copy.

## What to review
The range `432f800..HEAD`: changes made after the main P4e review.
- **Demo fixes** (`6f813d0`):
  - **the "came from outside" warning on `browser_allow_site` cards** (`src/atlas/agent/loop.py`: `_outside_text`,
    and the block building `taint` for `browser_allow_site`): it replaced a 12-character overlap check, which
    also counted Atlas's own "not allowed to use <site>" messages;
  - the screenshot is cropped around the element (`src/atlas/browser/engine.py` `_prepare`);
  - the activity chips (`web/src/Chat.tsx` `chipArgs`, and the "Not allowed" badge).
- **Earlier in the range:** `449c98b` (secret values hidden per field line, and inside open shadow roots) is
  before `432f800`, so it was in the main review.
- **The decision recorded in `19d0b06`:** a granted page's own background requests (beacons, pings, images,
  prefetch) may reach other hosts, documented and tested. Check the test really encodes that, and that the docs
  are accurate.
- Lessons and the review record (docs only).

## Look for
1. **Can the warning be suppressed when the site *did* come from outside?** For example:
   - the site name split or encoded in page text;
   - `www.` variants;
   - a site named only in an `ERROR`/`DENIED` result that itself quotes outside text;
   - `_outside_text` being reset or truncated;
   - the result of a learned tool or `skill_use` carrying outside text.

   Also look for false warnings on ordinary flows.
2. **Can the crop hide the outlined element, or show something misleading?** Scrolling, fixed headers, elements
   bigger than the window, zoom.
3. **Do the chip changes hide anything you should see?**
4. Anything else in the range.

## Rules
- Reproduce each finding with a test or a script (offline fake sites in `tests/e2e/p4e_site.py`). Use a temp HOME and
  the null keyring. No network and no real model.
- Severity by what the finding adds: P1, P2 or P3, as in `docs/handoff/P4E_REVIEW_PROMPT.md`. Name roles only.

## Finish with
The findings, each with its severity, repro and suggested fix; what's sound; your verdict.
