# P4f checks on this Mac (2026-11-29, stopped part-way)

The five checks from the P4f outline in `P4_PLAN.md`, run on macOS 27 (Darwin 27.0) with Swift 6.4, before P4f
was parked until after P6. The probe helper's source is in `macos/helper-probe/` (`build.sh <folder>` builds a
signed app bundle, `dev.atlas.helper-probe`).

## What we learned
- **The setting has a new name.** On macOS 27, Accessibility is **Privacy & Security → Device Control and Data
  Access**. Its description covers controlling apps, monitoring the keyboard *and recording the screen*, so one
  switch may now cover what took two (Accessibility and Screen Recording). Not confirmed.
- **The app doesn't add itself.** Asking for the permission (`AXIsProcessTrustedWithOptions` with the prompt
  option, and `CGRequestScreenCaptureAccess`) showed no prompt and didn't put the helper in the list, even while it
  stayed open for 90 seconds as a normal app. The user had to add it with "+".
- **With the switch on, the helper still wasn't trusted.** `AXIsProcessTrusted()` stayed false, and reading
  TextEdit returned only the app's top element (no windows or children). That held when the helper was:
  - started with `open -n` from Claude Code's shell;
  - started directly with the "disclaim" spawn flag (responsible for itself).
- **Before any switch:** neither the Claude app's processes nor the helper had either permission. That part of
  check 1 holds.
- **A rebuild changes the signature.** The ad-hoc designated requirement is the code hash
  (`cdhash H"…"`), which changes with every build, so a switch given to one build doesn't apply to the next
  (check 2, by construction; the second build also reported not trusted).

## Not answered yet
1. **Why the switch had no effect.** Two candidates:
   - macOS 27 may ignore ad-hoc signatures for this permission. The fix: sign with a local or Developer ID
     certificate.
   - The launch path may matter. The test: the double-click status window built into the probe (no arguments
     shows "allowed"/"not allowed"), after removing and re-adding the entry.
2. Check 3: secure fields return no value (the probe's `target` mode makes a test window with one).
3. Check 4: Lovable's tree with `AXManualAccessibility` on.
4. Check 5: the prompt names the helper, and window pictures work (`shot` mode).

## Clean-up done
- The helper app was deleted from `~/Applications`, and nothing of it is running.
- The entry in Device Control and Data Access stays until the user removes it with "−". Without its app it can't
  do anything.
