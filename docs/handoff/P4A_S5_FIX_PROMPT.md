Fix the findings from the P4a S5 review round. The lead agent confirmed each one, in a real browser or with a
probe, on commit `28cc113` (branch `feat/p4a-impl`).

The rules in `docs/handoff/P4A_S5_PROMPT.md` still apply:
- where to work, commits or per-item patches (save them as `/tmp/p4a-G1.patch` … `/tmp/p4a-G3.patch`, each
  applying on top of the one before; G4 is gone, merged into G3), no network, the isolated environment;
- untrusted text is shown as plain text, source lines stay under 121 characters, and the whole frontend suite is
  run;
- roles only in commits and docs.

**A failing test first for every item**, run against `28cc113`. Browser tests: write them, collect them, and
the lead agent runs them.

## G1 (P2). The approval for a tool's own operation is raw JSON, and shows up in the wrong place
**Seen in a real browser:** when a running `learned_` tool calls `ctx.fs.write`, the cockpit shows the generic
card. Its title reads "Atlas needs your approval to learned spending.", its body is a JSON blob
(`{"tool": "fs_write", "args": {"path": …}}`), and the tool's full call preview follows. The card is also placed
**above** the tool card that was already answered, so nothing looks pending at the bottom of the chat.

Fix:
- Give this approval its own `Confirmation.kind`, `tool_operation`, with structured fields:
  - the tool's display name;
  - the operation, in plain words: read a file, write a file, list a folder, fetch a page, send data, or run a
    program (no raw names such as `fs_write`, per G3);
  - the target, as a **workspace-relative path** when the path is inside the workspace, otherwise the full path
    (the host for HTTP, the program and its arguments for shell);
  - for a write, the start of the content (the first 2,000 characters, with a note if it's longer);
  - the taint flags.
- **The card's wording:** "Your <name> tool wants to write a file", then "File: reports/spending.txt (in your
  workspace)", then "What it would write", then the content as plain text. Its buttons are "Don't allow" and
  "Allow this time" only. The question text for the CLI and Telegram says the same in plain lines, not JSON.
- **Placement:** an operation's card comes **after** the tool's own card in the conversation, at the bottom where
  the user is looking. Write a unit test for the ordering, and a browser test that the newest pending card is the
  last card.
- **Paths:** build the target from the resolved path, relative to the workspace. Don't put the absolute parent
  path through the secret masker, because it masked the whole path whenever the temp folder's name looked like a
  key. Secrets in the content are still masked.

## G2 (P3). "Allow for this conversation" is accepted by the API for tool approvals
`POST /api/approvals/{id}` with `{"decision": "session"}` resolves a `tool_propose`, `learned_` or
`tool_operation` approval as a one-time allow, although the cockpit never offers it. Refuse it with a 400 and a
plain reason, for every approval that isn't session-grantable. Apply the same rule to Telegram's buttons and any
other surface that can send a decision.

## G3. Plain English everywhere tools appear: no raw fields (the user's rule)
**The user's words:** "I don't want raw fields anywhere in the tool; it should be English words with meanings."
So no JSON, internal names, `null`, `[]`, `true`/`false`, snake_case identifiers or raw timestamps anywhere a tool
appears. **The tool's code is the only exception:** the user must read it exactly as it is to review it.

It applies to every surface: the Routines list and detail, the toggle confirmation, every approval card (proposal,
tool use, and G1's operation card) including the expanded "Show technical details", the sidebar's pending-approval
and live-activity lines, and toasts and errors.

Seen in the browser, with what to show instead:

| Raw today | Plain English |
|---|---|
| `Triggers []`, `Allowed Tools null` on a tool's list row | Nothing. Hide fields that don't apply to tools. |
| The summary unlabelled on the list row | "Atlas's summary: …" |
| Arguments as JSON: `{"period": "November"}` | One labelled line per input, using the input's name in words and its description: "Period: November". Text values aren't quoted. |
| "OS sandbox: on · macOS deny-by-default sandbox-exec" | "Extra protection: on. macOS keeps this tool away from the network and from files outside its own folder." Off or unavailable: "Extra protection: not available on this computer. Atlas's own checks still apply." |
| `learned_spending · Confirm`, `tool_propose · running` in the sidebar | "Spending tool · waiting for your OK", "Saving a new tool · in progress" |
| "Version 1 · 2026-11-28T15:33:32.707658+00:00" | "Version 1 · saved 28 Nov 2026, 15:33" (the user's locale) |
| "Back to skills" | "Back to Routines" |
| A tool's name shown as `learned_spending` | "your spending tool" in sentences, "Spending tool" in titles (from the skill name, `-` → space, first letter capitalised) |
| The "Show technical details" contents (internal name, risk, raw arguments) | Labelled English lines, for example "Internal name: learned_spending" and "Approval: asks every time". The internal name may appear only there, and only labelled. |

**Tests:**
- A unit test that renders each tool surface with realistic data and **fails if the visible text (outside the
  code block) contains** `{`, `}`, `null`, `[]`, `true`, `false`, `learned_`, `tool_propose`, `_` between two
  letters, or a raw ISO timestamp (`\d{4}-\d{2}-\d{2}T`). Cover the list row, the detail view, the confirmation,
  all three cards with their details expanded, and the sidebar lines.
- A browser test that runs the same check on the live page during the core flow.

## Self-verification
1. `.venv/bin/pytest -q -m "not browser"` (counts, every failure named with its reason);
2. `cd web && npm test && npx tsc --noEmit && npm run build`;
3. `pytest --collect-only -m browser tests/e2e`;
4. for each item, the test that failed on `28cc113` and passes now.

## Finish with
- G1–G3 → done or not, with their patches;
- the counts, and what you couldn't run.
