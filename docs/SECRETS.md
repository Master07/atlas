# How Atlas keeps secrets out of what it shows, stores and sends

Atlas holds a few secrets: provider API keys, the Telegram bot token and the cockpit's web token. It also handles
text it doesn't control: provider error messages, model replies, tool output and files. This page describes how
neither leaks, and what isn't covered.

## The design, in order of strength

1. **Structural: don't hand secrets to things that could echo them.**
   - **The model never sees a secret.** Every conversation is masked before each model call, in the agent loop and
     inside both provider clients, so every caller is covered (chat, skills, memory maintenance, triage).
   - **Stored history and memory notes are masked when written.** A later run may not have a secret registered any
     more (rotated, or not loaded), and then couldn't mask it.
   - **Shell commands don't inherit Atlas's secrets.** Each command runs without the provider key variables
     (`OPENAI_API_KEY`, …), `ATLAS_WEB_TOKEN`, `TELEGRAM_BOT_TOKEN`, or any variable whose value is a registered
     secret. Other variables are kept, including your own tokens for other tools (`GITHUB_TOKEN` for `gh`).
   - **The system refuses what a command hides.** Every shell command runs inside the operating system's sandbox
     (`policy.shell_sandbox`): reading Atlas's own config and state (API keys in `.env`, browser sign-ins, logs) or
     writing protected files fails at the system level, however the command is written.
   - **Tools still run with their real arguments.** Masking applies only to what's shown, stored or sent to the model.
2. **Registered secrets: exact matching.** Every secret Atlas loads is registered (`register_secret`), together
   with its URL-encoded, form-encoded, percent-encoded and base64 forms. Registered secrets are masked wherever
   they appear, even when they're:
   - split by line wraps, panel or table borders (Unicode or ASCII), Rich markup or ANSI colour codes;
   - truncated by Rich (`sk-ddd…`).

   Values shorter than 8 characters are never registered: they would collide with ordinary words and field names.
3. **One redaction point per boundary,** so a new route or command can't forget it:

   | Boundary | Where |
   |---|---|
   | The terminal | `SecretSafeConsole` masks Rich's own output buffer just before it's written, recorded or captured; output without a secret is byte-identical to plain Rich |
   | Live shell output | `StreamRedactor` holds lines back only while they could still be the start of a secret |
   | The web API | `RedactJSONResponses` masks every JSON response body |
   | The event stream | events are masked when published |
   | Telegram | one send helper, and an error handler |
   | Logs | a log-record factory masks every message and traceback |
   | `audit.jsonl` and `approvals.log` | records are masked before they're serialised |
   | fieldtest | output, results and the share archive |
4. **Patterns, as defence in depth:**
   - **What's matched:** key shapes (`sk-…`, `AIza…`, `xai-…`, `gsk_…`, `hf_…`, `ghp_…`, JWTs, UUID-style keys,
     long letter-and-digit runs), the values of sensitive fields (`api_key=`, `token:`, `Authorization`, …), and
     passwords in URLs.
   - **Where:** provider error text shown to the user goes through `sanitize()`, which applies these patterns and
     caps the text at 300 characters. Error text is shown in full only for HTTP 400; other statuses get fixed
     advice.

## Atlas's own browser (P4e)

- **Your sign-ins stay in the profile.** Atlas's browser keeps its cookies in `state/browser/profile`. The whole
  `state/browser` folder is on the deny list (`Settings.deny_roots`), so `fs_*`, `shell_run` and Atlas's own tools
  can't read it. Before P4e, a shell command reading a file in the state folder only asked. Cookies never appear in
  a tool result or reach the model.
- **What you type into secret fields is hidden.** The accessibility snapshot Atlas reads shows what's in every
  field. The values of password, one-time-code, card and bank fields are replaced with "(hidden)" before the
  snapshot leaves the browser engine, using the same rules that stop Atlas typing into them.
- **Atlas never types into those fields,** and the card shows exactly what it will type anywhere else.
- **Screenshots** for cards are kept in `state/browser/shots` for a day and served only by their own random names,
  behind the cockpit login.

## Unexpected errors

The user sees only "Something failed in Atlas (error id 1a2b3c4d). The details are in the log." The details go to
`errors.log` in the state folder: the exception, where it happened and the traceback, each masked by every rule at
once. They never go to the console. Search the log for the id to match the two.

## Known limits

- **A secret Atlas doesn't know about**, in a shape the patterns don't recognise, can't be masked. Register what
  you hold. Atlas registers every secret it loads.
- **Over-masking is possible.** Ordinary text that looks like a key can be masked in error messages: a long
  unlabelled hex or base64 string, or a UUID without an id label.
- **Live shell output holds lines back** while they could be the start of a secret (at most 16 lines). Output
  that starts like a key arrives a little later.
- **Speed:** masking is cached per text, so a conversation re-sent every turn costs only its new messages. Very
  large outputs (1 MB or more) are masked uncached.
