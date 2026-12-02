# Phase 2 brief: token saving

Plan: [LEFTOVERS_BUILD_PLAN.md](LEFTOVERS_BUILD_PLAN.md), phase 2. The costs come from `docs/KNOWN_LIMITS.md`,
"Cost and tokens" (measured 2026-11-28). Read `Build_Learnings.md` §1, §2.1 to §2.3b, §3.4, §3.8 and §4.3 before
starting: this brief assumes them.

## What the user gets
Every model call carries less, so each conversation costs less and starts answering sooner, with the same safety
checks. Nothing the user sees changes, except:
- `atlas doctor` shows how big the fixed part of each request is (instructions, tools, persona, memory), in
  characters and as a rough token count;
- a rarely used tool (iMessage, Things, Sonos, screen capture, the security tools, voice) is offered when the
  conversation needs it, not on every call;
- two new settings, both off or unchanged by default: a reasoning-effort level, and limits for memory and persona.

**Measured on a fresh install on 2026-12-02** (44 tools, empty workspace, macOS): the system prompt is 10,107
characters, of which the tool list repeats 5,286; the tool definitions are 15,433 characters. About 6,400 tokens
go out before the first word of the conversation.

## Decisions (the lead, from the leftovers plan; the owner can reopen them at review)
- **Behaviour stays the same by default.** The reasoning-effort setting is unset by default (nothing is sent), and
  the memory and persona limits keep today's values by default.
- **Rarely used tools are offered on request,** through one small tool, rather than switched off: the user never
  has to change a setting to use them.
- **Shortening old tool output changes only what is sent to the model,** never what is stored, shown in the
  cockpit, written to the audit log, or used to decide whether a turn read outside text.
- **Prompt caching only for Claude models** (the Anthropic provider). OpenAI caches automatically. Local models
  are left alone.

## Rules (each needs a failing test first, run against the base commit)
1. **The tool list goes out once.** The system prompt no longer repeats each tool's description. It may name the
   tools that need the user's OK in one short line, without descriptions. A test builds a real request for a
   fresh install and checks that no tool's description appears in the system prompt.
2. **On-demand groups.**
   - These groups are left out of the model's tool list at the start of a conversation: iMessage
     (`imessage_*`), Things (`things_*`), Sonos (`sonos_*`), screen capture (`screen_capture`, `peekaboo_*`),
     security (`security_*`) and voice (`voice_*`).
   - One new tool, `tools_more`, risk `safe`, lists each hidden group in one line and, called with a group name,
     adds that group to the tool list for the rest of the conversation. It never adds a tool the settings
     switched off or a tool that isn't available on this computer, and it never changes any tool's risk or
     approval.
   - Calling a hidden tool by name without loading its group is refused with a plain message naming
     `tools_more`, and is audited like any refused call.
   - A skill whose `allowed_tools` names a hidden tool loads that group when the skill starts.
   - Background tasks and scheduled jobs follow the same rules; a task's tool list (P5a) still narrows it.
   - The groups are a setting (`tools.on_demand`, a list of group names, default the six above); an empty list
     restores today's behaviour.
3. **Old tool output is shortened in the request only.**
   - When a request is built, each tool result older than the last two user messages and longer than 2,000
     characters is cut to its first 1,000 characters plus one line: `[earlier output shortened to save space:
     N characters; run the tool again if you need it]`.
   - The stored conversation, the cockpit, the event stream, the audit log, session resume and the
     outside-text checks see the full result. A test proves a turn that read outside text is still marked as
     such after its result was shortened in the request, and that redaction still applies to the shortened text.
   - Both numbers are settings (`model.keep_full_turns`, default 2; `model.old_output_chars`, default 1,000);
     `0` for either turns shortening off.
4. **Prompt caching for Claude.**
   - Anthropic requests set top-level automatic caching (`"cache_control": {"type": "ephemeral"}`), so the stable
     prefix (tools, then system prompt, then earlier messages) is cached.
   - Nothing in the system prompt changes within a conversation (check the macOS permission line and the date:
     they are fixed when the conversation starts). A test builds two consecutive requests in one conversation
     and checks the tools and system prompt are byte-identical.
   - Usage counts cache writes separately: `Usage` gains `cache_write_tokens`, priced at 1.25 times the input
     price unless `[usage.prices]` sets `cache_write`. Cost stays an estimate; the budget trigger (L1) uses it.
5. **A reasoning-effort setting.**
   - `model.reasoning_effort`: unset by default, or one of `low`, `medium`, `high`. Unset sends nothing.
   - OpenAI (the `openai` provider only) sends `reasoning_effort`. Anthropic sends `output_config.effort`.
     Other providers ignore it, and `atlas doctor` says so.
   - An invalid value is a config error that names the setting and the allowed values.
6. **Memory and persona sizes are visible and configurable.**
   - `atlas doctor` shows the size of each part of the fixed prompt: instructions, tool definitions, skills,
     persona files, long-term memory, daily notes.
   - `memory.max_chars` (default 8,000), `memory.note_chars` (default 4,000), `memory.note_days` (default 2,
     today and yesterday; `0` to leave daily notes out) and `persona.max_chars` (default 6,000 per file) replace
     the constants in `agent/memory.py`.
   - Values are validated (no negatives; a sensible upper bound) so a typo can't send a huge prompt.
7. **The request is measurably smaller.** A test builds the first request of a conversation for a fresh install
   with default settings and checks the system prompt plus tool definitions are at most 60% of today's 25,540
   characters. It prints the before and after numbers.

## Sections (one commit each, with tests)
1. **Measure:** a helper that builds the exact first request (system prompt and tool specs) for given settings,
   used by rule 7's test and by `atlas doctor` (rule 6's report).
2. **No duplicate tool list** (rule 1).
3. **On-demand groups and `tools_more`** (rule 2), including skills, tasks, jobs and the cockpit's tool screen
   (it lists every tool, with "offered on request" next to hidden ones, in plain English).
4. **Shortening old output** (rule 3).
5. **Prompt caching and cache-write accounting** (rule 4), with a fake Anthropic server that returns cache usage.
6. **Reasoning effort** (rule 5), with fake OpenAI and Anthropic servers that record the request body.
7. **Memory and persona settings and the doctor report** (rule 6), then rule 7's size test.
8. **Docs:** `USER_GUIDE.md` (settings), `KNOWN_LIMITS.md` ("Cost and tokens": update each line to what is now
   true), `docs/web/API.md` if the tool screen's data changed, `LEFTOVERS.md`.

## Tests that must exist
- For every rule: a failing-first test, run against the base commit and shown failing in the builder's report.
- A security test for each guard can be shown to fail with the guard switched off (§2.3b): `tools_more` refusing
  a switched-off tool; the outside-text mark surviving shortening; redaction on shortened text.
- A whole-path test (§1.13): a scripted model calls `tools_more` for Sonos, then `sonos_status`, through the real
  agent loop, policy and audit log.
- Cross-platform (§3.4): nothing assumes macOS-only tools exist; path and encoding checks pass on Windows and
  Linux; no speed check depends on the machine's load (§3.6).
- Wording: Atlas's own new messages are plain English; tool output and values stay verbatim (§1.12).

## Not in this phase
- Changing the model or provider, task budgets, compaction, or message threads.
- The per-tool allowlist for employees (employee plan A4); `tools.on_demand` must not be confused with it, and
  must never widen what an employee may use.
- Protecting daily notes (employee plan A4).

## Run notes
- **Isolation, always (§1.6):** a temp HOME and XDG folders under the worktree's `.build/` folder (the builder's
  sandbox may not reach anywhere else), a null keyring, local fake servers only. Never a real model API or key. Never read `~/.config/atlas`,
  `~/.local/state/atlas`, `~/.ssh` or keychains.
- **Where to write:** only inside the builder's worktree on the external drive. No commits to `main`, no push.
- **Patches:** save `git diff` (with `git add -N` for new files) after each section to the worktree's
  `.build/` folder, which isn't committed (§1.3).
- **Self-review before handing over:** reread the brief rule by rule against the diff, and list each rule with
  the test that covers it and whether it failed first.
- **Report:** what each section changed, the exact test commands and their summary lines, what couldn't be run
  in the sandbox and why. The lead re-runs everything.
- **Time cap:** two hours of wall-clock per run; the lead checks the first output lines (§1.5).
- **Fallbacks:** if the builder's quota runs out, the lead finishes from the saved patches; if the reviewer's
  does, the second reviewer reviews.
