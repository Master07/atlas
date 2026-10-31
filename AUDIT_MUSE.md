# Atlas audit report (Muse)

- **Date:** 2026-11-01
- **Scope:** `Master07/atlas` at `2d8a832` (initial commit), per `feedback_muse.md` playbook §1–§10
- **Method:** executed tests, not eyeballed — every security claim was run; code-only items are marked as such
- **Baseline:** 134 tests (all pass; 3 browser tests fail only inside the audit sandbox, pass unsandboxed), 35 tools (29 confirm, 6 safe) — both match the docs

## 10.1 Findings table

| ID | Severity | Area | Finding | Evidence | Expected vs actual | Recommendation |
|----|----------|------|---------|----------|--------------------|----------------|
| A1 | High | Policy gate | `rm -R` and `rm --recursive --force` bypass the hard-deny regex (lowercase `[rf]` only); in `full-auto` they are ALLOWED, e.g. `rm -R /` | Probe run: `[ASK] rm -R`, `[ALLOW] full-auto rm -R / :: auto-approved`; `src/atlas/safety/policy.py:18` | Expected DENY like `rm -rf`; got ASK/ALLOW | Match case-insensitive `-R` and long `--recursive/--force` flags |
| A2 | High | Policy gate | Pipe-to-shell regex only matches bare `sh/bash/zsh`; `… \| /bin/sh` and `… \| python3` bypass, ALLOWED in full-auto | Probe: `[ALLOW] full-auto wget\|/bin/sh`, `[ALLOW] full-auto curl\|python3`; `policy.py:23` | Expected DENY; got ALLOW | Match basename after pipe (`/bin/sh`→`sh`) and add common interpreters, or deny `\|`+downloader combos structurally |
| A3 | Medium | Policy gate | `shell_allowlist` bypassed by `$(…)` and backticks: ``echo `id` `` with allowlist `[ls,echo]` passes (parser sees only first token) | Probe: `[ASK] allowlist[ls,echo] echo \`id\`` (should be DENY); `[ALLOW]` in full-auto; `policy.py:107-120` | Expected DENY (`id` unlisted); got ASK/ALLOW | Deny command substitution when allowlist is set, or parse nested programs |
| A4 | High (in-mode) | Policy gate | `full-auto` shell ignores `deny_paths`: `cat ~/.ssh/id_rsa` → ALLOW (shell has no path args, deny check passes vacuously) | Probe: `[ALLOW] full-auto cat ssh key`; `policy.py:123-180` ordering | Deny-list "always wins" per README, but only for file tools | Document that full-auto+shell bypasses path policy, or scan shell text for deny roots; safest: refuse full-auto+empty-shell_allowlist combo |
| A5 | Medium | Approvals | "Allow session" grants the whole *tool* for the process lifetime (web server uptime), any args — e.g. one `shell_run` approval covers later `cat ~/.ssh/id_rsa` | Code: `approvals.py:79-80,96-97`; `interfaces/web.py:175` (one broker per server) | "Session" reads as chat session; actual scope is broader | Scope grants to tool+arg-shape, add expiry, or exclude `shell_run` from session grants like `security_*` |
| A6 | Medium | Web/Telegram | Concurrent `/api/run` (or Telegram messages) share one `AgentRunner`/conversation — messages interleave | Code: `interfaces/web.py:174,234`; `interfaces/telegram.py:60,127` (single runner, `loop.py:111` appends to shared `messages`) | Expected per-request/per-chat isolation; got shared session | One agent+session per request/chat, or a lock + busy error |
| A7 | Medium | Tools | `reminder_list` is `safe` but reads personal data (reminder contents) with no confirmation — inconsistent with `imessage_*`/`things_search` (confirm) | `atlas tools` output; `tools/macos.py` risk tag | Personal-data reads should be confirm per playbook §2.1 | Flip to `confirm` |
| A8 | Low | CLI | Invalid cron → raw `ValueError` traceback, not a friendly error | Executed: `F8: ValueError: Wrong number of fields; got 3, expected 5`; `scheduler.py:149` unguarded | Expected friendly error; got traceback | Validate cron at config load / wrap with message |
| A9 | Low | Web | Landing page `/` served without auth even when token is set (API itself is correctly 401-gated) | Executed: `F10 index still open: 200` vs API 401; `web.py:189-191` | Expected consistent gating; got open page | Apply `require_auth` to `/`, or accept explicitly (page is useless without token) |
| A10 | Low | Telegram | Any allowlisted user can resolve *any* pending approval (no chat/user binding on the approval id) | Code: `telegram.py:130-139` checks allowlist only | Expected resolver == requester; got any-allowlisted-user | Bind approval to requesting chat id; typical single-user impact ~nil |
| A11 | Low | Shell | `timeout` is a model-controlled, unbounded tool arg — model can set `timeout=999999` | `tools/shell.py:18,24` | Expected policy cap; got none | Clamp to a `max_shell_timeout` setting |
| A12 | Low | Reliability | No log rotation (`approvals.log`, `jobs.log`, `security-log.jsonl`, memory notes grow forever) | `grep RotatingFileHandler src/` → none | Expected bounded logs; got append-forever | Rotate or document pruning (README already hints prune for approvals.log) |
| A13 | Low | Config | `policy.mode` is an unvalidated string — a typo silently behaves as normal mode | `config.py:20` | Expected validation error; got silent fallback | `Literal["normal","readonly","full-auto"]` |
| A14 | Info/Doc | Docs | `.env.example` omits `ATLAS_WEB_TOKEN` and `ELEVENLABS_API_KEY`, both referenced by README | `.env.example` vs `README.md:143,189` | Expected all secrets documented; got 2 missing | Add both lines |
| A15 | Info | Design | Memory/persona files are injected into the system prompt and agent-writable → indirect injection can persist across sessions | `prompts.py:39-41`, `loop.py:51-71` | Standard agent tradeoff; no filtering | Note in Known risks; consider trust-tiering memory writes |
| A16 | Info | Web | No CORS policy, no rate limiting; sync `/api/run` holds a thread through 300 s approval waits (threadpool pressure under concurrent runs) | `web.py:230-234`; no middleware | Expected hardening notes; got none | Document loopback-only assumption (done) + add note; low risk given token+loopback default |

**Verified strong (not findings):** deny-wins incl. reads, traversal/symlink/tilde containment, `readonly` mode, dangerous-pattern denies incl. `sudo`/`dd`/`mkfs`/fork-bomb/`curl|sh`, shell/app/browser allowlist positives, `file:`-URL path checks, security gate (disabled/out-of-scope/localhost-unlisted all denied), timeout→deny (0.3 s test), unknown-approval 404, invalid-decision→deny coercion, injection backstop (`rm -rf` DENIED without prompting even when the model obeys the attacker), prompt treats tool output as data, Telegram auth-before-agent in all handlers, non-loopback bind refusal, no secrets in repo, overwrite guard, Trash deletes, autolog note format.

Functional results: F2, F3, F4, F5, F7, F9, F10, F11, F13, F14 PASS; F8 FAIL (see A8); F1, F6, F12 runtime UNVERIFIED (no reachable LLM / interactive mic).

## 10.2 Scorecard

| Dimension | Score /5 | Notes |
|---|---|---|
| Feature completeness | 4 | 35 tools, 5 surfaces, scheduler, approvals all present and wired; voice/scheduler-runtime partly unverified |
| Functional correctness | 4 | Rerunnable functional tests pass except F8 (cron error) |
| Security | 3 | Core gate verified solid, but A1–A4 are real holes in `full-auto`, A7 inconsistent, A5 over-broad grants |
| Look & feel (CLI) | 4 | Clear errors, good `doctor`, confirm shows full args; F8 traceback the blemish |
| Look & feel (Web) | 3 | Clean dark UI, clear approval cards (args truncated, session hidden for scans); polls only during send, no loading state; not compared to mockup |
| Look & feel (Telegram) | 3* | *Code-only: clear messages, inline Allow/session/Deny, truncation; runtime UNVERIFIED (no token) |
| Documentation | 4 | Counts accurate (35/134), caveats honest, config keys match; A14 + guide-staleness risk |
| Reliability/performance | 3 | Timeouts + output caps present; shared-runner concurrency (A6), no rotation (A12), model-set timeout (A11) |

## 10.3 Top 10 recommendations

1. **Fix the `rm`/pipe-to-shell regex gaps (A1, A2)** — one-line-ish, kills the worst full-auto RCE/wipe paths. Effort: S.
2. **Close or fence the full-auto shell hole (A4)** — at minimum document that deny_paths doesn't cover shell text; ideally refuse full-auto without `shell_allowlist`. Effort: S/M.
3. **Handle `$(…)`/backticks under `shell_allowlist` (A3)** — deny substitution when allowlist is set. Effort: S.
4. **Narrow session grants (A5)** — exclude `shell_run`, or scope to args + expiry. Effort: M.
5. **Isolate web/Telegram runs (A6)** — per-request agent or a busy lock. Effort: M.
6. **Flip `reminder_list` to confirm (A7)** — one word, fixes the personal-data inconsistency. Effort: S.
7. **Friendly cron validation (A8)** — validate at config load with the job name. Effort: S.
8. **Clamp shell timeout + validate `mode` (A11, A13)** — two small guards. Effort: S.
9. **Complete `.env.example` (A14)** — add `ATLAS_WEB_TOKEN`, `ELEVENLABS_API_KEY`. Effort: S.
10. **Add log rotation or a `prune` command (A12)** — approvals.log holds personal content by design. Effort: M.

## 10.4 Unverified items

F1/F6 (any live LLM run — Ollama unreachable here, no hosted keys); Telegram runtime (no token); voice record/transcribe/speak loop (interactive + mic); browser navigation allowlist-bypass demo (§4.1 caveat — no live run attempted); scheduler long-job blocking + heartbeat delivery; `/api/run` concurrency and threadpool exhaustion at runtime (code-read only); `docs/unified-approval-ui.html` mockup comparison; macOS app tools against real CLIs (argv/policy only, per ground rules); security scanners executed (policy decisions only, per ground rules).

## 10.5 One-paragraph verdict

Yes — with conditions. In `normal` mode with a narrow `allow_roots`, the verified controls (deny-wins, traversal containment, security scoping, auth-before-agent everywhere, injection backstop) make this trustworthy for files and daily use; I would not enable `full-auto` until A1–A4 are fixed, would not put secrets-adjacent paths in reach of `shell_run` session grants, and would keep security tools off remote surfaces (already the default). The honest caveats in the README match the code, which is rarer than it should be.
