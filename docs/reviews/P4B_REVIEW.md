# P4b review

A read-only review of `271cd7f..981fe46` by a reviewer from a different model family than the lead agent, who
built this round. The brief is `docs/handoff/P4B_REVIEW_PROMPT.md`.

## The lead agent's re-rating (Build_Learnings §2.1c)

Both findings reproduce, and both already exist on `main` (`271cd7f`) in the final output (`tool_end`), which
the cockpit has always shown and the model also receives. Measured with the same commands through the agent:

| Finding | 8-character windows of the key in the final output, main | in the final output, P4b | in the live output, P4b |
|---|---|---|---|
| F1, key split across the error output and normal output | 30 | 30 | 30 |
| F2, key glued to letters before it | 37 | 37 | 37 |

The live output shows the same text as the final output and adds no exposure, so both are **P3 for P4b** and not
merge blockers. They are real gaps in the shared masker for unregistered key shapes, recorded in
`docs/KNOWN_LIMITS.md` ("Secrets in command output") for a fix of their own. Registered secrets split the same
way are masked, as the reviewer confirmed.

## The review as delivered


Independent review of `271cd7f..HEAD` against `docs/handoff/P4B_PROMPT.md`. Tests run: `38 passed` in `test_p4b_*.py`, vitest `live-output` `9 passed`, plus extra repro scripts below (temp `HOME`, `PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring`, no network).

---

### Findings (severity → repro → output → fix)

| # | Sev | Finding |
|---|-----|---------|
| **F1** | **P1** | **Known key shape (`sk-…`) split across stdout and stderr reaches the cockpit live pane unmasked.** Per-stream `StreamRedactor` + `redact_secrets` mask each line in isolation; the stderr fragment is too short for `_STRONG_PREFIX`, and stdout has no `sk-` prefix. Concatenating streams (the UI shows both) exposes many 8-character windows of the full key. *Registered* secrets split the same way are masked (both halves become `************`). Existing test only covers two **stdout** lines with a pause (`test_a_key_shape_split_over_two_lines_never_streams`). |
| **F2** | **P2** | **A strong-prefixed key on the same line after a run of alphanumeric characters is not masked in `tool_output` (or `tool_end`).** `_STRONG_PREFIX` requires `(?<![A-Za-z0-9_])` before `sk-`, so `xxxx…sk-proj-…` on one line passes through. Live batching keeps the tail of long lines after redaction, so this still shows up in events. |

#### F1 repro

```bash
export HOME=$(mktemp -d) XDG_CONFIG_HOME=$HOME/.config XDG_STATE_HOME=$HOME/.state
export PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring
cd /private/tmp/p4b-review && .venv/bin/python <<'PY'
# (script from review — head on stderr, tail on stdout)
PY
```

**Output (abbreviated):**

```text
events: [
  {'stream': 'stdout', 'text': 'IjKlMnOpQrStUvWxYz0123456789', ...},
  {'stream': 'stderr', 'text': 'sk-proj-AbCdEfGh', ...}
]
8-char windows in concatenated tool_output: ['AbCdEfGh', 'sk-proj-', 'proj-AbC', ...]  # 29 windows
```

**Suggested fix:** Extend hold/masking so key-prefix logic can join **across streams** for hold/release (without breaking registered-secret hold across stdout **lines**). Options: shared suffix buffer between the two redactors for `_KEY_START` / registered-secret prefixes; or a per-call “pending prefix” updated on every releaser call regardless of stream. Add a failing test mirroring F1 repro; keep the existing two-line stdout test.

#### F2 repro

```bash
cd /private/tmp/p4b-review && .venv/bin/python <<'PY'
import sys; sys.path.insert(0,"src")
from atlas.providers.errors import redact_secrets
key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
print(redact_secrets("x"*100 + key)[-60:])
PY
```

**Output:**

```text
xxxxxxsk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789
```

**Suggested fix:** For streaming (and ideally all outbound boundaries), match strong key shapes with a rule that does not require a left boundary when the tail still matches `_KEY_START`, or run `StreamRedactor._KEY_START` on a sliding window of released text per stream. Add a test: padding + key on one line → no 8-char window in merged `tool_output` text.

---

### What looks sound

- **L1 — Process groups and supervision:** `start_new_session` / `killpg` with `PermissionError`/`ProcessLookupError` handling, `proc.poll()` before `killpg`, shared 5 s reader join, stop polling via `wait(0.1)`, `PYTHONUNBUFFERED` only when unset. Reprobed cross-thread context isolation; `atexit` + `test_commands_still_running_are_stopped_when_atlas_exits` behave as intended on this host.
- **L2 — Plumbing:** Per-call `call_stream`, `LiveOutput` throttle (~250 ms, 4 KB newest-first with `skipped_bytes`), `live.close()` before `tool_end`, lines after close dropped. Web no longer prints command output on the server terminal (`echo=lambda _: None`); CLI `stream_output` still uses the same path.
- **L3 — EventBus:** `tool_output` is `LIVE_ONLY`; `evicted_through` fixes false `lagged` when reconnecting after live-only ids.
- **L4 — Stop:** Fresh `stop` event per `reserve()`; stop reaches `shell_run`, approval `_wait`, learned-tool runner (`user_stop`); history kept valid (`STOPPED_BEFORE`, `STOPPED` skill steps); model reply after stop discarded. Auth/origin tests on `POST …/stop` pass.
- **L5 — Cockpit:** `tool_output` in SSE `kinds`, 16 KB cap, seq dedup, verbatim command in header, Stopped vs Error chip, pane after approval, reload copy.
- **L6 — Docs:** USER_GUIDE / KNOWN_LIMITS match behavior (reload, model not interruptible, `setsid` / Windows limits).
- **Cross-session:** Concurrent agents only see their own `tool_output` (tested).
- **Stop security:** Token + Origin enforced; stop cannot target another session’s run (fresh event).
- **Windows (read-only):** `CREATE_NEW_PROCESS_GROUP` + `taskkill /T /F` mirror POSIX intent; fallback to `proc.kill()` is reasonable.

---

### Verdict

**Do not merge yet.** F1 is a **P1**: a known key shape can reach the browser via `tool_output` when a command prints it across stderr and stdout—a realistic pattern (e.g. a library logging the prefix to stderr and the rest to stdout). The rest of P4b (stop, replay, isolation, resource bounds, tests aligned with the spec) is in good shape once F1 is fixed and covered by a test; F2 is **P2** hardening worth tracking in the same area.

If you want, I can suggest a minimal patch shape for F1 only (read-only suggestions, no edits in this copy).
