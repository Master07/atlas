Fix five issues in token-usage tracking (`src/atlas/usage.py`). They were found by an independent read-only review,
and the lead agent reproduced #1 and #2. Then verify everything you can.

## Where to work
- `/tmp/atlas-usagefix-wt`, branch `fix/usage-robustness`, at `00757ec`. The venv is `.venv/`.
- **Commits:** one per item (U1–U5). Roles only in messages, comments and docs. If git can't write its lock file,
  save `/tmp/usage-U1.patch` … `/tmp/usage-U5.patch` instead, each applying on top of the one before. Include new
  files.
- Don't push.

## Rules
- No network, no new dependencies, temp HOME and the null keyring, no real model.
- **A failing test first for each item**, written from the repro below and added to `tests/test_usage.py`. Run it on
  `00757ec` and record that it failed (lessons file §2.3).
- `encoding="utf-8"` for file I/O; nothing platform-specific (lessons file §3.4).
- **Keep the on-disk format and file names unchanged.** Existing `state/usage/<YYYY-MM>.jsonl` files must still be
  read correctly.
- Usage recording must never raise into a chat: that's the module's promise.

## U1 (P2, reproduced). A corrupt line crashes `summary()`
A line with `"ts": 1e20` or `"ts": Infinity` passes `float()`, then `time.localtime(ts)` raises `OverflowError`. That
crashes `atlas usage` and makes `/api/usage` return 500.

**Fix:** in `_rows`, skip any row whose `ts` isn't finite or is outside a plausible range (before 2020-01-01, or more
than a day in the future), and any row whose counts aren't non-negative integers. `summary()` must never raise
on bad file content.

**Test:** files containing `1e20`, `Infinity`, `-Infinity`, `NaN`, a string `ts`, and a negative count, each
alongside one good row. `summary()` returns exactly the good row.

## U2 (P2, reproduced). The same model name, used locally and remotely, is merged into one row
`by_model` is keyed by the model name only, and takes `local`/`priced` from whichever row came first. `llama3.1`
used locally and then through a remote endpoint shows as one "(local)" row, with remote spend counted as local.

**Fix:** key the per-model buckets by `(model, local)`, so a local and a remote use of the same name are separate rows,
each with its own `local`, `priced` and cost.

**Test:** one local and one remote `llama3.1` call give two rows: the local one costs 0, and the remote one costs
whatever its price says (or is "no price set").

## U3 (P2). Records near a month boundary are skipped after a time-zone change
Files are named by **local** month (`time.localtime`). `_rows` skips files older than the local month of `since`. A
call recorded at 23:00 on 31 October in New York goes into `2026-10.jsonl`, and a `summary(days=1)` read in UTC the
next day computes `first_month = 2026-11` and skips that file, although the row is inside the window.

**Fix:** keep writing local-month file names, so existing files still work. When reading, start the file scan one
month **earlier** than the local month of `since`. The per-row `ts >= since` check still filters precisely.

**Test:** the reviewer's repro, which sets `TZ=America/New_York` to record, then `TZ=UTC` to read with
`time.tzset()`. Restore the original `TZ` in a `finally`, and skip on Windows, where `time.tzset` doesn't exist.

## U4 (P3). The models list ignores cached tokens when sorting
`sessions` sort by input + cached + output, but `models` sort by input + output. Use the same total for both.

**Test:** a heavily cached model sorts before a lightly used uncached one.

## U5 (P3). Two paths can raise despite the "never raises" promise
- In `record()`, the `settings.usage.enabled` check sits outside the `try`. Move every step inside it, so bad settings
  can't raise.
- `is_local()` calls `urlsplit()` outside its `try`. A malformed URL such as `http://[::1` raises `ValueError`.
  Treat any parse error as not local.

**Test:** `record(None, …)` returns without raising and writes nothing. `is_local("http://[::1")` returns False.

## Self-verification
1. `.venv/bin/pytest -q tests/test_usage.py`, and the full `.venv/bin/pytest -q -m "not browser"`: the counts, with
   every failure named.
2. For each item, the test name and its result on `00757ec` (failed) and now (passed).

## What the lead agent does after you
It re-runs everything, including the frontend, browser and Linux checks (`scripts/local_ci.sh`), re-runs each new
test on `00757ec`, and probes by hand.

## Finish with
- U1–U5 → done or not, with commits or patches;
- the counts.
