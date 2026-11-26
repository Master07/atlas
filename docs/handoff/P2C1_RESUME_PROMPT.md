Resume P2c.1. The previous agent ran out of credits partway through; its work is kept.

The brief is docs/handoff/P2C1_POLISH_PROMPT.md, and it still stands in full: the environment rules, items 1–4,
the self-verification and the "Finish with" report. Read it first.

## Where to work
- **Only in the existing worktree `/tmp/atlas-p2c1-wt`,** branch `feat/p2c1-polish-impl`. Don't create another
  worktree, and don't edit the main checkout at ~/CommandCode/atlas.
- It has its own synced venv: use `/tmp/atlas-p2c1-wt/.venv/bin/pytest`, `.venv/bin/python` and
  `.venv/bin/atlas`. Never use ~/CommandCode/atlas/.venv.
- No network: no `uv sync`, `uv run`, pip, npm or curl.

## State
- **Item 1 (tilde) is committed:** df433c5 "P2c.1 #1: expand a tilde prefix only where the shell does". Check
  it against the brief (the must/must-not lists, the oracle check, red-team cases). Fix it in a follow-up
  commit if anything's missing.
- **Item 2 (workflow) is in progress and uncommitted:**
  - `.github/workflows/fieldtest.yml` (modified);
  - `tests/test_p2c_workflow.py` (modified).

  Start with `git -C /tmp/atlas-p2c1-wt status` and `git diff`. Finish it, run its tests, and commit it.
- **Item 3 (decide counters):** only the test exists: `tests/test_p2c1_decide_stats.py` (untracked). Implement
  it, then commit.
- **Item 4 (empty reports):** only the test exists, in `tests/test_fieldtest_a2.py` (modified). Implement it,
  then commit.

Keep the existing tests unless they contradict the brief; if one does, fix the test and say why. Commit once
per item. Each message ends with a blank line and "Co-Authored-By: <your name>". Don't push.

Then do the brief's self-verification and finish with its full report.
