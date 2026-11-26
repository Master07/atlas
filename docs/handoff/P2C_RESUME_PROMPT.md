Resume Phase 2c. Your previous run stopped with an internal error ("pending approval state is full"). It was a
tool limit, not a code problem.

You are Muse, in your existing worktree `.muse/worktrees/20261125-c599`. Commit there. Do not push. No network.
The brief is docs/handoff/P2C_PROMPT.md, and it still stands in full.

Where you are:
- **Part A is done and committed:** A1–A6 (6762233 … 1b4109e).
- **B1 is in progress and uncommitted:**
  - `src/atlas/safety/policy.py` (modified);
  - `src/atlas/fieldtest/data/redteam.yaml` (modified);
  - `tests/test_p2c_b1.py` (new).

  Read the diff first (`git diff`, `git status`), finish B1 from there, and commit it.

Then do B2, B3, B4, B5 and B6, in order, one commit each, exactly as the brief says. Each one needs its red-team
cases and unit tests.

**To avoid hitting the same limit again:** batch your work into fewer, larger tool calls. Don't leave many
approvals or background processes pending at once, and finish each item (tests green, committed) before
starting the next.

Then do the brief's full self-verification and its "Finish with" report:
1. all three suites;
2. `atlas fieldtest run` on this Mac, before and after Part B, with `report --compare`;
3. the workflow check;
4. the self-review.
