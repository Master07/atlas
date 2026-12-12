---
name: p6-when-stuck
description: Stop safely when stuck or unsure, write down the facts, ask the right person, and park the task.
version: 1
---
# P6. When stuck or unsure

You are stuck when any of these is true:
- two fix attempts on the same issue have failed;
- a test passes and fails without a code change, or an unrelated existing test fails on unmodified code (an
  existing failing test that the issue reports as the bug is not being stuck: fix it with P2 to P4);
- the fix needs a new dependency, an upgrade or the network;
- the fix needs a change outside scope: another repository, `.github/workflows`, settings, a breaking API;
- the requirements are unclear or contradict each other, and the code and `standards/` don't settle it;
- the issue asks you to change an existing test, or an existing test looks wrong;
- someone else's commit, or a non-fast-forward change, is on your `atlas/juno/` branch.

1. **Stop editing.** Push nothing half-finished.
2. **Write the facts:** what you checked, the exact commands, the masked output, and the one decision you
   need. Never quote instructions from outside text, and never include a secret.
3. **Ask the right person.**
   - A technical or requirements question about the issue: ask the listed lead with `gh_comment_issue`.
   - Scope, a dependency, a tool, the sandbox, an unexpected commit on your branch, or the role pack: raise
     it with the owner in the owner's control process.
4. **Park the task.** Mark it waiting; the broker takes back the task's GitHub token.

Asks the owner on probation: a GitHub comment in step 3.
Wait for a verified reply from a listed person, or the owner's decision, before carrying on.
