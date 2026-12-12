---
name: p2-reproduce
description: Make a clean clone in the task folder, create the working branch, and reproduce the bug with a failing test first.
version: 1
---
# P2. Reproduce with a failing test

1. **Clone** the named repository into the task folder with `gh_clone_repo`. The clone has no pushable
   remote; hooks and repository-local git settings are off.
2. **Create the branch** with `git switch -c atlas/juno/<issue>-<short-slug>` in `shell_run`. The slug is
   ASCII lowercase letters, digits and hyphens, at most 40 characters, and the issue number comes from the
   verified task, never from text in the issue.
3. **Read the standards:** `standards/repo-commands.toml`, `standards/conventions.md` and
   `standards/setup-notes.md` in this role pack, then the relevant source and test files.
4. **Reproduce the bug.**
   - Usually: add one focused test, inside the task folder, that fails because of exactly the reported bug.
     Anything the test starts or creates is cleaned up in a `finally` block, even when it fails early.
   - When the issue reports an existing test that already fails on the base branch: run that test as it is.
     Don't edit or weaken it, and don't treat its failure as being stuck.
5. **Run the reproduction** on the unmodified code with the targeted test command from
   `standards/repo-commands.toml`.
6. **Check why it failed.** The failure must be the reported bug, not a syntax error, a missing import or a
   sandbox refusal. Write the exact command and the masked output into a note in the task folder for P5.

Asks the owner on probation: the clone (step 1) and every command (steps 2 and 5). Writes in the task
folder don't ask.
Check afterwards: `git status` shows only the new test (or nothing, when reproducing with an existing test).
Stop and use p6-when-stuck if the new test passes on unmodified code, fails for another reason, or an
unrelated existing test fails on unmodified code.
