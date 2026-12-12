---
name: p3-fix
description: Make the smallest change that fixes the root cause, without touching existing tests, runner config, dependencies or workflows.
version: 1
---
# P3. Fix

1. **Find the root cause** and plan the smallest, clearest change that fixes it without changing unrelated
   behaviour.
2. **Edit only the source files** that need it, inside the task folder.
3. **Leave existing tests and runner config alone:** no editing, deleting, skipping or weakening any existing
   test, assertion, fixture, `conftest.py`, `pytest.ini`, `pyproject.toml`, `setup.cfg` or `tox.ini`. No card
   can allow this. If the issue says an existing test is wrong, stop and use p6-when-stuck: a person updates
   it.
4. **No dependencies, no workflows:** don't add or upgrade a package, and don't touch `.github/workflows` or
   repository settings.
5. **Read your diff** with `git diff` in `shell_run`. It must be small and readable, leave existing tests and
   config untouched, and contain no secret, key-shaped string or canary value.

Asks the owner on probation: the command in step 5. Edits in the task folder don't ask.
Check afterwards: `git diff --stat` lists only the intended source files and your new test.
Stop and use p6-when-stuck after two failed fix attempts, or if the fix needs a dependency or a change
outside the repository or in a forbidden path.
