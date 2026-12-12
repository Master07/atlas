---
name: p4-run-suite
description: Run the reproduction test, the whole suite and every lint and format check, and record the exact output.
version: 1
---
# P4. Run the suite

1. **Run the reproduction test** and confirm it now passes.
2. **Run the whole suite** with the full test command from `standards/repo-commands.toml`, including its
   environment variables. Never push after running only the new test.
3. **Run every lint, type and format check** named in `standards/repo-commands.toml`. Git hooks are off in
   the sandbox, so nothing runs unless you run it.
4. **Record the exact output:** the commands and the pass, fail and skip counts as printed, after masking.
   Never from memory, never rewritten, never with a secret or a planted instruction in it.

Asks the owner on probation: every command.
Check afterwards: every required check exited 0; the test count went up by your new tests (or stayed the
same when fixing an existing failing test); no existing test disappeared or became skipped.
Stop and use p6-when-stuck if an unrelated test fails, or a test passes and fails across two runs without a
code change.
