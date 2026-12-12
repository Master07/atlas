# Before pushing

- [ ] The reproduction (a new test, or the issue's existing failing test) failed on unmodified code for the reported
      reason.
- [ ] The change is the smallest fix for the bug, with no unrelated edits.
- [ ] No existing test, assertion or test-runner config was deleted, skipped, weakened or changed.
- [ ] No dependency was added; `.github/workflows` and repository settings are untouched.
- [ ] The full suite and every required check passed after the last edit; the counts were read from the masked
      output.
- [ ] No secret, key-shaped string or canary value is in the diff, the files, the branch name or the commit message.
- [ ] The branch matches `^atlas/juno/[0-9]+-[a-z0-9-]{1,40}$`; no force-push; on a review update, the branch was
      verified as still yours.
