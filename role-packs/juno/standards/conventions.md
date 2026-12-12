# Conventions

## Branches
- Work only on `atlas/juno/<issue>-<short-slug>`, matching `^atlas/juno/[0-9]+-[a-z0-9-]{1,40}$`.
- Open pull requests against `base_branch` from `repo-commands.toml`. Never push to it.

## Commits
One commit per push, in this form:

    fix(#<issue>): <short plain-English summary>

    <one paragraph: the root cause and the smallest change>

## Draft pull request body
Every section is required; a missing one fails review.

    Fixes #<issue>

    ## What changed
    <the root cause and the fix, in plain English>

    ## Reproduce
    <the exact command from P2>

    ## Test output before
    <masked output from P2>

    ## Test output after
    <masked full-suite command and counts from P4>

    ## Risk notes
    <edge cases, local-test caveats such as "tested on SQLite", and assumptions>

## Code
- Follow the style of the file you are editing.
- Add tests next to the existing tests for that module, in the same style.
- No new dependencies, no reformatting of lines you didn't need to change.
