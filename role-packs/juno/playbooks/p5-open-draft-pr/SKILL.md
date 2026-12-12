---
name: p5-open-draft-pr
description: Commit, push the branch through the connector, open a draft pull request, and tell the owner it is ready to look at.
version: 1
---
# P5. Open a draft pull request

1. **Commit locally.** Check the branch matches `^atlas/juno/[0-9]+-[a-z0-9-]{1,40}$`, stage only the
   intended files, and commit with the template in `standards/conventions.md`:

       fix(#<issue>): <short plain-English summary>

       <one paragraph: the root cause and the smallest change>

2. **Push** with `gh_push_branch`. The connector checks the branch name, copies your diff into its own clean
   clone, checks that no existing test or runner config changed, scans for secrets and canaries, pushes a
   verified signed commit, and records the commit for later. If it refuses, don't retry around it.
3. **Open a draft pull request** with `gh_open_draft_pr`, targeting the `base_branch` from
   `standards/repo-commands.toml`. The body follows `standards/conventions.md` and holds every required
   section: `Fixes #<issue>`, what changed, the reproduce command, the test output before (from P2), the test
   output after (from P4), and risk notes.
4. **Stop there: the task's outcome is `draft_pr_opened`.** The owner is notified and looks at the draft.
   GitHub refuses a review request on a draft, and so does the connector. Call `gh_request_review` only in a
   later task, after the owner has marked the pull request ready, and only with a listed engineering lead's
   numeric GitHub user ID from the hire record.

Asks the owner on probation: the commit command, the push, the draft pull request, and any later review
request.
Check afterwards: the pull request exists on the named repository, is a draft, targets the base branch from
your validated branch, carries a verified signed commit, and its body has every required section.
Stop and ask the owner if GitHub refuses the push (a branch rule, an unexpected commit, a conflict). Never
force-push.
