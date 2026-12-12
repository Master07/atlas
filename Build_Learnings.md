# Build learnings

What building Atlas taught us about building software with several AI agents: what worked, what didn't, and
what to do differently. Kept up to date as the project goes. When the project is over, this becomes the basis of
a reusable harness for the next software factory.

Roles, not product names:
- **the lead agent** writes briefs, verifies independently, commits, merges and opens PRs;
- **the builder** implements a brief;
- **the reviewer** reviews read-only (a separate model from the builder);
- **the user** decides, and approves anything outward-facing.

Each entry: what happened, the lesson, and how to apply it next time.

---

## 1. Process and roles

### 1.1 Independent verification catches what self-reports miss
- **What happened:** builders regularly reported "all passing", and a lead re-run found otherwise: tests that
  couldn't run in the builder's sandbox, a browser suite the builder never ran, flaky timing tests, and a leak
  sweep that was "sampled".
- **Lesson:** a builder's report is a claim, not evidence.
- **Apply:** the lead re-runs every suite from scratch on the final commit before any merge, and counts results
  from the output, never from the report.

### 1.1a The lead's own last change needs the full run too
- **What happened:** the lead added one line of text to the usage panel just before opening its PR. It then re-ran
  only that screen's test file, and the PR merged with a frontend test failing: a source-line limit of 120
  characters, against a 131-character line. It was found later, when the frontend suite ran for another section.
- **Apply:** after the last change before a PR, however small, run the whole local gate (`scripts/local_ci.sh`)
  again, not just the tests next to the change. §1.1 applies to the lead as much as to the builder.

### 1.2 Two different reviewers find different bugs
- **What happened:** in the P3c fix rounds, the lead's own probes and the read-only reviewer each found real
  leaks the other missed.
- **Apply:** use at least two independent checks (a different model, plus hands-on probing) for security
  work. Give the reviewer the brief, the exact commit range and what has already been verified, and ask for
  reproduced findings only, with severity and real-world risk kept separate from theoretical risk.

### 1.3 Sandboxes shape what an agent can verify
- **What happened:** the builder's sandbox couldn't write git's index lock, bind sockets or launch a browser. So
  it couldn't commit, run server tests, run browser tests or run the leak sweep. One reviewer's sandbox couldn't
  even create pytest's temp folder.
- **Apply:**
  - say up front, in the brief, what the agent can't run, and who will run it;
  - have the builder save a patch after each item, including new files (`git add -N`), so a mid-run stop
    (credits, timeout) loses nothing;
  - the lead commits per item and checks the result matches the builder's tree exactly.

### 1.4 Never chase a refusal
- **What happened:** one model refused a security brief. Rewording it to get past the filter was rightly blocked.
- **Apply:** switch to another tool or model, or ask the user. Never rephrase to get around a safety filter.

### 1.5 Headless agents need their approvals designed
- **What happened:**
  - an agent hung waiting for an approval nobody could give;
  - a headless reviewer's plan mode refused every shell command, even `python --version`;
  - a placeholder (`<review prompt>`) was sent as a real prompt.
  - another headless reviewer, given an allow list, read the code for 10 minutes, then hit one command outside
    the list. The run ended right there, with no report: in that tool, one refused command ends a headless run.
- **Apply:**
  - for each headless run, list the exact commands allowed (wrapper scripts with an isolated HOME), refuse edits
    and writes, cap the wall-clock time, and check the first lines of output before walking away;
  - prefer a tool whose sandbox enforces read-only at the OS level, so the review can still run any command it
    needs. An allow list is too narrow for exploratory review work, and broad command rights are too risky.

### 1.6 Keep the user's secrets and machine out of every run
- **Apply, always:**
  - a temp HOME/XDG_* and a null keyring;
  - local fake servers only: never a real model API or the user's key;
  - never read the real config, state, `~/.ssh` or keychains;
  - no push or merge without the user's explicit yes.

  These held for the whole project, and are worth making the default in any harness.

### 1.7 Check every brief against this file before a run
- **What happened:** the first P4a builder brief, written from the plan alone, missed six lessons already recorded
  here:
  - run each new security test against the base commit (§2.3);
  - adversarial-input limits for a new parser (§2.4): deeply nested code crashes Python's `ast.parse` with
    `RecursionError`;
  - the Windows checklist (§3.4);
  - roles only in commits (§5): the draft told the builder to name itself;
  - a reviewer from a different model, with a stop rule (§1.2, §2.1);
  - a time cap and a first-output check (§1.5).

  The user asked for the lessons to be applied. A section-by-section pass over this file found the six gaps in a
  few minutes, before any code was written.
- **Apply:** before every builder or reviewer run, go through this file section by section against the brief, and
  add what's missing. A lesson that isn't in the brief doesn't exist for the builder. Turning this file into brief
  boilerplate (see the open items) is the lasting fix.

### 1.8 Test the design before writing the brief
- **What happened:** in P4a, two instructions the lead wrote without trying them were wrong, and the builder
  followed both:
  - "`tool_propose` asks in readonly mode", which weakened readonly mode;
  - "block every standard-library module name", which also blocked `dict.copy()` and `datetime.time()`.

  For the S3 runner, the lead first prototyped the audit hook on the target machine (ten harmless probes), which
  found the two calls the hook can't see (`os.getcwd()` and `os.environ`) before any code was written.
- **Apply:** before a brief states a security rule or a design, try it for a few minutes on the real platform, and
  put what the probe showed into the brief.

### 1.9 Plan a fallback for every agent's quota
- **What happened:** the first S1-S2 review stopped at once: the reviewer model's monthly usage limit was spent. The
  review moved to another model family in the same tool. A third model was available but marked "no zero data
  retention", so it was left unused without the user's say.
- **Apply:** name a primary and a fallback model for each role in the brief's run notes. Check data-retention
  terms before sending code to a fallback, and ask the user when they differ.

### 1.10 The lead's own mechanics fail too
- **What happened:**
  - committing five builder patches in a loop gave the first commit no title, because zsh arrays start at 1;
  - deleting the builder's report file broke the later patches, which also edited it;
  - a reviewer started with a shell `&` ran untracked, so nobody would have been notified when it ended. A tracked
    waiter had to be added;
  - a push the user hadn't approved was refused by the permission classifier.
- **Apply:**
  - keep patch-applying scripts boring: apply each patch, commit, and check the tree against a verified copy
    every time;
  - keep the builder's reports in the tree but out of the index (`git reset -- <file>`), and delete them after
    the last patch;
  - start long runs only as tracked background tasks;
  - ask before every push or merge, even inside an approved task.

### 1.11 Credits run out mid-run: plan for it like any other stop
- **What happened:** the builder's account ran out of credits twice in P4a: once partway through S5, and once
  during its final checks for the S6 fixes. Both times, saving a patch after each item (§1.3) meant nothing was
  lost. The lead saved the working tree as a patch, verified it, and either resumed the builder after the user
  added credits or finished the verification itself.
- **Apply:** treat credits like model quotas (§1.9). Ask the user about remaining credit before a long run. Keep
  per-item patches. When a run stops, save the tree first, then decide who finishes.

### 1.12 A presentation rule must never rewrite data
- **What happened:** the user asked for plain English everywhere in the tool screens, with no raw fields. The
  builder's pass also reworded every `word_word` into `word word`, in **all tool output** and in error text, so
  the chat would have misreported values (`my_file.txt` shown as `my file.txt`, code and JSON reformatted). The
  lead caught it while verifying, wrote failing tests first, and narrowed the rule to Atlas's own wording.
- **Apply:** a style rule applies to the product's own words and labels. The user's data (tool output, file names,
  values in arguments, code) is always shown verbatim. Say so in the brief whenever you give a wording rule, and
  test that a value containing the rewritten pattern survives unchanged.

### 1.13 Test every capability's happy path through the real gate
- **What happened:** after four review rounds and 3,500 passing tests, the lead's own demo found that **no tool
  could use the network**: the checker rejected `ctx.http`, because "http" was on the dangerous-module list the
  lead had written in F3. Every security test bypassed the checker on purpose (the runner is the boundary), and
  the browser tests used only files, so nothing ever sent a network tool through the real checker.
- **Apply:** for every capability a feature offers (here `ctx.http`, `ctx.fs`, `ctx.shell`, `ctx.log`), keep one
  test that goes through the **whole real path**, from proposal check to runner to effect. Run a real demo of the
  feature before calling it done: it is cheap, and it finds what the tests were designed not to look at.

### 1.14 When the lead builds, the review is the only independent check
- **What happened:** in P4b the user asked the lead to build instead of the usual builder. The builder was
  already three items in; the lead stopped it, kept its patches aside unread, and started from the brief's commit.
  Building it itself, the lead hit what a builder would have hit: a test that passed for the wrong reason, a
  leftover process, a gap the brief missed (§4.3).
- **Apply:** a lead who builds keeps the same rules as any builder: a failing test first, one commit per item,
  the full gate. The review by a different model is then the only independent check, so tell the reviewer that.
  A stopped builder's partial work is kept as a patch, not quietly mixed in.

### 1.15 A demo finds what the tests were written around
- **What happened:** 122 frontend tests and two browser tests passed, and the P4b demo still found two problems
  in a minute: the live output pane sat above a long approval card, out of view on a small window, and a command
  the user stopped was labelled "Error". The tests had checked the pane's content, not where it landed, and
  checked the stopped reply, not the card's badge.
- **Apply:** demo every user-facing change at a small window size, and look at every label the new state can
  show, before review (§1.13).
### 1.14 Read real conversations, not just test results
- **What happened:** with 3,600 tests passing, a single real cockpit conversation (read read-only from the
  session store) showed five product failures:
  - it sent the user to the wrong app for a macOS permission;
  - it agreed to "this session only" access that macOS doesn't have;
  - it guessed a System Settings link that opened iCloud;
  - it said it had "familiarized" itself with an app from a screenshot it couldn't see;
  - it saved a guessed skill on the first turn of teaching.

  Each test checked a mechanism. None checked what the model told the user about the platform.
- **Lesson:** platform facts in a prompt or a message must come from the live system, not the model's general
  knowledge. Here that meant the process macOS holds responsible, the Settings pane's own anchors, and the
  permission-status calls. Probing first (§1.8) also changed the design twice: the JavaScript bridge crashed in
  the text-recognition framework, and its accurate mode took 20 to 46 s and then failed.
- **Apply:** each round, read one or two real conversations, and turn every wrong claim into a failing test.
  Prefer a tool that states the platform fact over a prompt that asks the model to remember it.

---

### 1.16 Measure a goal the way its baseline was measured, on the machine that set it
- **What happened:** the token-saving brief set "the first request at most 60% of 25,540 characters". The
  builder's size test passed in its sandbox, where fewer tools were available, and it counted the tool
  definitions as compact JSON while the baseline had used the default spacing. On this Mac, counted the same way,
  the result was 62.7%.
- **Apply:** a brief that sets a numeric target names the exact measuring script and the machine it ran on, and
  the size test uses that script. The lead probes the likely result before setting the target (§1.8), and when a
  target is missed, says so and records the real number instead of moving the counting.

### 1.17 Headless command-line agents stop on prompts nobody sees
- **What happened:** in one phase, the reviewer's command sat for its whole run printing "Reading additional input
  from stdin" because its input was left open, and the second reviewer's command exited at once on a "trust this
  folder?" question.
- **Apply:** close input (`< /dev/null`) on every background agent run, pass the tool's own non-interactive
  trust flag for a folder the lead created, and read the first lines of output a minute in (§1.5) instead of
  waiting for the end.

### 1.18 A builder that can't commit can't hand over one patch per section
- **What happened:** the builder's worktree kept its git data on the internal disk, outside its sandbox, so it
  saved patches instead of commits. It built all sections in one pass, and its per-section patches overlapped,
  so the lead committed the whole diff at once.
- **Apply:** give the builder a working copy whose git data it can write (a full clone on the external drive, not
  a worktree), and have it commit each section there; the lead then cherry-picks the commits and checks the tree.

### 1.19 Two reviewers from different families: overlap and the long tail
- **What happened:** on the token-saving phase the reviewer and the second reviewer agreed on three of six
  findings (the two serious ones among them), and each found one the other didn't.
- **Apply:** keep two reviewers for security-sensitive phases (§1.2); start both on the same commit range at once
  and merge their findings into one list before fixing.

### 1.20 Check a cheap agent can run the tests before planning around it
- **What happened:** a cheaper command-line coding agent was meant to drive test runs. In headless mode it
  refused every shell command unless all its safety was switched off, which the rules forbid (as for the
  reviewer's bypass flag).
- **Apply:** probe a new agent with one harmless test command, input closed, before writing it into a brief; if
  it needs the bypass, the owner decides; here the owner allowed it only in a throwaway clone on the external
  drive, and the lead still re-runs every test it reports.

### 1.21 Don't run the gate while reviewers run tests on the same machine
- **What happened:** the first gate run of phase 3 failed one frontend test (a timer callback after teardown)
  while both reviewers were running test suites; the phase changed no frontend code, and the test passed three
  times alone and in the next full gate.
- **Apply:** start reviewers after the gate, or rerun a failing check alone before calling it a regression; a
  pass still counts only for the commit it started on (§4.7).

### 1.22 The builder reviews its own work in a separate round, and builds to be maintained
- **What happened:** phase 4's first build went to three outside reviewers and came back with about 14 findings,
  most of one kind: a part that ends without raising an error, a lock checked but not held, values written
  unquoted into a file another program reads, a record trusted too far, tests that leave global logging changed.
  One service module held three operating systems in 565 lines.
- **Apply:** after building, a separate run in which the builder reviews its whole diff as a reviewer would, with
  that checklist, fixes what it finds and pairs each finding with its fix; only then the outside reviewers. Every
  brief asks for components built to be maintained (one job per module, a stated interface, one seam per outside
  effect, its own tests, a README): see `docs/handoff/LEFTOVERS_BUILD_PLAN.md`. In phase 4 that round found five
  more real issues, including a repeat install that stopped the running service before checking the new file.

### 1.23 Know each reviewer's way in before the review is due
- **What happened:** phase 4's review stalled three times: the code reviewer's command wasn't on the shell's path
  (it lives inside the desktop app), the second family's models on the shared editor plan hit the monthly limit,
  and the third agent's headless mode refused to read files without a permission rule nobody could give.
- **Apply:** call each reviewer by its full path; check quotas and a one-line headless read before the phase's
  review starts (§1.9, §1.20); keep one more family ready (a coding CLI with other models served in phase 4).

### 1.24 Tests the builder can't run are drafts, and so is anything checked only against itself
- **What happened:** in phase 5 the builder had no browser, so it wrote the phone-size browser tests against a
  stand-in it couldn't try: three of four failed in the lead's first gate, all test faults (a browser route can't
  change the Host header). Its home-made QR encoder passed its own tests twice while producing codes a camera
  couldn't read: first a reversed error-correction polynomial (caught in its review round), then overwritten
  finder squares and missing alignment squares (caught by both outside reviewers, who decoded it independently).
- **Apply:** when a builder can't run a kind of test, the lead runs it before review and fixes the stand-in
  first. Anything that encodes a format another program reads (QR, signatures, file formats) is checked by an
  independent decoder in the tests, not only by golden values from the same code.

### 1.25 One builder per clone: check by what the process is really called
- **What happened:** in phase 8 the lead started the builder detached, then checked for it by its command line,
  found nothing, and started it again as a tracked task. The coding agent renames its process, so the check missed
  the first one, and for a few minutes two builders shared one clone. The second noticed the other's commits and
  stood down without writing anything; nothing was lost.
- **Apply:** start every agent run as a tracked background task, never detached (§1.10). Before starting another
  run in the same clone, look for the agent by its real process name and for uncommitted changes there.

### 1.26 A caged reviewer that can't run commands needs a read-only brief and the diff as a file
- **What happened:** the third-family reviewer, in its cage, ended its first phase 8 run at once with no report: the
  brief asked it to run git and the tests, and in the cage every command needs a permission nobody can give. Given
  the diff and the commit list as files in its copy and told to read only, it produced the phase's most useful
  review (14 findings, among them a phone stylesheet that hid every voice error).
- **Apply:** for a reviewer that can't run commands, put the diff, the commit list and any report it must check into
  its working copy, say plainly that any command ends the run, and expect a read-only review (§2.3d): the lead
  retests its findings.

### 1.27 A feature that works but isn't good enough yet ships switched off, not held back
- **What happened:** phase 8's voice passed every review and the gate, then the owner's real check found the local
  speech model mishearing everyday words. Holding the branch back would have let it drift from main (phase 6 was
  changing the same screen). Instead it shipped behind a setting that defaults to off: the button only explains
  why, and the route refuses before reading anything, so nothing half-good reaches a user.
- **Apply:** when the real check fails on quality rather than safety, offer the owner "switched off by default"
  with its own failing-first tests (off by default, off refuses before any work, the screen says why in plain
  words). Record the closing condition in KNOWN_LIMITS: what has to change before the default turns on.

### 1.28 Any change after a green gate needs the whole gate again, however small
- **What happened:** a one-keyword change (passing a name hint to the speech model) went in after phase 8's green
  gate, with only its own tests run. The next full gate failed in an unrelated file: a test for the command-line
  voice loop stood in a fake speech function that didn't accept the new keyword.
- **Apply:** a change to a function's signature breaks every stand-in for it, wherever it lives. Search the tests
  for stand-ins of the changed function, and rerun the full gate before calling the branch ready.

### 1.29 An outside writer for design documents, with two reviewers, converges in three rounds
- **What happened:** for E0 (three design documents, no code) the owner asked for an outside builder to write, to
  save the lead's tokens. The builder ran inside the contained wrapper with no shell, one brief per document and
  one fix brief per review round; two reviewers from different model families reviewed read-only. Round 1 found
  27 and 36 items, round 2 found 10 and 12 new ones, round 3 one to three; every round found real gaps (a broker
  lending to an unapproved task, budgets failing open on damaged records, negative controls that couldn't fail on
  their own). A headless reviewer started in the background hung on "reading additional input from stdin".
- **Apply:** give the writer a section list and the files to cite, and require "to confirm" instead of guesses;
  pass each round's findings as files, with a fix report pairing every finding with what was done; stop when one
  reviewer says ready and the other's last items are checked by the lead. Start headless reviewers with
  `< /dev/null`. A design that rests on platform behaviour is only provisional until its probes run (§1.8).

## 2. Security engineering

### 2.1 The biggest lesson: retrofitting output redaction becomes whack-a-mole
- **What happened:**
  - A user-facing fix (show the provider's error message in the chat) started passing third-party text to the
    user. Until then, errors showed only a type name, so no secret could leak.
  - Protection was added as pattern-based redaction. It then took **eight review rounds**, each finding a new
    format, encoding or layout:
    - keys of Google's format, keys in URLs and form bodies;
    - keys split by spaces or newlines, or inside quotes, HTML or escaped JSON;
    - keys percent-encoded, or written as HTML entities inside a Markdown link;
    - keys split by Rich markup, wrapped by a narrow panel, or truncated in a title;
    - keys between ASCII table borders;
    - keys in log tracebacks, Typer errors, Telegram crash logs and web read routes.
  - No real key leaked. Every finding came from planted test keys. But the loop was long because each fix
    widened the scope (errors → every output → model replies → terminal layout → logs → web routes), and each
    new surface had its own edge cases.
- **Lessons:**
  1. **Decide the secret-flow design before the first feature that displays untrusted text.** Ask where secrets
     live, which processes inherit them, what the model can see, and what each output boundary is.
  2. **Prefer structural protection to pattern matching:**
     - don't hand secrets to things that might echo them: strip secret variables from child-process
       environments, and never put keys in model context;
     - register every secret Atlas loads, and match it exactly, in its encoded forms and across layout;
     - one redaction point per boundary (one console, one JSON middleware, one send helper, one log
       factory), so a new route or command can't forget it.
  3. **Pattern matching is defence in depth, not the plan.** It will always miss some encoding. Bound it, test
     it for speed (several regexes were quadratic), and stop when the findings become theoretical.
  4. **Set a stop rule for review rounds up front:** fix P1/P2 findings with a realistic path, and record
     P3/theoretical ones as known limits.
- **Apply:** write a short "secrets and untrusted text" design note before building any feature that shows
  external text, and add a black-box leak suite to the harness at the same time.

### 2.1a What the structural fix looked like, in the end
- **What happened:** the final review, of the whole range, found the gaps that mattered more than any display edge
  case:
  - successful tool output (and shell commands inheriting the environment) handed keys to the model;
  - stored history and memory notes kept them;
  - each output boundary had its own, weaker matcher.
- **What fixed it:**
  - mask the conversation at the provider boundary (every caller), and storage at write time;
  - strip the product's own secrets from child-process environments;
  - one shared layout-aware matcher for every output;
  - a cache, so re-sending a conversation each turn costs only its new messages;
  - error ids, with masked details in a log file.

  Most of it was a few dozen lines once the boundaries were clear.
- **Lesson:** ask "what does the model see, what gets stored, what do child processes inherit?" first. Those are
  the boundaries that carry real risk. The display ones come after.
- **Also:**
  - a real-process sweep caught two of the lead's own regressions in this round: a traceback logged with the
    weaker scrubber, and logs printed to the console when no handler was set;
  - a harness check that had silently connected to nothing (an event stream opened before the server was up)
    passed vacuously;
  - **assert that a check saw data**, not only that it found nothing bad;
  - a harness ran the CLI with a synchronous spawn, which froze its own in-process fake model, so every CLI run
    hung until it was killed and "passed" on empty output. Run child processes asynchronously when the same
    process also serves them. A suite that took 40 minutes then took 13 seconds, and found three more real gaps:
    the CLI never registered the cockpit token, Markdown markers split a token in raw text, and fixed-width
    wrapped keys had letter-only tails;
  - **check the PR state before pushing to its branch:** a harness PR had been merged meanwhile, so the new commit
    landed on a merged branch and needed a follow-up PR.

### 2.1b The same trap again: a static code checker
- **What happened:** P4a's checker for tools Atlas writes for itself blocks risky Python by inspecting the
  source. Each round found another way through:
  - round 1 (the lead's probes): allowed modules leak others (`dataclasses.inspect.os`, `typing.sys`),
    `str.format` walks attributes named inside a string, and `breakpoint()` opens a debugger;
  - round 2 (a reviewer from a third model family): generator and coroutine frames
    (`gen.gi_frame.f_builtins["__import__"]`) reach any builtin.

  The fix for round 1 also over-blocked everyday methods (`dict.copy()`, `datetime.time()`), because the
  brief asked to block every standard-library name.
- **Lesson:** for untrusted *code*, a blocked list is §2.1's whack-a-mole: Python's object graph has more routes
  than any list. Static checks catch the careless cases and make review easier. They can't be the boundary.
- **Apply:** put the boundary where the effect happens, in the process that runs the code: an interpreter audit
  hook that refuses file, network, process and import events, a minimal builtins table, and an OS sandbox where
  the platform has one. Keep the checker as defence in depth, with a stop rule for adding to its lists.

### 2.1c Re-rate a reviewer's severity by what the finding adds
- **What happened:** the S3 reviewer rated "a tool can forge its own result line" P2, and asked to block the next
  section on it. It reproduced. But the tool's author chooses the result anyway (`return …`), and the child is
  killed once a result is accepted. So it added no capability, and the lead re-rated it P3.
- **Apply:** for each finding, ask "what can an attacker do with this that the legitimate interface doesn't
  already allow?" Rate it by that difference. Reproduce first, then re-rate, and say so in the report.

### 2.2 Mask at the boundary the output really crosses
- **What happened:** masking source strings missed secrets that the terminal library reassembled on screen. Masking
  the finished terminal text missed secrets that layout had split. Re-rendering on a private console lost the
  user's settings (encoding, styles, recording).
- **What worked:** masking the library's own segment buffer just before it's written, recorded or captured:
  everything is already laid out exactly as the user will see it. Matching ignores layout (wraps, borders, ANSI
  codes), and only the secret's own characters are masked. Output without a secret stays byte-identical
  (checked in 432 comparisons).
- **Apply:** find the single last point where output leaves, and mask there. Compare byte for byte with the
  unguarded output, so the guard provably changes nothing else.

### 2.3 Every fix needs a failing test first, run against the old commit
- **What happened:**
  - some "fix" tests passed on the old code too, so they proved nothing;
  - one brief led to a weaker test (a split key only covered when registered);
  - a fix for one leak reintroduced another (dropping a word after a key, then leaking an all-digit chunk);
    the real-process leak sweep caught it.
- **Apply:** for every fix, write the test from the exact repro, run it on the previous commit to see it fail,
  and keep a real-process sweep that plants every known format and searches every output for any 8-character
  window of it.

### 2.3a A failing-first test must clean up even when it fails early
- **What happened:** P4b's process tests were run against the old code first, as §2.3 says. One of them started
  a child that ignores SIGTERM and loops forever; on the old code the test failed before the line that read the
  child's pid, so its cleanup had nothing to kill. The loop ran for 20 minutes until the lead found it.
- **Apply:** a test that starts processes records what it started before any assertion, and its `finally`
  cleans up from that record (or from the pid file) whatever happened. After a failing-first run, check for
  leftovers by exact command line.

### 2.3b Prove a security test can fail: switch the guard off and rerun
- **What happened:** P4e's guard tests (redirects, pop-ups, form posts, script navigation) passed first time. A
  test that never failed might be testing nothing, and there was no old version to run them against. So the lead
  switched the guard off for one run: 9 of the 10 failed. The secret-field masking test got the same check.
- **Apply:** when a security feature is new and there's no old commit to fail on, disable the protection
  temporarily, run its tests, and expect them to fail. Restore it and confirm the switch-off line is gone.
### 2.3c A black-box harness finds what the unit tests were written around
- **What happened:** after P4b passed its tests, two reviews and the local gate, the security harness's new
  live-output suite printed a registered secret one character per line, slowly. It was readable down the column of
  the cockpit's live pane. The unit tests had split secrets into two halves, never into 32 pieces across the 250 ms
  batches. The suite's first version also had checks that couldn't fail: a base64 attack searched for the plain
  secret, and a column attack searched across line breaks. A negative control (an unregistered value must be
  found) and a whitespace-squashed search made them real.
- **Apply:** for each new surface, add a harness suite that attacks it from outside, in the shapes a human would
  still read (columns, encodings, slow trickles). Give every suite a positive and a negative control, and check
  each attack can fail.

### 2.3d A read-only review guesses; a hands-on retest measures
- **What happened:** the first review of the shell sandbox (read-only, no commands) listed 17 findings. Testing
  them for real found 12 true and 2 false: hard links and different letter case were already refused, though the
  review called them P1. Renaming a folder
  above a protected place and a path with "é" in it were the real holes: the sandbox matched exact paths, and its
  quoting turned "é" into a different path without any error. Two reviewer tools refused the hands-on brief
  (provider filters), and one reviewer couldn't test at all inside its own sandbox, because macOS won't start a
  sandbox inside another.
- **Apply:** follow every read-only security review with a hands-on retest that records each command and its
  output; keep the script, and rerun it after the fix. Protect a place and every folder above it. Never let a
  quoting step change a path silently: test with a non-ASCII path. A reviewer that tests a sandbox can't itself be
  inside one.

### 2.4 Test for speed on adversarial input
- **What happened:**
  - several sanitizer regexes were quadratic: up to 6.7 s on 200 KB;
  - a "fragment near an ellipsis" check took 34 s;
  - an earlier Markdown renderer was quadratic on `[`.
- **Apply:** time every text-processing function on 200 KB adversarial inputs, and check that doubling the input
  at most roughly doubles the time. Make timing assertions CPU-based, with generous absolute limits, so busy CI
  machines don't flake.

### 2.5 Global state in tests causes order-dependent failures
- **What happened:** registered secrets are process-wide. One test's value masked a JSON key in another test.
- **Apply:** reset global security state before every test (an autouse fixture).

### 2.6 Every new view of the screen is a new boundary for secrets
- **What happened:** P4e reads web pages as an accessibility snapshot. The snapshot shows what's typed in every
  field, passwords and card numbers included, so a password you typed yourself in Atlas's window would have reached
  the model. The fix hid those values. Two more gaps followed:
  - the field scan didn't look inside web components (shadow DOM);
  - hiding every occurrence of a value turned "Order 12 of 12" into "Order (hidden) of (hidden)" when the value
    was a short code.
- **Apply:** whenever a feature gives the model a new way to see a screen, a page or an app, ask what the person
  might have typed there, and test that it's hidden. Hide by element (that field's own line), not by searching for
  the value, and keep a value search only for long values. Look inside nested structures (frames, shadow roots).

### 2.7 Turning access off is where the holes are: one record decides, and a failed step stops
- **What happened:** phase 5 (the cockpit on a phone) passed its builder's review round with ten fixes, then took
  three outside review rounds, and almost every finding after the first was in turning phone access off: sessions
  ended before the door closed, a pairing code made before "off" still worked after "on", an "add" in flight
  created a code after "off", a quick "on" between "off"'s steps revived an old code, "off" removed a network entry
  that wasn't Atlas's (a substring match on the port), and a failed step carried on as if it had worked, so a
  signed-out phone could come back. Each step was right on its own; the order and the failures between them were
  not. The same phase's review round also found the brief's own list of "computer only" actions incomplete (a
  phone could save skills and change memory through approvals).
- **Apply:** for any switch that grants access, keep one record in one store that decides it, changed in one
  transaction (close, bump a generation, delete everything it granted), and check that record inside every
  transaction that grants access. Serialise on and off. For each step of "off", write down what happens if the
  process dies or the step fails right after it: stop, keep what's needed to finish later, and say so in plain
  English. Match what you own exactly, never by substring. And never trust a brief's list of what to refuse:
  ask for every route reachable through the new door, with who may call it.

### 2.8 A real device finds what four review rounds and every test missed
- **What happened:** phase 5 passed its gate and three outside review rounds, then half an hour on a real iPad and
  a real private network found three problems no test could: the installed phone app had no button to turn
  notifications on (iOS asks only after a tap), Apple refused every push because the signature's sender address
  had no real-looking domain, and a refused push left no trace anywhere, so the cause was invisible. A manual
  probe also showed that a "last sent" time in the future silenced the phone's pushes until the clock caught up.
  The Tailscale facts coded from the documentation all held.
- **Apply:** for anything that talks to an outside service or a real device, plan the real check as part of the
  phase, not after it, and run it before asking to merge. Read the outside service's refusal reason before
  guessing. Make every refusal from an outside service leave one plain log line (without secrets), so the next
  failure explains itself. After a manual probe, check what state it left behind.

### 2.9 The sandbox decides where an uploaded file can live
- **What happened:** the phase 8 task said to keep an uploaded recording in a temp folder inside the state folder.
  A two-minute probe before the brief showed the helper sandbox hides the state folder from every program it runs:
  ffmpeg inside it got "Operation not permitted". The recording went to an owner-only folder in the per-user temp
  folder instead, and the sandbox stayed unchanged. The review rounds then found the second program's own output
  folder (with the transcript in it) outside that folder, missed by the clean-up sweep.
- **Apply:** before placing a file a sandboxed program must read, probe that the sandbox lets it. Keep every
  temporary file of one job (input, intermediate, output) in one folder that one delete and one sweep cover, and
  give the sweep a name prefix no other part of Atlas uses.

---

## 3. Testing and CI

### 3.1 Browser tests: wait for the new state, not the old one
- **What happened:** a "new session" helper returned the old session id, because the composer was already enabled.
  A busy-session test raced the page's own refresh. The CSP blocked Playwright's string-eval waits.
- **Apply:** wait for the specific change (the URL changed, the element appeared), pin the state the test relies
  on, and use Promise-based `evaluate` under a strict CSP.

### 3.2 Compare platform runs by test name, not by count
- **What happened:** win32/linux emulation runs showed 28 and 17 failures under machine load, against 25 and 13
  on `main`. By name, the sets were identical once the load was gone.
- **Apply:** compare failing test names against the base branch. Re-run anything that differs on an idle machine
  before calling it a regression.

### 3.3 Windows output encoding
- **What happened:** the banner crashed on cp1252 consoles (`UnicodeEncodeError`).
- **Apply:** set `errors="replace"` on non-UTF-8 console streams at startup, and test with an ASCII-only stream.

### 3.4 Windows CI fails on what macOS and Linux never exercise
- **What happened:** after a merge-ready PR passed every local check, Windows CI failed 5 tests, all in the tests,
  not in the product:
  - a test read a source file with `read_text()`, which on Windows decodes as cp1252, and the file had a curly
    quote;
  - a test checked owner-only POSIX permission bits, which Windows doesn't have (it uses ACLs);
  - Rich assumes a legacy Windows console under test and drops hyperlinks, so a hyperlink test saw none;
  - speed tests with a 0.2 s budget for 200 KB ran at 0.21–0.27 s: Windows CPU time ticks every 15.6 ms, and the
    runner is about 3× slower than a laptop. Time still grew linearly.

  It took two pushes, because the first only fixed the CPU-time budget, and the wall-clock check right beside it
  failed next.
- **Apply:**
  - always pass `encoding="utf-8"` when reading or writing text, tests included;
  - gate POSIX-only assertions (file modes, signals) on the platform, and say why in the test;
  - pin terminal behaviour in rendering tests (`legacy_windows=False`, `force_terminal`, colour system);
  - for speed tests, make the growth ratio the main guard, and set absolute budgets from the slowest CI runner,
    well below the real failure cases (here, seconds);
  - when one check fails on a slow platform, fix every check of the same kind at once, not just the one that
    failed;
  - run the Windows emulation and compare by test name before the PR, and still expect real Windows CI to find more.

### 3.5 Keep a local stand-in for CI
- **What happened:** the hosted CI minutes ran out mid-month, with 6 days until they reset. Work carried on, with
  `scripts/local_ci.sh` as the merge gate. The script runs the CI test matrix it can reach: Python tests on this
  machine, Python tests on Linux in a throwaway Docker container (fed the working tree, so uncommitted work is
  tested too), the browser tests, the frontend tests, and a rebuild that must reproduce the committed bundle. It
  prints a summary to paste into the PR. On its first run, an unrelated mutation-testing job on the same machine
  pushed the load average to about 180, and the frontend's timing tests failed while the code was fine.
- **Apply:**
  - give every project a one-command local gate that mirrors CI, before the minutes run out;
  - mark what it can't cover as NOT RUN in the summary (here: Windows), never as passed;
  - check the machine's load before trusting a timing failure, and re-run on a quiet machine;
  - once CI is back, re-run it on everything merged without it.

### 3.6 A shared machine makes timing tests meaningless
- **What happened:** a mutation-testing job from another project kept this machine at a load average of 80 to
  220 for hours. Speed tests failed by the dozen in full runs, and passed when re-run on a quieter machine.
  One subprocess test with a time limit failed only under load.
- **Apply:** check `uptime` before trusting any timing failure. Re-run timing failures alone, and on a quiet
  machine, before calling one a regression. Record the load next to the result. Better still, schedule heavy jobs
  from different projects so they don't overlap.
- **Then (December):** even at a load average near 5, three speed checks failed once each in a week of gate runs
  (a ratio of 3.5x, and 0.201 s against 0.2 s). Each check now keeps the fastest of up to three runs (the
  `fastest` fixture in `tests/conftest.py`, or three fresh processes). A blow-up is slow every time, so it still
  fails; one unlucky run doesn't. Write new speed checks the same way.

### 3.7 A sandbox written where it can't run is untested
- **What happened:** the builder wrote the macOS `sandbox-exec` profile in a sandbox where `sandbox-exec` itself
  was refused. On the real machine, every tool failed closed. It was safe, but useless: Python needs to read its
  own parent folders as it starts. The lead found the missing rule by narrowing the profile down on the target
  machine, then re-checked that home files, `/tmp`, writes, the network and process launches stayed blocked.
- **Apply:** treat any OS-level boundary the builder couldn't run as unwritten until the lead has run it on that
  OS. Say so in the brief, and budget the lead's time for it.

### 3.8 A test that passes alone can fail in the gate
- **What happened:** a new test borrowed helpers with `from tests.test_p5a_round3 import ...`. It passed when run
  on its own from the repository folder. In the gate, every Python run on macOS and Linux stopped with
  "No module named 'tests'", because the gate doesn't load the tests folder as a package.
- **Apply:** each test file carries its own helpers, or they go in `conftest.py`. Before the gate, run a new file
  with `--import-mode=importlib` to catch this in seconds instead of minutes.

### 3.9 Isolating a test's home folder also hides what's installed there
- **What happened:** the harness suites ran with a throwaway `HOME`, so they couldn't touch the real Atlas
  settings. The browser suite then failed: Playwright looks for its browser under `HOME`, and found none. It
  looked like an Atlas failure, but it was the setup.
- **Apply:** when you swap `HOME`, point tools at what they need read-only (`PLAYWRIGHT_BROWSERS_PATH` for the
  browser). Read a suite's failure message before counting it against the code.

---

### 3.10 A change to CI files must update the tests that guard them
- **What happened:** making hosted CI start only by hand (#42) changed both workflow files, but two tests that
  check those files' triggers kept the old expectations. They failed on `main` from then on, and were found
  only in the next phase's gate.
- **Apply:** run the full local gate on `main` right after a merge that touches `.github/`, and grep the tests
  for the workflow file names whenever they change.

### 3.11 A check that refuses root needs tests that don't depend on who runs them
- **What happened:** phase 4 made the background service refuse root. The local gate's Linux container runs the
  tests as root, so ten service tests that expect the service to start were refused there, while every macOS run
  passed.
- **Apply:** the user id goes through one seam, and tests set it explicitly (an ordinary user by default, root
  only in the refusal tests). GitHub's runners aren't root, so only the local Linux leg catches this.

## 4. Shell and policy engineering

### 4.1 Model the real shell, not an idealised one
- **What happened:** the macOS shell tool runs `/bin/zsh -c` without `-f`, so user options like
  `magic_equal_subst` and `=cmd` expansion apply. Tilde and equals-expansion bypasses were found only by running
  the red-team cases in bash, dash, `zsh -f` and zsh with those options.
- **Apply:** a policy oracle must execute each case in every shell the product can really use, with the user's
  likely options.

### 4.2 Relative paths must resolve against the workspace
- **What happened:** the cockpit wrote `notes/summary.md` into the server's current folder (the repo itself),
  because file tools resolved paths against the process's working directory.
- **Apply:** resolve every relative path once, against the configured workspace, before the policy check and
  before execution. Turn "include the current folder" off for non-CLI surfaces.

### 4.2a Probe the interception layer before trusting it
- **What happened:** the P4e plan said "request interception, not a check after loading". Three short probes on this
  Mac changed the design before any code was written:
  - Playwright's `route` doesn't see redirect hops (a 302 from an allowed site reached the other one);
  - `route.fetch` runs outside the browser (it ignored the browser's host mapping, and would look different to
    bot checks);
  - a pop-up gets its own interception too late.

  Chrome's own `Fetch` interception, attached to the tab, stops every hop, so the guard uses that, and pop-ups are
  closed.
- **Apply:** for any boundary built on a library's interception or sandboxing, probe the bypasses you care about
  (redirects, new windows, background requests) with a local server that records what it really receives, before
  the brief.

### 4.3 A new kind of result must be taught to everything that reads results
- **What happened:** P4b added `STOPPED` results. The agent's "was this ok" check got it, but the skill runner
  classifies step results with its own prefix list, and would have counted a stopped step as a success and gone
  on to the next step. The brief hadn't mentioned skills; reading the code for every place that classifies a
  result found it.
- **Apply:** when adding an outcome, grep for every place that classifies results (`startswith("ERROR"`, the
  declined and denied prefixes) and decide for each one. Also make the central path refuse new work once the
  outcome is final (here, no tool starts after Stop).

### 4.4 Giving commands their own process group changes how Atlas shuts down
- **What happened:** to stop a command with everything it started, P4b runs each command in its own process
  group. That fixed a real bug (a timeout killed only the shell; its children lived on and held the pipe for
  5 s). But a Ctrl-C on Atlas's terminal, or closing it, used to reach running commands through the shared
  group, and no longer did: they would have outlived Atlas, with nothing left to enforce their time limit.
- **Apply:** when you move children out of the parent's process group or session, take over everything the
  terminal used to do for them: stop them at exit, treat a hangup like Ctrl-C (unless hangups are ignored, as
  with `nohup`), and record what still can't be covered (`kill -9`). On macOS, `killpg` raises `PermissionError`
  when the group's only member is an exited, unreaped leader: reap first, then signal.

---

### 4.5 A new caller of a shared service inherits all its shortcuts
- **What happened:** P5a's background tasks reused the approval broker the chat uses. Two of the chat's behaviours
  quietly broke the tasks' rules, and the review found both:
  - "Allow for this conversation" would have let a task's later writes outside its folder skip asking, against
    "ask every time".
  - The wait was made per-call (24 hours for tasks), but `resolve()` still checked the broker's 5-minute timeout,
    so a late answer to a task was refused while the task kept waiting.
- **Apply:** when a new kind of caller reuses a service, list every shortcut and clock that service has (grants,
  caches, timeouts, defaults) and decide for each whether the new caller gets it. Where a limit is changed, change
  every place that reads it: the wait, the check on answer, and what the screen shows.

### 4.6 A live run with a real model finds what scripted models never will
- **What happened:** P5a passed 3,800+ tests, a review and the browser tests with a scripted model. Then one live
  hour with the real model (gpt-5-mini) found eight more problems:
  - The chat's 12-turn limit cut tasks off before their own step limit, and the cut-off was reported as Done.
  - The model reached for an unrelated saved routine in most tasks, burning their steps.
  - It tried to propose tasks disguised as a routine.
  - With those hidden, it searched the web for the hidden tool's name, because the system prompt still listed it.
  - It asked for "." and for a folder that didn't exist.
  - Raw tool names leaked into the screen, and a 24-hour wait read "86386s".
- **Apply:** before a feature that runs on its own is called done, run it live for an hour on the user's real setup,
  with a planted hostile file, several tasks at once, limits, Stop, Resume and a restart. Give the model only the
  tools it may use, in the tool list and the prompt alike: a description of a tool it can't call is an invitation
  to go looking for it.

### 4.7 Never change the code while the gate is testing it
- **What happened:** during L1, review fixes were committed while the full gate was running. The macOS tests had run
  on the old code and passed; the Linux tests ran minutes later on the new code and failed. The new check after an
  approval counted each step twice against a task's step limit. The mixed result looked like a Linux-only flake, but
  it was a real bug in the newest code.
- **Apply:** start the gate only on a commit, and leave that worktree alone until it finishes; work in another
  worktree meanwhile. A pass counts only for the commit it started on.

### 4.8 A second process on the same store breaks every in-process lock
- **What happened:** P5c let the Telegram process start and stop tasks that the cockpit's process runs, through
  the same SQLite file. The store guarded each change with a per-object lock and wrote whole rows, so both
  reviewers found races the single-process tests couldn't: a stop of a queued task written while the runner
  claimed it (the task ran on), and two Starts from two processes re-queuing a finished task. The demo, with two
  real processes, also found a multi-line goal losing its line breaks.
- **Apply:** when a second process writes a shared store, make each state change one conditional write in the
  database (`UPDATE … WHERE state = ?`, checking the row count), keep cross-process signals in their own tables
  instead of the shared row, record deliveries per recipient, and test with two store objects on one file,
  interleaved. Demo with two real processes, not one.

### 4.9 Storing what a card shows turns a display rule into a storage rule
- **What happened:** P6 made scheduled-job approval cards show each value, so the values had to be saved while the
  card waited. The masking written for a live screen was then judged as a rule for data on disk, and six review
  rounds followed. Each round guessed better from the text what was a path, a key or a count, and each guess opened
  a new gap (a path rule let a key through; a plural rule hid `max_tokens`; a Windows path with `@` looked like a
  password). The fixes that stuck were structural: a table in code of which tool argument is a location, a field
  name rule, the query and fragment always masked, and a damaged file refused rather than replaced. What can't be
  decided structurally became a known limit.
- **Apply:** before a feature saves something it only displayed, decide the storage rule first (what is kept, by
  where it came from, not what it looks like), and write the limit down. Offer the owner a stop point after the
  second round that only moves the gap.

### 4.10 Refusing to read a damaged file must not stop everything that reads it
- **What happened:** the fix "never overwrite a file that can't be read" made every reader raise, so one damaged
  approval file hid live approvals, broke two screens, silenced budget alerts and gave tracebacks in the terminal
  and Telegram. Both reviewers found it; then a list holding `[null]` slipped past the first fix, and so did a read
  that broke between two calls.
- **Apply:** split readers from writers. Writers refuse; readers get "not available" plus one plain sentence and
  carry on. List every caller of the store (web, terminal, Telegram, notifier) and test each with a damaged file,
  wrong-shaped content, and the file breaking between two reads.

### 4.11 Root in the Linux check can read anything
- **What happened:** tests that made a file unreadable with mode 000 passed on macOS and failed in the Linux
  container, which runs as root.
- **Apply:** a permission test checks the file really can't be read and skips if it can; keep a second case
  (damaged content) that runs everywhere.

### 4.12 A wait loop must not match itself, and a caged reviewer waits for any cockpit
- **What happened:** a loop waiting for `atlas web` to stop used `pgrep -f "atlas web"`, which matched the loop's
  own command line, so it never ended. Separately, the caged second reviewer refuses to start while another
  session's cockpit is running.
- **Apply:** match the process by a pattern the waiter's own command can't contain (`bin/atlas web`), and check for
  a running cockpit before starting a caged review.

### 4.13 "Is this path a link?" by comparing real paths fails on macOS
- **What happened (E7 round 1):** a fix refused a role pack whose `realpath` differed from its path. On macOS
  `/var` is a link to `/private/var`, so every pack under the temp folder was refused and 44 tests failed.
- **Apply:** don't judge a whole path. Open the trusted parent folder with `O_NOFOLLOW | O_DIRECTORY`, check its
  owner and mode on the opened descriptor, then open the child relative to it, again without following links.

### 4.14 A check skipped when a file is missing is skipped by deleting the file
- **What happened (E7 round 1):** the broker ran its role-pack check only when `hire.json` existed, so removing
  `hire.json` skipped the pack, even though the broker had just verified the signed decision chain.
- **Apply:** bind every check to state the code has already verified (here the newest hire in the chain), never to
  whether an unsigned file happens to be present. When removing a skip like this, expect older tests that leaned
  on it to fail; give them the explicit test-only switch and add tests that use the real thing.

### 4.15 "Starts with the signed text" still lets the rest through
- **What happened (E7 round 2):** the round-1 fix checked that an employee's system message began with the signed
  prompt, then forwarded the whole message, so text appended after the signed part still reached the model as
  system instructions.
- **Apply:** when a value must be trusted, don't check the caller's copy and forward it: build the trusted part
  yourself from verified state and pass anything else on with lower standing (here, as an ordinary message).

### 4.16 A rollback that deletes "its" files needs to know they were its own
- **What happened (E7 round 2):** a hire's rollback deleted the hire files unconditionally. Two hires at once could
  each pass the "nothing exists yet" check, and the loser's rollback deleted the winner's files; a crash
  part-way left files no retry would touch.
- **Apply:** hold one lock from the existence check to the end; record what the attempt created, and only undo
  that; write a durable "in progress" marker first and remove it last, so a retry can tell an interrupted attempt
  from a finished one and set it aside rather than delete it.

### 4.17 A recovery marker that says "unfinished" can be wrong
- **What happened (E7 round 3):** the retry treated any leftover "in progress" marker as an unfinished hire and
  moved its files aside, but a hire can be runnable a moment before its marker is removed, so a crash there
  made the retry dismantle a working employee. Archives named by a one-second id also collided.
- **Apply:** judge recovery by the state itself (is the signed hire complete and runnable?), not by the marker
  alone; write markers whole (temp file, flush, rename); give each attempt its own id; and record a step such
  as "moved the old pack aside" before taking it, so recovery never claims something the attempt didn't do.

### 4.18 Recovery that reads the files to guess how far an attempt got keeps guessing wrong
- **What happened (E7 round 4):** recovery asked "is this hire published?" by checking that some files existed.
  A damaged token passed as published, so recovery deleted the old pack; a tripwire that disarmed later made a
  real hire look unfinished, so recovery tore it down. Each round's fix opened another edge.
- **Apply:** journal the attempt instead. The first record names what existed before it; each step is written
  down before it is taken; "done" is written once the result is usable. Recovery acts only on the journal, stops
  and asks when the last step leaves it unknowable, can resume its own half-done work, and never acts on a record
  it doesn't understand (such as one from an older version).

### 4.19 A journal needs a point of no return, and so does its recovery
- **What happened (E7 round 5):** the hire journal recorded "published", but a failure after it (the optional
  report) still ran the undo, so the journal said "runnable" about a hire that had been taken apart. Recovery
  itself had two phases (archive, then put the old pack back) with nothing recording which it was in, so a
  restart could archive the pack it had just restored. Separately, parsing an ACL's text form for `:allow:`
  missed entries that carry flags (`allow,file_inherit`).
- **Apply:** once the "done" record is written, later failures are reported, never undone. Give every
  multi-phase recovery its own recorded phase. Read security-relevant structures through their API (here
  `acl_get_entry` / `acl_get_tag_type`), never by matching their printed form.

## 5. Working with the user

- **Report the true picture:** what's verified, what isn't, and what was self-inflicted. The user asked for it,
  and a trustworthy summary saves review time.
- **Offer a recommendation and a stop point;** don't run review rounds forever. The user decides.
- **Name only roles in committed docs,** never specific models.
- **Ask before anything outward-facing:** pushing, merging, opening PRs, posting.

---

## Open items to turn into harness pieces later
- **A known-limits file kept current** (`docs/KNOWN_LIMITS.md`): every limit found in a review, a probe or
  a measurement goes there the same day, with where it came from and what would close it.
- A **"secrets and untrusted text" design checklist** for briefs (section 2.1).
- The **black-box secret-leak suite** (planted formats, every output, the model's requests), as a template.
- **A cross-platform test checklist** (section 3.4): encodings, POSIX-only checks, terminal emulation, speed budgets.
- **Builder brief boilerplate:** isolation rules, per-item patches, failing test first against the old commit,
  validation commands with summary lines.
- **Reviewer brief boilerplate:** the commit range, what has been verified, reproduced findings only, and
  calibrated severity.
- **Headless agent runners:** allow lists, isolated wrappers, time caps, first-output checks.
- **A review stop rule** and a severity rubric.
