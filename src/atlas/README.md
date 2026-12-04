# Atlas library notes

Older modules document themselves at the top of their files. This page is for
modules added as their own job.

## Policy described for people (`policy_view.py`)

**What it's for.** Turns the settings Atlas enforces into the plain groups the
cockpit shows: the workspace folder, the sandbox sentence, and every allowed,
denied and protected path in exactly one group. `GET /api/policy` in
`interfaces/web_reads.py` is the only caller. The sandbox sentence comes from
`tools/shell_sandbox.status`, the same decision that wraps programs.

**Rules it keeps.**

- The feed names the resolved workspace folder.
- Every path appears in one group, and a group's count equals its entries.
- A path you added is never filed under a built-in group, even when the name
  looks like one (`~/.ssh2`).
- A path is never rewritten. Under your home folder it is also offered as
  `~/…`; everywhere else it is the exact text. A `_` or a `.` in a name stays.

**Known limits.** A sandbox that fails to start (Atlas already inside another
sandbox) shows only when a program runs. Settings cannot know that in advance.

**How to run its tests.** From the clone, with a temp home and the null keyring:

```
HOME=$PWD/.build/home TMPDIR=$PWD/.build/tmp \
PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring \
.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_policy_view.py
```

The screen that shows this feed is `web/src/Settings.tsx`
(`npm test -- --run src/settings.test.tsx` from `web/`).

## Approval questions (`approval_questions.py`)

**What it's for.** One plain question for every built-in tool that can ask.
The agent loop uses it when it builds a card. The cockpit shows that question
and, under it, every argument value exactly as sent.

**Rules it keeps.** The question never names the tool with an underscore, never
uses parentheses, and never says "requires confirmation". A string value is
copied, not rewritten. A tool that can ask and has no sentence fails the
registry test.

**How to run its tests.**

```
HOME=$PWD/.build/home TMPDIR=$PWD/.build/tmp \
PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring \
.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_approval_questions.py
```

The card check is `web/src/approval-questions.test.tsx`.

## Activity export (`audit_export.py`)

**What it's for.** A spreadsheet of the activity log with no content: when, the
kind of action, the tool, the decision, how it was decided, where from, and how
long. `GET /api/audit/export` is the only route. The kind filter on
`GET /api/audit` uses the same kinds.

**Rules it keeps.** The file is built from those columns only. It never writes
an argument name or shape, a session or approval id, or a reason that is not a
fixed category. An unknown tool name is written as "an unknown tool". Cells
that would start with `=`, `+`, `-` or `@` are prefixed so a spreadsheet will
not run them. A phone cannot download it: the path is on the computer-only
read list next to the other phone refusals.

**Known limit.** The file cannot be used to see what a command or a file change
was, because that content is never in it.

**How to run its tests.**

```
HOME=$PWD/.build/home TMPDIR=$PWD/.build/tmp \
PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring \
.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_audit_export.py
```

## Lines never to suggest (`memory_never.py`)

**What it's for.** A person can tick a line on a memory suggestion and say
never suggest it again. The line is stored in the state folder. The model is
told to leave those lines out, and the code removes an added line that matches
one of them before the suggestion is offered.

**Rules it keeps.** A match is exact after trimming a bullet and spaces, and
it ignores case. "likes tea" does not remove "likes tea and coffee". A line
already in MEMORY.md is never removed. The file is on the protected-path list,
so a tool cannot write it. A line longer than 500 characters, or a 201st line,
is refused and nothing is added. A phone cannot add or remove a line. The
file is locked while it is read and written back. Lines are saved only when
the suggestion is still waiting and the refusal sticks; an expired or repeated
decision changes nothing. A damaged or oversized file is left as it is. An
empty or missing file is no lines. The file is JSON, `{"entries": [{"id", "text"}]}`,
written as a whole so a reader never sees a half-written list.

**Known limit.** Only a whole line is matched. A sentence that contains the
line as part of a longer sentence is still suggested.

**How to run its tests.**

```
HOME=$PWD/.build/home TMPDIR=$PWD/.build/tmp \
PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring \
.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_memory_never.py
```

## A job's name (`scheduler.py`)

**What it's for.** When a scheduled job asks for permission, the card and the
jobs page use the name the scheduler closed over while making that job's
agent. The regular check-in is named "Atlas's regular check-in".

**Rules it keeps.** The name is never read from a tool argument or from text
the model wrote. Two jobs keep two names. The jobs page lists `waiting` only
while that job's approval is still pending.

**How to run its tests.**

```
HOME=$PWD/.build/home TMPDIR=$PWD/.build/tmp \
PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring \
.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_job_name.py
```

## Reading only (`browser_allow_site`)

**What it's for.** On a card that asks to let Atlas act on a website, the
person can allow reading only. The grant saved is reading, and an action on
that site still asks.

**Rules it keeps.** The decision is refused on a card that already asks only
to read, on any other card, and from a phone. Nothing is granted in those
cases. It must never raise a level and must never pass an act request through
unchanged.

**How to run its tests.**

```
HOME=$PWD/.build/home TMPDIR=$PWD/.build/tmp \
PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring \
.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_allow_read.py
```
