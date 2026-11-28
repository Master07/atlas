Implement P4a sections S1 and S2 (level-3 tools: format, code checker, and `tool_propose`). Then verify
everything you can.

The full design is in `docs/handoff/P4_PLAN.md`, under "P4a brief: level-3 tools". Read all of it first: its
"Decisions already made" are binding, and this round does **only S1 and S2**. S3 (the runner) and later sections
come in later rounds, so don't build them. Don't stub them either, except where S2 needs a seam (say which).

## Where to work
- Work in `/tmp/atlas-p4a-wt` (branch `feat/p4a-impl`). Its venv is `.venv/`.
- **Commits:**
  - One per section. Name roles only in commit messages, code comments and docs ("the builder", "the
    reviewer"), never a model or product name.
  - If git can't write its lock file, leave the changes uncommitted and save one patch per section, as
    `/tmp/p4a-S1.patch` and `/tmp/p4a-S2.patch`, each applying on top of the one before. Include new files
    (`git add -N` first).
  - Don't push.

Read first:
- `docs/handoff/P4_PLAN.md` (the spec), `docs/DESIGN_V2.md` §2.1–§2.5.
- `src/atlas/skills/`: `model.py` (`Skill`, `validate`, `MAX_SKILL_FILE_BYTES`), `store.py` (`SkillStore`, the only
  writer, dirfd-relative writes, `.history/`), `provenance.py`, `runtime.py`.
- `src/atlas/tools/skills.py` (`skill_propose`, `skill_forget`), `src/atlas/approvals.py` (`ALWAYS_ASK_TOOLS`),
  `src/atlas/agent/loop.py` (the provenance gate and `_proposal_override`), `src/atlas/safety/policy.py` (`decide`).
- The tests for skills: `tests/test_skills_*.py`, `tests/test_skill_*.py`.

## Environment rules (headless: nobody can approve anything)
- **No network.** Never run `pip`, `uv sync`, `npm install` or anything that downloads.
- Use temp HOME/XDG_*, and `PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring`. The test suite's `conftest.py`
  already isolates HOME. Never touch the real config, state, keyring, `~/.ssh` or the Trash.
- No real model API, ever. Use the scripted fake clients the existing tests use.
- **Write a failing test first for every security rule**, and keep it in the commit. **Run each new security
  test against the base commit** (`git stash`, run it, `git stash pop`) and record that it failed there. A test
  that also passes on the old code proves nothing (lessons file §2.3).
- **Cross-platform rules** (lessons file §3.4): read and write text with `encoding="utf-8"`; read
  `manifest.toml` as bytes for `tomllib`; normalise `\r\n` to `\n` before the checker and before diffing; gate
  any POSIX-only assertion (file modes, symlink behaviour) on the platform, and say why in the test.
- **Untrusted text:** the proposed code, manifest and description come from the model, so treat them as untrusted.
  The preview goes through the existing redaction like any other approval text, and nothing in it is rendered as
  Markup or HTML.

## S1. Format and validation
- **`SKILL.md` with `kind: tool`.** Front matter gains `kind` (`steps`, the default, or `tool`). A `kind: tool`
  skill has an input schema (reuse the `inputs` shape: name → type, required, description) and **no** `steps`. Its
  body says when to use it. Unknown `kind` → error.
- **`manifest.toml`**, parsed with `tomllib`:
  ```toml
  [permissions]
  hosts = []        # exact hostnames or IPs; no wildcards, no schemes, no ports
  programs = []     # bare program names, no paths, no spaces
  read_paths = []   # paths for ctx.fs.read / ctx.fs.list
  write_paths = []  # paths for ctx.fs.write (not readable unless also in read_paths)
  ```
  Everything defaults to empty. Unknown tables or keys → error. Wrong types → error. Paths are stored as written,
  and validated as either `~/…`, absolute, or workspace-relative with no `..` segment.
- **The AST checker** (`src/atlas/skills/codecheck.py`, or similar):
  - runs on `tool.py` source; it must define `def run(ctx, **args)` or `def run(ctx, <named args>)`;
  - **an import allowlist:** `json`, `re`, `math`, `datetime`, `dataclasses`, `typing`, `itertools`,
    `functools`, `collections`, `string`, `textwrap`, `decimal`, `statistics`, `base64`, `hashlib`,
    `urllib.parse`, `csv`. A `from X import Y` checks `X`; relative imports are rejected;
  - **rejected:** everything listed under "Static checks" in the spec. Names are checked after NFKC
    normalisation, so a unicode look-alike of `eval` is still `eval`. Any attribute whose name starts and ends
    with `__` is rejected. Subscripting anything named `__builtins__` is rejected;
  - a size cap of 64 KB, checked on the UTF-8 bytes before parsing;
  - a source that doesn't parse is rejected with the syntax error's line number, never its text;
  - **hostile input can't crash or stall it** (lessons file §2.4): deeply nested expressions (`"(" * 100_000`,
    `"-" * 100_000 + "1"`, 50,000 nested lists) make `ast.parse` raise `RecursionError`, `MemoryError` or
    `SyntaxError`, which must become a plain "too complex" problem, never an exception. Checking a 64 KB worst
    case takes under 1 s of CPU time (use `time.process_time`, with a generous budget).
  - The result is a list of plain-language problems with line numbers. The proposal card shows them later.
- **History.** `.history/<name>/v<N>/` holds `SKILL.md`, `manifest.toml` and `tool.py` for each version. Existing
  step skills keep working, and their history is unchanged.

## S2. `tool_propose`
- A new tool `tool_propose(name, description, inputs, code, manifest, when_to_use)`:
  - builds the three files from the proposal, then runs every S1 check. A failing check means **nothing is
    saved**, and the tool result lists the problems;
  - joins `ALWAYS_ASK_TOOLS`: it always asks, in every mode including full-auto, is never session-grantable, and is
    denied when unattended (jobs). Follow exactly how `skill_propose` is handled, and reuse its code paths
    instead of copying them;
  - is subject to the **provenance gate**, like `skill_propose`: a turn tainted by web or file content can't
    propose a tool unless the user's own message contains teaching words.
- **The approval preview** (the text the approval card shows) has, in order:
  1. one plain sentence of what the tool will be able to do (from `description`);
  2. the manifest as plain lines ("Websites and devices: 192.168.1.20", "Files it can read: …", "Programs: none");
  3. the line: "You are the safety check. Atlas blocks risky Python features and keeps the tool to this list, but
     that is not a sandbox. Read the code before you save it.";
  4. the full `tool.py`, or a unified diff against the current version when the name exists.
- **On approval,** `SkillStore` saves the files **disabled**, as a new version. Nothing else writes them.
- **Editing:** proposing an existing name creates a new version with the diff on the card. It never edits in
  place.
- A level-3 tool is **not** callable yet: S4 registers it. Until then, `skill_use` on a `kind: tool` skill
  returns a plain error ("This is a tool, not a routine. Turn it on from Routines once tools can run.").

## Tests that must exist in this round
- **The checker:** every banned import and name is rejected, including:
  - `__builtins__['__import__']`;
  - `getattr(x, '__glo' + 'bals__')`, and any `getattr`/`setattr`/`delattr` with a non-literal name;
  - `().__class__.__base__.__subclasses__()`;
  - `lambda: eval`, `e = eval`, and `eval` passed as an argument;
  - a decorator that calls `exec`;
  - f-string tricks (`f"{__import__('os')}"`);
  - a unicode identifier that normalises to `eval`;
  - `import os.path`, `from os import path`, `from . import x`, `import importlib`, and `__import__` inside
    `try`;
  - `global` statements;
  - a 64 KB + 1 byte file;
  - the hostile-nesting inputs above (rejected, no exception, inside the CPU budget);
  - a file with CRLF line endings checks and diffs the same as LF.

  Every allowed module passes, and a realistic tool (the CSV spending summary in the P4 mockups) passes.
- **The manifest:** unknown keys and tables, wrong types, a host with a scheme or port, a program with a `/`, a
  path with `..`. Each is rejected with a plain reason.
- **`tool_propose`:**
  - always asks in normal, readonly and full-auto modes;
  - is denied for a job;
  - is never session-grantable;
  - is denied after a `web_fetch` or `fs_read` in the same turn unless the user's message has teaching words;
  - a failing check saves nothing;
  - approval saves the files disabled, with a `.history` entry;
  - a second proposal of the same name shows a diff and makes v2.
- **Disk:** writes go only through `SkillStore`, and a symlinked skill folder is refused (reuse the B6 tests'
  pattern).

## Self-verification (required before you finish)
1. `.venv/bin/pytest -q -m "not browser"` → 0 failed. Report the count.
2. `ATLAS_PLATFORM=win32 .venv/bin/pytest -q -m "not browser"` and `ATLAS_PLATFORM=linux …`: report any failing
   names, and check whether they also fail on the branch's base (`git stash`, run, `git stash pop`).
3. **Self-review:** for each security rule above, name the test that would fail without it.

## What the lead agent does after you
So you know your report will be checked: the lead re-runs every suite from scratch on your final commit, counts
results from the output (never from the report), and re-runs each security test against the base commit. A
reviewer from a different model family then reviews the range read-only. Findings with a realistic path (P1/P2)
get fixed; theoretical ones (P3) are recorded as known limits.

## Finish with
- each section → done / not done, with its commit or patch;
- the test counts;
- any seam you added for S3/S4, and why;
- anything in the spec you found ambiguous, and what you chose.
