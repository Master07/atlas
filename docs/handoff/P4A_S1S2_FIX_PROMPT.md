Fix two findings in P4a S1–S2. The lead agent confirmed both on commit `9116c65` (branch `feat/p4a-impl`).

The rules in `docs/handoff/P4A_S1S2_PROMPT.md` still apply: where to work, commits or per-item patches, no
network, the isolated environment, roles only in commits and docs, and the cross-platform rules. Save patches as
`/tmp/p4a-F1.patch` and `/tmp/p4a-F2.patch`, each applying on top of `9116c65` and the one before.

**A failing test first, for every item.** Write each test from the exact repro below, run it on `9116c65`, and
record in your report that it failed there.

## F1 (P1). The code checker can be walked around through allowed modules
These pass `check_code` today:
```python
import dataclasses
def run(ctx):
    return dataclasses.inspect.os.getcwd()        # dataclasses imports inspect, which imports os
```
```python
import typing
def run(ctx):
    return str(typing.sys.modules)                 # typing imports sys
```
```python
from dataclasses import inspect                    # a module, imported as if it were a name
def run(ctx):
    return inspect.os.getcwd()
```
```python
def run(ctx):
    return '{0.__globals__}'.format(run)           # str.format walks attributes named inside a string
```
```python
def run(ctx):
    breakpoint()                                   # opens a debugger
```
The real gate is human review, but a prompt-injected proposal could hide one of these in ordinary-looking code,
and S3 assumes the tool's process never touches files or sockets itself. Fix the checker like this:

1. **Track what imports bind.** `import json` binds `json`. `import urllib.parse` binds `urllib`, and the only
   attribute allowed on it is `parse`. `import json as j` binds `j`. Rebinding an import-bound name (assigning
   to it, deleting it, or using it as a loop target or parameter) is rejected.
2. **An attribute allowlist per allowed module**, computed at check time from the real module: its public names
   (no leading `_`) whose value is **not a module**, plus the allowed submodule for `urllib`. Any
   `<module-name>.<attr>` outside that set is rejected, and so is `from X import <name>` outside it.
   Cache the sets; computing them must not import anything beyond the allowed modules.
3. **Belt and braces:** reject any attribute, on anything, whose name is a standard-library module that isn't
   allowed (use `sys.stdlib_module_names`: `os`, `sys`, `inspect`, `subprocess`, `importlib`, `builtins`, `io`,
   `socket` and the rest). This catches module references hiding on classes or functions.
4. **Ban string formatting that walks attributes:** attribute names `format`, `format_map` and `Formatter`,
   including as the literal name in `getattr`. f-strings stay allowed (the AST checks them).
5. **Ban these builtins too:** `breakpoint`, `help`, `input`, `exit`, `quit`.
6. The CSV spending tool in the P4 mockups (it uses `csv.DictReader`, `collections.defaultdict` and
   `decimal.Decimal`) still passes. So does every allowed module used normally.

**Tests:** the five repros above. Also:
- `import json as os`, and then using `os.loads` (rebinding names is fine, but the belt rule must not reject
  legitimate uses of an aliased allowed module: decide, and say what you chose);
- `re.sys` and `json.decoder.re` (rejected);
- `getattr(x, 'format')` (rejected);
- `x = json; x.decoder` (rejected: aliasing an import);
- the spending tool (passes).

## F2 (P2). `tool_propose` must be denied in readonly mode
The first brief wrongly asked for `tool_propose` to *ask* in readonly mode. Readonly mode denies every other
change, including `skill_propose`, so `tool_propose` must be denied there too. Revert the two `tool.name !=
"tool_propose"` exemptions in `src/atlas/safety/policy.py`, and change the test to expect a deny.

## Self-verification
1. `.venv/bin/pytest -q -m "not browser"`: report the counts. Your sandbox can't open sockets, so name any
   failures and errors, and check that they also fail on `9116c65`.
2. For each new test, the result on `9116c65` (it should fail) and on your fix (it should pass).
3. Re-run the five F1 repros through `check_code`, and paste the problems it returns.

## Finish with
- F1 and F2 → done or not, with their patches;
- your choice on aliased allowed modules;
- anything the attribute allowlist rejects that a realistic tool might need.
