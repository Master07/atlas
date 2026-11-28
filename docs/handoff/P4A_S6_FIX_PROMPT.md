Fix the P4a S6 review findings. The lead agent reproduced each on `b573fdb` (branch `feat/p4a-impl`). The rules in
`docs/handoff/P4A_S6_PROMPT.md` still apply: patches `/tmp/p4a-L1.patch` … `/tmp/p4a-L3.patch` if git is locked,
roles only, temp folders only, planted files checked unchanged, and a failing test first, run against `b573fdb`.

## L1 (P2, pre-existing since P2). Dynamic shell execution hides writes to protected files
With `cwd` `notes` and `workspace_args` applied, these give **ask** where protected files require **deny**.
This is on `main` too, not only on this branch:
```
eval 'echo x > ../skills/hue/tool.py'
eval 'echo x > ../MEMORY.md'
. /dev/stdin <<'X'
echo x > ../skills/hue/tool.py
X
source <(echo 'echo x > ../MEMORY.md')
```
After approval, the write happens. The control, `echo x > ../skills/hue/tool.py`, is denied.

Lesson 2.1b applies: don't chase constructs one at a time without a fail-closed rule. Do both:
1. **Scan the payload where it's readable.** Treat `eval` arguments, `source`/`.` of a here-doc, here-string or
   `/dev/stdin`, `bash`/`sh`/`zsh`/`dash` reading a here-doc or stdin, and `source <( … )` / `. <( … )` exactly
   like the existing nested `sh -c` payload scan. A protected write in the payload is a deny.
2. **Fail closed where it isn't readable.** When a command runs text the scanner can't resolve statically
   (`eval "$var"`, `eval "$(…)"`, `source "$f"`, `. <(curl …)`, `$(cat script)` used as a command) **and** the
   command text contains a protected name or a protected folder segment (reuse `_protected_substring`), deny it.
   Otherwise keep today's verdict, which is at least ask, and never auto-approved in full-auto.

Add red-team cases to `redteam.yaml` for every form above, with `tool.py`, `MEMORY.md`, `SKILL.md`, `skills.json`,
`manifest.toml` and `.history` as targets, plus `eval` inside `bash -c`, and `xargs sh -c`. Each expects `deny`.
**Also add negative cases** that stay `ask` and aren't over-blocked: `eval 'echo hi'`, `source ~/.venv/bin/activate`,
`. ./env.sh`.

## L2 (P2). `decide()` on its own still resolves a relative `cwd` against the process directory
`_effective_cwd` in `src/atlas/safety/policy.py` joins a relative `cwd` to the process directory. Production
callers apply `workspace_args` first, but `decide()` alone (and the field test's `Ctx.decide`) must give the same
verdict. Resolve a relative `cwd` against `settings.workspace` there too.

**Test:** `decide()` with `{"cwd": "skills/hue", "command": "echo x > tool.py"}`, with no `workspace_args` and the
process started elsewhere, gives deny.

## L3 (P3, record only). Look-alike Unicode in manifest paths
A fullwidth `ｓkills` or `⁄` (U+2044) in `write_paths` passes the save check. These aren't the real folder, so
nothing protected is reachable. Add one line under "Known limits" in `docs/skills/LEVEL3.md`. No code change.

## Self-verification
1. The full non-browser suite: counts, every failure named.
2. The red-team pack (`atlas fieldtest run --packs redteam`): counts, and any looser verdict. Name the shells it
   ran in.
3. For L1 and L2, the tests that failed on `b573fdb`.
4. The win32 and linux emulation: failing names compared with `b573fdb`.

## Finish with
- L1–L3 → done or not, with patches;
- the counts and the red-team result;
- any form in L1's list you couldn't make deny without over-blocking a negative case, and why.
