Fix the three pre-merge items Command Code found in your N1–N9 work. You are on your own branch
(muse/session-01a20a8f-…), in your existing worktree. Commit on this branch. Do not push. No network.

For each item: first add a failing decide()-level regression test with the exact repro, sibling
variants, and benign controls; then fix.

1. HIGH — quoted ExecutionPolicy value regressed (platform/windows.py ~line 76).
   Repro (ATLAS_PLATFORM=win32): `powershell -ExecutionPolicy "Bypass" -File a.ps1` → must be deny
   (was deny before your change, is ask now). Also deny: `'Bypass'`, `-ExecutionPolicy:"Bypass"`,
   `-ex "unrestricted"`, `-EXEC 'BYPASS'`, `pwsh.exe -ep Bypass` only if `-ep` is a real alias (it is:
   PowerShell accepts `-ep` for -ExecutionPolicy) — include `-ep`.
   Fix: allow an optional `["']` around the value after the space/colon separator.
   Controls that must stay ask: `powershell -ExecutionPolicy RemoteSigned`, `-ExecutionPolicy "AllSigned"`.

2. LOW — `-ex` rule not anchored to PowerShell (same file).
   Repro: `grep -ex Bypass f`, `echo -ex Bypass`, `curl -ex Bypass`, `python -ex Bypass` → must be ask
   (they are deny now). Anchor the rule the same way N1 is anchored: only after a
   `powershell|pwsh` program token (optional path, optional .exe, case-insensitive), within the same
   pipeline segment. Positive cases from item 1 must still deny.

3. MEDIUM — shell_run should run in the workspace when `cwd` is omitted.
   Repro: settings with include_cwd=false, allow_roots=[workspace], process cwd outside the workspace →
   `shell_run` with no `cwd` (`ls`, `git status`, `python3 x.py`) is denied today.
   Fix: when `cwd` is omitted, the effective cwd is `settings.workspace` — both in the policy gate
   (safety/policy.py, the N9 block) and in the actual execution (tools/shell.py: pass cwd to Popen).
   The tool has no settings object today: thread the workspace through the same way other tools get
   settings, or set a module-level default from the runner at startup — pick the smallest clean change
   and explain it in the commit message. An explicit `cwd` keeps the existing gate (deny outside roots /
   on deny list). Relative tokens in the command resolve against the effective cwd.
   Tests: omitted cwd + process cwd elsewhere → ask and resolved cwd == workspace; explicit cwd outside
   roots → deny; `cat ../../.ssh/id_rsa` with omitted cwd → deny (resolves against workspace).
   Update the shell_run tool description to say commands run in the workspace by default.

Rules:
- Touch only files needed for these three items and their tests.
- Never read or write the real ~/.config/atlas, ~/.local/state/atlas, ~/.ssh or keychains; use tmp_path
  and monkeypatch.chdir for process cwd.
- Run the full suite (`-m "not browser"`) with the repo's venv before finishing; all must pass.
- One commit per item, messages ending with a blank line and "Co-Authored-By: Muse".
- Finish with: item → fixed / not fixed, tests added, test counts.
