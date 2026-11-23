# Phase 1 review — cross-platform layer + policy hardening

- **Commits reviewed:** `80d5636..5f9d915` (Command Code), branch `design/v2-crossplatform-skills-cockpit`
- **Spec:** `docs/DESIGN_V2.md` §0, §1, §4 (P1)
- **Tests:** 247 passed, 2 skipped (Windows-only path tests) — was 197
- **Method:** code read + policy probes run against `atlas.safety.policy.decide` (outputs quoted)

## Verdict

Solid structure: the platform layer, `normpath`, per-platform deny/danger packs, protected paths,
`send2trash`, keyring secrets, tool availability and the CI matrix are all there and tested.
**Not mergeable yet** because of C1 (existing users' config and API keys silently stop loading on macOS).
Fix C1 and H1–H3, then merge.

## Findings

| ID | Sev | Where | Finding | Evidence | Fix |
|---|---|---|---|---|---|
| C1 | **Critical (regression)** | `config.py:13-14,137,144`, `platform/base.py:200-207` | On macOS `platformdirs` puts config **and** state in `~/Library/Application Support/atlas`. Existing `~/.config/atlas/config.toml` and `.env` are no longer read → Atlas runs on defaults with no provider keys; old state (`~/.local/state/atlas`: approvals, job queue, sessions) is orphaned. | probe: `config_dir …/Library/Application Support/atlas`, `old config exists True new config exists False` | Keep XDG-style dirs on macOS/Linux (`~/.config/atlas`, `~/.local/state/atlas`); use `platformdirs` only on Windows. Or: if the legacy dir exists, use it. Add a test. |
| H1 | High | `platform/base.py:164-177`, `config.py:29-31` | `~/.config/atlas` (where `.env` with API keys actually lives today) is no longer in the default deny pack — only the *new* `config_dir()` is. | `COMMON_DENY` lacks it; C1 shows the live config is still there | Always deny both the legacy and the new config/state dirs. |
| H2 | High | `safety/policy.py:193-218` | Protected files writable via shell redirection. `>`/`>>` glued to the path, bare names with `cwd`, and globs are not seen as path tokens. Approval-gated (ASK), but design says "never writable". | `echo pwn >ws/MEMORY.md` → ask · `echo pwn >> MEMORY.md` (cwd=ws) → ask · `cp /tmp/x ws/MEM*.md` → ask | Strip leading `<>|&` and fd prefixes (`2>`) from tokens; resolve bare tokens against `args.cwd`; deny if `cwd` itself is inside the workspace and any token matches a protected basename; treat glob tokens by `glob`-expanding against the workspace. Document that shell protection remains best-effort. |
| H3 | High | `safety/policy.py:29-31,57` | Screenshot tools write to a model-chosen path but are not in `_MUTATING_FS_TOOLS`, so they can overwrite `MEMORY.md`/persona files. | `screen_capture`/`browser_screenshot`/`peekaboo_screenshot` path=`ws/MEMORY.md` → ask | Add them (and `voice_*` outputs if any) to the mutating set, or apply the protected check to every tool that writes a path. |
| M1 | Medium | `platform/windows.py:324-351` | Windows dangerous-pattern gaps. PowerShell accepts parameter prefixes and aliases: `del … -Recurse`, `ri … -r`, `Remove-Item … -r`, `… \| powershell -`, `powershell -e <b64>` all → ASK. | probe with `ATLAS_PLATFORM=win32` (outputs above in session) | Match `-r(e(c(u(r(s(e)?)?)?)?)?)?\b` on `Remove-Item\|ri\|rm\|del\|erase\|rd\|rmdir`; add `pwsh\|powershell\|cmd` to pipe-to-shell; match `-e(nc(odedcommand)?)?\b` after `powershell\|pwsh`. |
| M2 | Medium | `platform/base.py:129-134` | ADS check only covers drive-prefixed paths; a relative `notes.txt:hidden` passes the check before `resolve()` makes it absolute. Windows path tests only run on Windows CI, and the branch hasn't been pushed, so **all Windows path logic is UNVERIFIED**. | `test_paths_matrix.py:40,48` skipped locally | Check for `:` in any path component after the drive; push the branch so the Windows CI job actually runs. |
| M3 | Medium | `config.py:29-31` | User `deny_paths` in `config.toml` **replaces** the platform pack instead of extending it — a config written from the old guide silently drops the new Keychain/Cookies/browser-profile denies. | code read | Merge: effective deny = platform pack ∪ user list (add `deny_paths_replace = true` escape hatch if needed). |
| L1 | Low | `safety/policy.py:286-289` | Shell *reads* of protected files are denied (`cat ws/MEMORY.md` → deny "not writable") while `fs_read` allows them. Conservative but inconsistent and confusing message. | probe | Either allow read-only programs or reword to "protected file". |
| L2 | Low | `platform/base.py:136-139` | `normpath` lowercases every path on macOS, including case-sensitive volumes. Safe direction for deny checks, but allow-root checks could match a different folder on a case-sensitive volume. | code read | Acceptable; document. |
| L3 | Low | `safety/scope.py:708-725` | Legacy `workspace/scope.txt` is still honoured, and the workspace copy is writable by `fs_write` (only the state-dir copy is protected) — R1 is open until the legacy path is removed. | code read | Add the legacy path to `_protected_paths`, or stop reading it and print a migration hint in `atlas doctor`. |

## Acceptance criteria (P1)

| Criterion | Status |
|---|---|
| `platform/` exists; tools don't call OS commands directly | ✅ (peekaboo kept for per-app capture on macOS, behind the platform) |
| Path matrix tests pass on both OSes | ⚠️ POSIX only; Windows rows skipped locally, CI not run (M2) |
| Windows deny/danger pack tests pass via `ATLAS_PLATFORM=win32` | ✅ tests exist; ⚠️ pattern gaps (M1) |
| Protected files can't be written by `fs_write` / `shell_run` | ⚠️ fs tools yes; shell redirection + screenshot tools no (H2, H3, L3) |
| CI matrix file added | ✅ |
| Existing behaviour preserved | ❌ config/state location regression (C1) |

---

## Independent review — Muse (`muse exec`, read-only, isolated worktree)

Muse ran 244 passed / 2 skipped / 3 failed (Playwright browsers missing in its sandbox — environmental) and
confirmed C1 (its F12), H2 (F5), H3 (F6), M1 (F3/F17), M2 (F7/F8) and L3 (F13) independently.
**New findings from Muse** (F1, F2, F4 re-verified here with `ATLAS_PLATFORM=win32` → all `ask`):

| ID | Sev | Where | Finding |
|---|---|---|---|
| F1 | High | `platform/windows.py:29` | `\b-EncodedCommand\b` can never match (`\b` before `-` needs a word char). `powershell -EncodedCommand …` → ask; the test only checks the pattern exists. |
| F2 | High | `safety/policy.py:184` | `_dangerous_rm` compares `tokens[0] == "rm"` case-sensitively, no `.exe` strip: `rm.exe -rf /`, `RM -rf /` → ask. Use `_program_name()`. |
| F4 | High | `safety/policy.py:206-219` | POSIX `shlex.split` eats backslashes (`C:\Windows\…\SAM` → `C:Windows…SAM`), so shell deny/protected scanning is blind to Windows paths. §1.4's PowerShell-aware tokenizer wasn't built. |
| F8 | Med | `platform/base.py:55-66` | `normpath` branches on `os.name`, ignoring `ATLAS_PLATFORM`, so Windows path logic can't be tested on macOS. Use `PureWindowsPath` when the effective platform is win32. |
| F9/F10/F11 | Med/Low | `platform/base.py` | 8.3 expansion fails for not-yet-existing paths; trailing dots/spaces not stripped (`MEMORY.md.` aliases); `//?/` prefix not rejected. UNVERIFIED without a Windows host. |
| F14 | Med | `scheduler.py:121,130` | `jobs.log` / `heartbeat.log` still in the writable workspace. |
| F15/F16 | Med/Low | `tools/voice.py`, `platform/base.py` | §1 items not done: `speak`/`record_audio`/`notify`/`service_install`, faster-whisper, soco, `atlas service`; `voice_speak` still shells to `say`. Implement or defer to P4 in the doc. |
| F18 | Low | `safety/policy.py:176` | Pre-existing: `command rm -rf /`, `env rm -rf /` bypass `_dangerous_rm`. |
| F19 | Med | tests | Pattern tests assert presence, not behaviour. Need `decide()`-level tests for every pattern plus adversarial variants (case, `.exe`, aliases, abbreviations, glued redirects). |
| F20/F21 | Low | docs, `windows.py` | Stale `~/.config/atlas` / `workspace/scope.txt` strings; ``I`e`x`` backtick obfuscation, `Format-Volume`, `-ExecutionPolicy Bypass`. |

## Combined fix list (before P2)

1. **C1/F12** — keep `~/.config/atlas` + `~/.local/state/atlas` on macOS/Linux (or fall back to them + migrate with a notice); deny both legacy and new dirs (H1).
2. **Shell scanning (H2/F4/F5)** — tokenizer that keeps backslashes, splits glued redirects, resolves bare names against `cwd`, and gates `cwd` itself.
3. **Path-writing tools (H3/F6)** — protected check for every tool with a write path; move `jobs.log`/`heartbeat.log` to `state_dir` (F14); protect or drop legacy `scope.txt` with a loud warning (L3/F13).
4. **Windows packs (M1/F1/F2/F3/F17/F18/F21)** — fix dead `-EncodedCommand`, use `_program_name` in `_dangerous_rm`, aliases + abbreviations + `powershell|pwsh|cmd` pipe targets, skip `command`/`env` prefixes.
5. **normpath (M2/F7/F8/F10/F11)** — drive-agnostic ADS check, platform-aware via `ATLAS_PLATFORM`, strip trailing dots/spaces, normalize slashes before prefix check.
6. **Tests (F19)** — `decide()`-level tests for every rule + adversarial variants; Windows normpath rows runnable on macOS.
7. **Deny merge (M3)** — user `deny_paths` extend the platform pack.
8. **Scope (F15/F16)** — move voice/sonos/service items to P4 in `DESIGN_V2.md`, or implement.
9. Push the branch so the Windows CI job actually runs.
