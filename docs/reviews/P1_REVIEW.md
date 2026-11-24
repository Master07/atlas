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

---

## Re-review of fixes (commits 6e49be8..42687ea)

Tests: **406 passed, 1 skipped** (403 + 3 deselected with `-m "not browser"`). Was 247.
Both Claude and Muse re-ran every original probe; Muse's first run crashed (approval queue full) and was
re-run with batched probes.

**Fixed (both reviewers agree):** C1/F12, H1, H2/F5, H3/F6, M2/F7, M3, L1, L2 (documented), L3/F13, F1, F2,
F4, F8, F9, F10, F11, F14, F15/F16 (deferred to P4 in the design doc), F18, F20, F21. Normal commands
(`git status`, `ls -la`, `python3 script.py`, `grep -rn TODO src/`, `git log > out.txt`) still `ask` — no false denies.
New `cwd` gate works: `cwd=/etc` → deny (outside roots), `cwd=~/.ssh` → deny, `cd ~/.ssh && cat id_rsa` → deny.

**Partial:** M1/F3/F17 and F19 — original probes now deny, but sibling variants were missed:

| ID | Sev | Where | Repro (verified by Claude with `ATLAS_PLATFORM=win32`) | Fix |
|---|---|---|---|---|
| N1 | High | `platform/windows.py:64` | `powershell -enco foo` → ask (also `-encoded`, `-encodedc`) | Accept every prefix of `encodedcommand` from `e` (nested optional chain, like `_RECURSE_FLAG`) |
| N2 | Med | `safety/policy.py:357` | `rm -f /tmp/ws/x` → deny "rm -rf" — blocks routine cleanup. **Pre-existing** (original `_dangerous_rm` also matched `f`), not a regression | Deny only recursive flags (`r`/`R`/`--recursive`); keep confirm for plain `-f` |
| N3 | Med | `platform/windows.py:48` | `powershell -ex Bypass` → ask (also `-exe`) | Prefix chain for `executionpolicy` from `ex` |
| N4 | Med | `platform/windows.py:72` | `Start-Process cmd -Verb:RunAs` → ask (colon syntax); `-Ver RunAs`, `-vb RunAs` → ask | `-(v\|vb\|ve\|ver\|verb)(\s+\|\s*:\s*)RunAs` |
| N5 | Low | `platform/windows.py:36` | `reg.com delete …`, `cipher.com /w` → ask | `(?:\.(?:exe\|com))?` on every listed binary |
| N6 | Low | `platform/windows.py:22` | `rd/s C:\x`, `del/s C:\t` → ask; `\| "powershell" -` → ask | Allow glued `/s`; optional quotes around pipe interpreter |
| N7 | Low | `platform/base.py:103` | `normpath("C:\backup~1.txt")` → PolicyError (false deny on legit names) | Only fail closed on true 8.3 shape (`^[^.]{1,6}~\d+(\.[^.]{0,3})?$`) |
| N8 | Low | `platform/base.py:73` | XDG dir exists but empty while legacy dir holds config → legacy ignored | Prefer the dir that contains `config.toml`/`.env`; print a migration notice |
| N9 | Low | `safety/policy.py` (cwd gate) | `cwd` omitted → process cwd isn't gated (`ls` with no cwd → ask even when launch dir is outside roots and `include_cwd=false`) | Gate the effective cwd, not only an explicit arg |
| — | Info | shell | `cat $(echo ~/.ss)h/id_rsa` → ask. Command substitution can always hide paths; it's denied only when `shell_allowlist` is set. Expected — shell scanning stays best-effort. | Document; recommend `shell_allowlist` for full-auto |

**Verdict:** P1's original findings are closed and the tests now check real allow/deny decisions.
Fix N1–N4 (small regex changes plus regression tests) before calling the policy layer hardened; N5–N9 can
ride along. Windows behaviour is still verified only through `ATLAS_PLATFORM=win32` on macOS — push the
branch so the Windows CI job runs before merging.

---

## Final: N1–N9 + pre-merge fixes (merged b1e4a6f)

- Muse fixed N1–N9; Command Code reviewed and blocked on a regression (quoted `-ExecutionPolicy "Bypass"`
  went from deny → ask) plus two smaller items. Muse fixed all three; Claude reviewed and merged.
- Tests: **508 passed, 1 skipped** (full suite on the merged branch).
- Verified: quoted/aliased/full-path ExecutionPolicy bypasses deny (`"Bypass"`, `-ep:'Unrestricted'`,
  `…\powershell.exe -EXEC "BYPASS"`, `cmd /c "powershell -ex Bypass"`); `grep -ex Bypass`, `echo -ex`,
  `-ExecutionPolicy RemoteSigned` ask; `shell_run` without `cwd` runs in and is gated against the workspace.

### Follow-ups (not blocking)

| ID | Sev | Where | Finding | Fix |
|---|---|---|---|---|
| R1 | Low-Med | `tools/shell.py:45`, `agent/loop.py:89` | Gate and execution can disagree on the default cwd: `decide()` uses the runner's `settings.workspace`, but `shell_run` calls `load_settings()` at run time. Same value in normal CLI use; differs when a runner is built with injected/custom Settings (tests, web/Telegram/scheduler with a non-default config). Also re-reads config + `.env` on every shell call. | In `AgentLoop`, set `args["cwd"] = str(self.settings.workspace)` for `shell_run` before `decide()` so policy, approval card and execution share one value; drop `load_settings()` from the tool. |
| R2 | Low | `platform/windows.py:79` | Rule spans `;` within a segment: `powershell -c Get-Date; grep -ex Bypass f` → deny (false deny). | Stop the `[^|\n]*` gap at `;` and `&` too. |
| R3 | Med (design) | `safety/policy.py:349` | With full-auto + `shell_allowlist=["rm"]`, `rm -f /etc/passwd` auto-allows. | Hard-deny `rm` on absolute targets outside allow_roots, or document. |
| R4 | Low | carried over | `del /f/s/q` combined flags; config split across legacy/new dirs; Windows-aware `is_absolute`/`_expand` for override testing. | Follow-up batch. |
| R5 | — | CI | Windows behaviour verified only via `ATLAS_PLATFORM=win32` on macOS. | Push the branch so the Windows CI job runs. |

## Round 2: R1/R2, cross-platform CI, default workspace (PR #2, merged d7c6669)

Flow: Muse fixed R1/R2 and the first CI failures and checked its own work. Command Code reviewed it and
blocked on a fail-open with escaped quotes. Claude Code on a real Windows 11 laptop fixed A1–C5 and the 21
Windows CI failures, and proposed the default-workspace fix (option A, approved). Claude verified each
step on macOS.

- **Tests:** 648 passed, 2 skipped (macOS). CI is green on macos-latest, windows-latest and ubuntu-latest.
- **R1 fixed:** the agent loop fills the workspace in as `cwd` for `shell_run` before `decide()`, so the
  gate, the card, the audit log and execution agree. `cwd=""` counts as missing.
- **R2 fixed:** PowerShell-anchored rules run per segment. A quote-aware splitter handles `\"`,
  backtick-escaped quotes and `''`, and treats unbalanced quotes as one segment, so it fails closed.
  Escaped/unbalanced-quote bypasses deny, including in full-auto mode. A 5k-char command takes about 2 ms.
- **Windows:**
  - A cross-platform lock (`_filelock`) that retries only on contention errnos and has a 60 s cap.
  - No module-level platform-only imports (enforced by an AST test).
  - UTF-8 for all text I/O (enforced by a guard test).
  - The pre-P1 `%LOCALAPPDATA%\atlas\atlas` and `%APPDATA%\atlas` folders are found as legacy dirs.
- **Linux:** legacy dirs and the deny pack follow `effective_platform()`.
- **Scheduler (C5):** job approvals now queue; before, an AttributeError was swallowed.
- **Default workspace (High, present since PR #1):** on macOS and Windows the default
  `<data_dir>/workspace` was inside the denied config/state dir, so every file and shell tool was denied
  there. It's now `~/Atlas/workspace` on Windows and macOS, with XDG data on Linux. An existing
  `~/CommandCode/atlas/workspace` still wins. An old workspace that holds files gets a notice and is never
  moved. `doctor` warns when a workspace set in config is inside a deny path.

### Follow-ups
| ID | Sev | Finding |
|---|---|---|
| R3 | Med (design) | full-auto + `shell_allowlist=["rm"]` auto-allows `rm -f /etc/passwd`. |
| R4 | Low | `del /f/s/q` combined flags; Windows-aware `is_absolute`/`_expand` for override testing. |
| R6 | Low | macOS: an old `~/Library/Application Support/atlas/workspace` with no `~/.config/atlas` makes the Library dir the config/state dir, because "legacy wins when XDG is missing". Count only config/state files, not the workspace subfolder. |
| R7 | Info | `decide()` takes time quadratic in command length on path tokens (230 ms at 5k chars): cache normalized deny roots. |
| R8 | Low | `atlas workspace migrate` to move an old workspace with confirmation. |
