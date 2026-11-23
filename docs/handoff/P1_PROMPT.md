You are implementing Phase 1 (P1) of docs/DESIGN_V2.md in this repo (Atlas, Python, uv).
Read docs/DESIGN_V2.md sections 0, 1 and 4 first, then the code it references.

Scope — P1 only:
- Add src/atlas/platform/ (base.py Protocol, macos.py, windows.py, linux.py, current() with an
  ATLAS_PLATFORM override for tests).
- normpath() helper per §1.3; safety/policy.py uses it for every path comparison (_norm, _is_within,
  shell path targets including Windows-style paths).
- Per-platform dangerous shell pattern packs (§1.4) and default deny packs (§1.6).
- Protected paths (R1): move scope file, approvals.log and security-log.jsonl to the state dir (still read
  the old workspace/scope.txt with a deprecation warning); workspace IDENTITY/SOUL/USER/MEMORY.md and
  workspace/skills/ are never writable through fs_* or shell_run path targets.
- Tool.platforms + requires; all_tools() hides unavailable tools; `atlas tools --all` lists hidden ones
  with the reason.
- fs_delete via send2trash (R8); screenshot via mss and app listing via psutil behind the platform layer,
  keeping peekaboo_* names as aliases.
- keyring-backed secrets with .env fallback; platformdirs for config/state dirs; don't hard-code
  ~/CommandCode in DEFAULT_WORKSPACE (keep it if it already exists).
- .github/workflows/test.yml matrix: macos, windows, ubuntu.
- Add deps with `uv add` (send2trash, platformdirs, keyring, psutil, mss).

Rules:
- Do NOT start P2 or P3. Do not change the web UI.
- Every change gets tests. Keep the existing 197 tests passing; run `uv run pytest -q` before finishing.
- Work only inside this repository. Don't touch ~/.ssh or keychains; no network beyond `uv add`.
- Small logical commits on branch design/v2-crossplatform-skills-cockpit. Do not push.
- Finish with a short report: what changed, files, test count, anything left undone.
