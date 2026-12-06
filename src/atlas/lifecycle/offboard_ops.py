"""Offboarding execution primitives: Steps 2–8 and record purge (L2c / L2d)."""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import re
import shutil
import socket
import sqlite3
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .._filelock import exclusive_lock
from ..employees.contracts import OffboardHookResult, OffboardHooks
from ..providers.errors import mask_everything, redact_secrets
from .file_record import matches_recorded_identity
from .offboard_plan import (
    OFFBOARDING_FILENAME,
    PURGE_LEDGER_FILENAME,
    check_id_offboarded,
    discover_target_temp_paths,
    record_offboarded_id,
    save_frozen_plan,
)
from .records_volume import VolumeProbeInfo, check_records_volume
from .startup_record import default_scheduler_reader, startup_locations

# PII scrub patterns used when exporting HR / hiring roles (L2_OFFBOARD_DESIGN.md)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}(?!\w)")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")

_TEMP_PREFIXES = ("atlas-tool-", "atlas-voice-", "atlas-stt-")
_WORKSPACE_CONTROL_ITEMS: tuple[str, ...] = (
    "IDENTITY.md",
    "SOUL.md",
    "USER.md",
    "MEMORY.md",
    "MEMORY.proposed.md",
    "HEARTBEAT.md",
    "scope.txt",
    "memory",
    "skills",
    "tasks",
)
_ATLAS_RUNTIME_SUBCOMMANDS = frozenset({
    "chat", "run", "web", "telegram", "schedule", "voice", "service",
    "teach", "triage", "maintain-memory", "skills", "approvals", "phone",
})


def _is_link_or_junction(path: Path) -> bool:
    """True for POSIX/Windows symbolic links AND Windows NTFS junctions (never descend!)."""
    if os.path.islink(path):
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if isjunction is not None:
        try:
            if isjunction(path):
                return True
        except OSError:
            pass
    return False


def _log_offboard_error(plan: dict[str, Any], message: str) -> None:
    """Write offboarding errors inside records_dir so state_dir is never recreated."""
    try:
        rec_dir = Path(plan["records_dir"])
        rec_dir.mkdir(parents=True, exist_ok=True)
        with (rec_dir / "offboarding-errors.log").open("a", encoding="utf-8") as fh:
            fh.write(f"{time.time():.3f} {redact_secrets(message)}\n")
    except OSError:
        pass


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _scrub_text(text: str, *, scrub_pii: bool = False) -> str:
    out = mask_everything(text)
    if scrub_pii:
        out = _EMAIL_RE.sub("[redacted-email]", out)
        out = _SSN_RE.sub("[redacted-id]", out)
        out = _PHONE_RE.sub("[redacted-phone]", out)
    return out


def _default_port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


def _cmdline_is_atlas_process(
    cmdline: list[str],
    *,
    browser_dir: str,
    browser_dir_resolved: str = "",
) -> bool:
    """Match Atlas runtime processes by actual executable/interpreter invocation or browser profile flag.

    Never matches unrelated programs (such as editors) that merely take a path ending in ``atlas``.
    """
    if not cmdline:
        return False

    # 1. Browser profile flag match: --user-data-dir=<browser_dir> or --user-data-dir <browser_dir>
    browser_targets = []
    for cand in (browser_dir, browser_dir_resolved):
        if cand:
            norm = os.path.normcase(os.path.realpath(cand)).rstrip(os.sep)
            if norm and norm not in browser_targets:
                browser_targets.append(norm)
    if browser_targets:
        for idx, arg in enumerate(cmdline):
            val = ""
            if arg.startswith("--user-data-dir="):
                val = arg.split("=", 1)[1]
            elif arg == "--user-data-dir" and idx + 1 < len(cmdline):
                val = cmdline[idx + 1]
            if val:
                norm_val = os.path.normcase(os.path.realpath(val)).rstrip(os.sep)
                for norm_b in browser_targets:
                    if norm_val == norm_b or norm_val.startswith(norm_b + os.sep):
                        return True

    # 2. Direct `atlas` console script at argv[0]
    exe = os.path.basename(cmdline[0]).lower()
    if exe in ("atlas", "atlas.exe"):
        sub = cmdline[1].lower() if len(cmdline) > 1 else ""
        if sub in ("offboard", "records"):
            return False
        return sub in _ATLAS_RUNTIME_SUBCOMMANDS or not sub

    # 3. `python -m atlas ...` OR POSIX installed console script `python /path/to/bin/atlas ...`
    if re.match(r"^python[0-9.]*(?:\.exe)?$", exe):
        i = 1
        while i < len(cmdline):
            tok = cmdline[i]
            if tok == "-m":
                if i + 1 < len(cmdline):
                    mod = cmdline[i + 1].lower()
                    if mod == "atlas" or mod.startswith("atlas."):
                        sub = cmdline[i + 2].lower() if i + 2 < len(cmdline) else ""
                        if sub in ("offboard", "records"):
                            return False
                        return True
                return False
            if tok in ("-W", "-X"):
                i += 2
                continue
            if tok == "-c":
                return False
            if tok.startswith("-"):
                i += 1
                continue
            if os.path.basename(tok).lower() in ("atlas", "atlas.exe"):
                sub = cmdline[i + 1].lower() if i + 1 < len(cmdline) else ""
                if sub in ("offboard", "records"):
                    return False
                return sub in _ATLAS_RUNTIME_SUBCOMMANDS or not sub
            return False

    # 4. `uv run atlas ...`
    if exe in ("uv", "uv.exe") and len(cmdline) >= 3 and cmdline[1] == "run":
        for i in range(2, len(cmdline)):
            tok = cmdline[i]
            if tok.startswith("-"):
                continue
            if os.path.basename(tok).lower() in ("atlas", "atlas.exe"):
                sub = cmdline[i + 1].lower() if i + 1 < len(cmdline) else ""
                if sub in ("offboard", "records"):
                    return False
                return sub in _ATLAS_RUNTIME_SUBCOMMANDS or not sub
            return False

    return False


def _cmdline_matches_managed_employee(
    cmdline: list[str],
    *,
    employee: str,
    user: str,
    browser_dir: str,
    browser_dir_resolved: str,
    state_dir: str,
) -> bool:
    """Strictly match a managed employee's processes using exact account, label, and path boundaries.

    Never matches another employee whose name shares a prefix (e.g. ``sam`` vs ``samira``).
    """
    if employee and user == f"_atlas_{employee}":
        return True
    if not cmdline:
        return False

    exact_label = f"dev.atlas.emp.{employee}".lower() if employee else ""
    label_targets = (exact_label, f"{exact_label}.plist") if exact_label else ()

    norm_dirs: list[str] = []
    for d in (browser_dir, browser_dir_resolved, state_dir):
        if d:
            for variant in (os.path.abspath(d), os.path.realpath(d)):
                norm = os.path.normcase(variant).rstrip(os.sep)
                if norm and norm not in norm_dirs:
                    norm_dirs.append(norm)

    for arg in cmdline:
        if not arg:
            continue
        candidates = [arg]
        if "=" in arg:
            candidates.append(arg.split("=", 1)[1])
        for cand in candidates:
            low = cand.lower()
            if label_targets:
                base = os.path.basename(low)
                if low in label_targets or base in label_targets:
                    return True
                # Launchd domain/label form: gui/501/dev.atlas.emp.sam or system/dev.atlas.emp.sam
                if any(low.endswith("/" + lt) for lt in label_targets):
                    return True
            if norm_dirs and (os.sep in cand or (os.altsep and os.altsep in cand)):
                for variant in (os.path.abspath(cand), os.path.realpath(cand)):
                    norm_c = os.path.normcase(variant).rstrip(os.sep)
                    for norm_d in norm_dirs:
                        if norm_c == norm_d or norm_c.startswith(norm_d + os.sep):
                            return True
    return False


def _default_find_atlas_processes(plan: dict[str, Any]) -> list[int]:
    """Find running Atlas processes and their descendants (excluding current PID and ancestors)."""
    try:
        import psutil
    except ImportError:
        return []

    skip_pids: set[int] = set()
    try:
        cur = psutil.Process(os.getpid())
        while cur is not None:
            skip_pids.add(cur.pid)
            cur = cur.parent()
    except psutil.Error:
        skip_pids.add(os.getpid())

    browser_dir = str(plan.get("browser_dir", ""))
    browser_dir_resolved = str(plan.get("browser_dir_resolved", ""))
    employee = plan.get("employee", "")
    matched: list[int] = []
    seen: set[int] = set()

    def _add_with_children(proc) -> None:
        if proc.pid in skip_pids or proc.pid in seen:
            return
        seen.add(proc.pid)
        matched.append(proc.pid)
        try:
            for child in proc.children(recursive=True):
                if child.pid not in skip_pids and child.pid not in seen:
                    seen.add(child.pid)
                    matched.append(child.pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    managed = plan.get("mode") == "managed-employee"
    state_dir = str(plan.get("state_dir", ""))

    for proc in psutil.process_iter(["pid", "cmdline", "username"]):
        try:
            pid = proc.info["pid"]
            if pid in skip_pids:
                continue
            cmdline = proc.info.get("cmdline") or []
            joined = " ".join(cmdline)
            user = proc.info.get("username") or ""
            if managed:
                # Strictly scope to this employee's OS account or exact runtime paths/daemon label;
                # never fall through to the generic single-install Atlas matcher or match prefix-sharing names.
                if _cmdline_matches_managed_employee(
                    cmdline,
                    employee=employee,
                    user=user,
                    browser_dir=browser_dir,
                    browser_dir_resolved=browser_dir_resolved,
                    state_dir=state_dir,
                ):
                    _add_with_children(proc)
                continue
            if _cmdline_is_atlas_process(cmdline, browser_dir=browser_dir, browser_dir_resolved=browser_dir_resolved):
                _add_with_children(proc)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return matched


def _terminate_pids(pids: list[int]) -> list[int]:
    """Terminate matched PIDs portably across macOS/Linux/Windows using psutil.

    Returns any matched PIDs that remain running OR cannot be signaled due to AccessDenied.
    """
    if not pids:
        return []
    import psutil

    procs: list[psutil.Process] = []
    unresolved: set[int] = set()
    for pid in pids:
        try:
            p = psutil.Process(pid)
            p.terminate()
            procs.append(p)
        except psutil.NoSuchProcess:
            continue
        except psutil.AccessDenied:
            unresolved.add(pid)
            continue
    _gone, alive = psutil.wait_procs(procs, timeout=0.5)
    for p in alive:
        try:
            p.kill()
        except psutil.NoSuchProcess:
            continue
        except psutil.AccessDenied:
            unresolved.add(p.pid)
            continue
    _gone2, still_alive = psutil.wait_procs(alive, timeout=0.5)
    for p in still_alive:
        try:
            if p.is_running():
                unresolved.add(p.pid)
        except psutil.AccessDenied:
            unresolved.add(p.pid)
        except psutil.NoSuchProcess:
            continue
    return sorted(unresolved)


# --- Step 2: Stop everything & drain broker ---------------------------------------------------

def stop_everything(
    settings,
    plan: dict[str, Any],
    plan_path: Path,
    *,
    hooks: OffboardHooks,
    port_checker: Callable[[str, int], bool] | None = None,
    process_finder: Callable[[dict[str, Any]], list[int]] | None = None,
) -> OffboardHookResult:
    """Step 2: Quiesce/seal broker first, stop & unload services, close browser, stop processes."""
    if plan["stages"]["stop_everything"].get("status") == "done":
        return OffboardHookResult(ok=True, detail="already done")

    emp_id = plan.get("employee_id") or plan.get("target_id", "")

    q_res = hooks.broker_hook.quiesce_and_seal(emp_id, plan)
    if not q_res.ok:
        _log_offboard_error(plan, f"Step 2 broker quiesce_and_seal failed: {q_res.detail}")
        plan["stages"]["stop_everything"] = {"status": "failed", "detail": q_res.detail, "at": time.time()}
        save_frozen_plan(plan_path, plan)
        return q_res

    s_res = hooks.service_hook.stop_and_unload(plan)
    if not s_res.ok:
        _log_offboard_error(plan, f"Step 2 service stop_and_unload failed: {s_res.detail}")
        plan["stages"]["stop_everything"] = {"status": "failed", "detail": s_res.detail, "at": time.time()}
        save_frozen_plan(plan_path, plan)
        return s_res

    try:
        from ..browser.engine import close_all
        close_all()
    except Exception:  # noqa: BLE001
        pass

    finder = process_finder or _default_find_atlas_processes
    pids = finder(plan)
    still_alive = _terminate_pids(pids) if pids else []
    if still_alive:
        detail = f"Atlas processes could not be stopped: {still_alive}"
        _log_offboard_error(plan, detail)
        plan["stages"]["stop_everything"] = {"status": "failed", "detail": detail, "at": time.time()}
        save_frozen_plan(plan_path, plan)
        return OffboardHookResult(ok=False, detail=detail, items=tuple(str(p) for p in still_alive))

    if plan.get("mode") == "single-install":
        check_port = port_checker or _default_port_open
        host = plan.get("cockpit_host", "127.0.0.1")
        port = int(plan.get("cockpit_port", 8765))
        if check_port(host, port):
            detail = f"Cockpit port {host}:{port} is still listening."
            _log_offboard_error(plan, detail)
            plan["stages"]["stop_everything"] = {"status": "failed", "detail": detail, "at": time.time()}
            save_frozen_plan(plan_path, plan)
            return OffboardHookResult(ok=False, detail=detail, items=(f"{host}:{port}",))

    # Capture final settled audit chain anchor now that suspension & process shutdown stopped writers
    # (honoring no-follow semantics when state_dir itself is a symlink/junction).
    from .. import audit as audit_mod
    state_p = Path(plan["state_dir"])
    if state_p.is_dir() and not _is_link_or_junction(state_p):
        c_ok, c_detail, c_count, first_h, last_h = audit_mod.verify_chain(state_p)
        plan["audit_anchor"] = {
            "ok": c_ok,
            "detail": c_detail,
            "count": c_count,
            "first_hash": first_h,
            "last_hash": last_h,
        }

    plan["stages"]["stop_everything"] = {"status": "done", "at": time.time()}
    save_frozen_plan(plan_path, plan)
    return OffboardHookResult(ok=True, detail="stopped")


# --- Step 3: Revoke and test every key --------------------------------------------------------

def _read_dotenv_values(env_files: list[Path], key_name: str) -> list[str]:
    """Read parsed values for ``key_name`` from Atlas's frozen ``.env`` files using python-dotenv."""
    from dotenv import dotenv_values

    values: list[str] = []
    for ef in env_files:
        if not ef.is_file():
            continue
        try:
            parsed = dotenv_values(ef)
        except OSError:
            continue
        val = parsed.get(key_name)
        if isinstance(val, str) and val and val not in values:
            values.append(val)
    return values


def _frozen_dotenv_files(plan: dict[str, Any]) -> list[Path]:
    locs = plan.get("locations") or {}
    out: list[Path] = []
    for ef in locs.get("extra_files") or []:
        p = Path(ef)
        if p.name == ".env" and p not in out:
            out.append(p)
    for sf in locs.get("shared_env_files") or []:
        p = Path(sf)
        if p not in out:
            out.append(p)
    for cdir in locs.get("config_dirs") or []:
        p = Path(cdir) / ".env"
        if p not in out:
            out.append(p)
    return out


def _strip_atlas_keys_from_shared_env(env_path: Path, key_names: list[str]) -> bool:
    """Remove only Atlas keys from a shared repo ``.env`` file (including multiline values), preserving others."""
    if not env_path.is_file() or _is_link_or_junction(env_path) or not key_names:
        return False
    from dotenv import dotenv_values, unset_key

    try:
        present = dotenv_values(env_path)
    except OSError:
        return False
    changed = False
    for key_name in key_names:
        if key_name in present:
            try:
                ok, _ = unset_key(str(env_path), key_name)
                if ok:
                    changed = True
            except OSError:
                continue
    return changed


def _verify_single_secret_value(key_name: str, val: str, *, effective_role: str) -> tuple[int, str]:
    if effective_role == "web":
        return 401, "local cockpit stopped"

    import httpx

    try:
        if effective_role == "telegram":
            r = httpx.get(f"https://api.telegram.org/bot{val}/getMe", timeout=10.0)
            return r.status_code, f"telegram HTTP {r.status_code}"
        if effective_role == "openai":
            r = httpx.get("https://api.openai.com/v1/models", headers={"Authorization": f"Bearer {val}"}, timeout=10.0)
            return r.status_code, f"openai HTTP {r.status_code}"
        if effective_role == "grok":
            r = httpx.get("https://api.x.ai/v1/models", headers={"Authorization": f"Bearer {val}"}, timeout=10.0)
            return r.status_code, f"grok HTTP {r.status_code}"
        if effective_role == "gemini":
            r = httpx.get(
                "https://generativelanguage.googleapis.com/v1beta/models",
                headers={"x-goog-api-key": val},
                timeout=10.0,
            )
            if r.status_code == 401 or (r.status_code == 400 and "API_KEY_INVALID" in r.text):
                return 401, f"gemini invalid key (HTTP {r.status_code})"
            return r.status_code, f"gemini HTTP {r.status_code}"
        if effective_role == "anthropic":
            r = httpx.get(
                "https://api.anthropic.com/v1/models",
                headers={"x-api-key": val, "anthropic-version": "2023-06-01"},
                timeout=10.0,
            )
            return r.status_code, f"anthropic HTTP {r.status_code}"
    except httpx.HTTPError as exc:
        return 0, f"network error verifying {key_name}: {type(exc).__name__}"

    return 0, f"no automatic verifier for {key_name}; revoke manually or pass --keep-key {key_name}"


def _default_key_tester(
    key_name: str,
    *,
    role: str = "",
    env_files: list[Path] | None = None,
    value_verifier: Callable[[str, str, str], tuple[int, str]] | None = None,
) -> tuple[int | None, str]:
    """Test every distinct value of ``key_name`` across keyring, env, and ``.env`` files.

    Returns:
    - ``(None, "absent")`` when confirmed absent from keyring, env, and ``.env``;
    - ``(401, ...)`` only when EVERY distinct value returns verified revocation (HTTP 401);
    - ``(0/non-401, detail)`` on keyring failure, network error, or any live value.
    """
    from ..secrets import probe_keyring_secret

    ok, kr_val, err = probe_keyring_secret(key_name)
    if not ok:
        return 0, f"keyring error checking {key_name}: {err}"

    distinct_values: list[str] = []
    for candidate in [kr_val, os.environ.get(key_name), *_read_dotenv_values(env_files or [], key_name)]:
        if candidate and candidate not in distinct_values:
            distinct_values.append(candidate)

    if not distinct_values:
        return None, "absent"

    effective_role = role
    if not effective_role:
        if key_name == "ATLAS_WEB_TOKEN":
            effective_role = "web"
        elif key_name == "TELEGRAM_BOT_TOKEN":
            effective_role = "telegram"
        elif key_name == "OPENAI_API_KEY":
            effective_role = "openai"
        elif key_name == "XAI_API_KEY":
            effective_role = "grok"
        elif key_name == "GEMINI_API_KEY":
            effective_role = "gemini"
        elif key_name == "ANTHROPIC_API_KEY":
            effective_role = "anthropic"

    for val in distinct_values:
        if value_verifier is not None:
            status_code, detail = value_verifier(key_name, val, effective_role)
        else:
            status_code, detail = _verify_single_secret_value(key_name, val, effective_role=effective_role)
        if status_code != 401:
            return status_code, detail

    return 401, f"verified {len(distinct_values)} distinct value(s)"


def revoke_and_test_keys(
    settings,
    plan: dict[str, Any],
    plan_path: Path,
    *,
    hooks: OffboardHooks,
    key_tester: Callable[[str], tuple[int | None, str]] | None = None,
) -> OffboardHookResult:
    """Step 3: Revoke broker leases or verify single-install key revocation (raw HTTP 401 only)."""
    if plan["stages"]["revoke_keys"].get("status") == "done":
        return OffboardHookResult(ok=True, detail="already done")

    emp_id = plan.get("employee_id") or plan.get("target_id", "")

    b_res = hooks.broker_hook.revoke_all_leases(emp_id, plan)
    if not b_res.ok:
        _log_offboard_error(plan, f"Step 3 broker revoke_all_leases failed: {b_res.detail}")
        plan["stages"]["revoke_keys"] = {"status": "failed", "detail": b_res.detail, "at": time.time()}
        save_frozen_plan(plan_path, plan)
        return b_res

    kept = set(plan.get("kept_keys") or [])
    key_roles = plan.get("key_roles") or {}
    failures: list[str] = []
    results = dict(plan.get("key_results") or {})

    for key_name in plan.get("key_names") or []:
        if key_name in kept:
            results[key_name] = {"status": "kept", "at": time.time()}
            continue
        prev = results.get(key_name) or {}
        if prev.get("status") == "absent" or (prev.get("status") == "revoked" and prev.get("http_status") == 401):
            continue
        if key_tester is not None:
            http_status, detail = key_tester(key_name)
        else:
            http_status, detail = _default_key_tester(
                key_name, role=key_roles.get(key_name, ""), env_files=_frozen_dotenv_files(plan)
            )

        if http_status is None and detail == "absent":
            results[key_name] = {"status": "absent", "at": time.time()}
        elif http_status == 401:
            results[key_name] = {"status": "revoked", "http_status": 401, "at": time.time()}
        else:
            results[key_name] = {
                "status": "failed",
                "http_status": http_status,
                "detail": redact_secrets(detail),
                "at": time.time(),
            }
            failures.append(f"{key_name} ({redact_secrets(detail)})")

    plan["key_results"] = results
    if failures:
        detail = "Key revocation check failed (raw HTTP 401 required): " + "; ".join(failures)
        _log_offboard_error(plan, detail)
        plan["stages"]["revoke_keys"] = {"status": "failed", "detail": detail, "at": time.time()}
        save_frozen_plan(plan_path, plan)
        return OffboardHookResult(ok=False, detail=detail, items=tuple(failures))

    plan["stages"]["revoke_keys"] = {"status": "done", "at": time.time()}
    save_frozen_plan(plan_path, plan)
    return OffboardHookResult(ok=True, detail="revoked and verified")


# --- Step 4: Accounts & administrator-prepared commands ---------------------------------------

def prepare_accounts(
    settings,
    plan: dict[str, Any],
    plan_path: Path,
    *,
    hooks: OffboardHooks,
) -> OffboardHookResult:
    """Step 4: Prepare administrator commands for OS account/staging removal via account_hook."""
    if plan["stages"]["accounts"].get("status") == "done":
        return OffboardHookResult(ok=True, detail="already done")

    cmds = hooks.account_hook.prepare_removal_commands(plan)
    plan["admin_commands"] = list(cmds)
    plan["stages"]["accounts"] = {"status": "done", "at": time.time(), "command_count": len(cmds)}
    save_frozen_plan(plan_path, plan)
    return OffboardHookResult(ok=True, detail=f"{len(cmds)} admin commands prepared", items=tuple(cmds))


# --- Step 5: Scrubbed export archive + manifest verification ----------------------------------

def _dump_sqlite_scrubbed(db_path: Path, *, scrub_pii: bool) -> bytes:
    """Export a SQLite database to scrubbed JSON text (never copies raw .db bytes)."""
    dump: dict[str, Any] = {"database": db_path.name, "tables": {}}
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        cur = conn.cursor()
        tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        for tbl in sorted(tables):
            quoted_tbl = tbl.replace('"', '""')
            rows = cur.execute(f'SELECT * FROM "{quoted_tbl}"').fetchall()  # noqa: S608 - from sqlite_master
            cols = [d[0] for d in (cur.description or [])]
            scrubbed_rows = []
            for row in rows:
                item = {}
                for col, val in zip(cols, row):
                    if isinstance(val, str):
                        item[col] = _scrub_text(val, scrub_pii=scrub_pii)
                    elif isinstance(val, bytes):
                        item[col] = f"<bytes:{len(val)}>"
                    else:
                        item[col] = val
                scrubbed_rows.append(item)
            dump["tables"][tbl] = scrubbed_rows
    finally:
        conn.close()
    return (json.dumps(dump, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _secure_delete_sqlite(db_path: Path) -> None:
    """Enable SQLite SECURE_DELETE and VACUUM so deleted rows are overwritten before unlink."""
    try:
        conn = sqlite3.connect(db_path)
        try:
            conn.execute("PRAGMA secure_delete = ON;")
            conn.execute("VACUUM;")
        finally:
            conn.close()
    except sqlite3.Error:
        pass


def _decode_supported_text(raw: bytes) -> str | None:
    """Decode UTF-8 or BOM-marked UTF-16 text; return None for opaque binary content."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            return None
    if b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _register_all_discovered_secrets(plan: dict[str, Any]) -> None:
    """Register every discovered credential value (including kept custom keys & .env) before scrubbing."""
    from ..providers.errors import register_secret
    from ..secrets import probe_keyring_secret

    env_files = _frozen_dotenv_files(plan)
    for key_name in plan.get("key_names") or []:
        ok, kr_val, _ = probe_keyring_secret(key_name)
        if ok and kr_val:
            register_secret(kr_val)
        env_val = os.environ.get(key_name)
        if env_val:
            register_secret(env_val)
        for dv in _read_dotenv_values(env_files, key_name):
            register_secret(dv)


def export_archive(
    settings,
    plan: dict[str, Any],
    plan_path: Path,
    *,
    scrub_pii: bool = False,
) -> OffboardHookResult:
    """Step 5: Build scrubbed tar.gz archive + manifest, verify checksums, atomic rename.

    Fails closed if any required source file or SQLite database cannot be read or dumped.
    Never copies unscreened binary bytes into the scrubbed archive.
    Never regenerates a missing archive once wipe has started or completed.
    """
    existing_arch = plan.get("archive") or {}
    existing_path = existing_arch.get("path")
    existing_sha = existing_arch.get("sha256")
    wipe_status = (plan.get("stages") or {}).get("wipe", {}).get("status", "pending")

    if plan["stages"]["export"].get("status") == "done":
        if existing_path and existing_sha and Path(existing_path).is_file():
            if _sha256_file(Path(existing_path)) == existing_sha:
                # Retry staged-export cleanup even when reusing an already-verified archive.
                staging_retry = plan.get("managed", {}).get("staging_dir")
                if staging_retry and os.path.lexists(staging_retry):
                    _safe_unlink_or_rmdir(Path(staging_retry))
                return OffboardHookResult(ok=True, detail="already exported")
        if wipe_status in ("started", "done", "failed"):
            detail = "Original export archive is missing or modified after wipe started; refusing to regenerate."
            _log_offboard_error(plan, detail)
            return OffboardHookResult(ok=False, detail=detail)

    if wipe_status in ("started", "done", "failed"):
        detail = "Wipe has already started; refusing to rebuild export archive from wiped sources."
        _log_offboard_error(plan, detail)
        return OffboardHookResult(ok=False, detail=detail)

    _register_all_discovered_secrets(plan)

    export_dir = Path(plan["export_dir"])
    export_existed = export_dir.exists()
    export_dir.mkdir(parents=True, exist_ok=True)
    if not export_existed and os.name != "nt":
        try:
            os.chmod(export_dir, 0o700)
        except OSError:
            pass

    target_id = plan["target_id"]
    final_archive = export_dir / f"export-{target_id}.tar.gz"
    browser_excluded: list[str] = []
    for b_cand in (plan.get("browser_dir", ""), plan.get("browser_dir_resolved", "")):
        if b_cand:
            b_norm = str(Path(b_cand).resolve(strict=False)).rstrip(os.sep)
            if b_norm and b_norm not in browser_excluded:
                browser_excluded.append(b_norm)
            b_raw = os.path.abspath(b_cand).rstrip(os.sep)
            if b_raw and b_raw not in browser_excluded:
                browser_excluded.append(b_raw)

    sources: list[tuple[str, Path]] = []
    exported_dirs: set[str] = set()
    state_p = Path(plan["state_dir"])
    if state_p.is_dir() and not _is_link_or_junction(state_p):
        sources.append(("state", state_p))
        exported_dirs.add(str(state_p.resolve(strict=False)))

    locs = plan.get("locations") or {}
    for idx, cdir in enumerate(locs.get("config_dirs") or []):
        cp = Path(cdir)
        if cp.is_dir() and not _is_link_or_junction(cp):
            res_c = str(cp.resolve(strict=False))
            if res_c not in exported_dirs:
                sources.append((f"config_{idx}", cp))
                exported_dirs.add(res_c)

    # Export every fallback state directory and legacy directory scheduled for deletion before Step 6 wipes them.
    for prefix, group in (("fallback_state", "state_dirs"), ("legacy", "legacy_dirs")):
        for idx, d_str in enumerate(locs.get(group) or []):
            dp = Path(d_str)
            if not os.path.lexists(dp):
                continue
            if _is_link_or_junction(dp):
                sources.append((f"{prefix}_{idx}", dp))
                continue
            if dp.is_dir():
                res_d = str(dp.resolve(strict=False))
                if res_d not in exported_dirs:
                    sources.append((f"{prefix}_{idx}", dp))
                    exported_dirs.add(res_d)

    # Also archive verified config files outside config_dirs (e.g. repo-local atlas.toml), skipping .env.
    for extra in locs.get("extra_files") or []:
        ep = Path(extra)
        if ep.name == ".env" or ep.name.endswith(".env"):
            continue
        if os.path.lexists(ep):
            parent_hash = hashlib.sha256(str(ep.parent).encode("utf-8")).hexdigest()[:8]
            sources.append((f"config_extra/{parent_hash}/{ep.name}", ep))

    ws_p = Path(plan["workspace"])
    allowed_roots = [Path(r).resolve(strict=False) for r in (plan.get("allowed_roots") or [])]
    if ws_p.is_dir():
        for name in _WORKSPACE_CONTROL_ITEMS:
            cand = ws_p / name
            if os.path.lexists(cand):
                sources.append((f"workspace/{name}", cand))
        for created in plan.get("workspace_files", {}).get("atlas_created", []):
            cp = Path(created)
            if os.path.lexists(cp):
                try:
                    rel = cp.relative_to(ws_p)
                    arc = f"workspace/{rel.as_posix()}"
                except ValueError:
                    # Include allowed-root identity + relative path so same basenames in different roots never collide.
                    matched_root = next((r for r in allowed_roots if r in cp.parents), None)
                    if matched_root is not None:
                        root_tag = hashlib.sha256(str(matched_root).encode("utf-8")).hexdigest()[:8]
                        arc = f"external/{root_tag}/{cp.relative_to(matched_root).as_posix()}"
                    else:
                        parent_tag = hashlib.sha256(str(cp.parent).encode("utf-8")).hexdigest()[:8]
                        arc = f"external/{parent_tag}/{cp.name}"
                sources.append((arc, cp))

    for idx, lws in enumerate(locs.get("legacy_workspaces") or []):
        lwp = Path(lws)
        if lwp.is_dir() and not _is_link_or_junction(lwp):
            for name in _WORKSPACE_CONTROL_ITEMS:
                cand = lwp / name
                if os.path.lexists(cand):
                    sources.append((f"legacy_workspace_{idx}/{name}", cand))

    staging = plan.get("managed", {}).get("staging_dir")
    if staging and Path(staging).is_dir():
        sources.append(("staged", Path(staging)))

    manifest_entries: list[dict[str, Any]] = []
    archived_members: dict[str, bytes] = {}
    errors: list[str] = []
    omitted_binaries: list[str] = []

    def _add_path(arc_prefix: str, path: Path) -> None:
        if _is_link_or_junction(path):
            target = ""
            try:
                target = os.readlink(path)
            except OSError:
                target = "<junction>"
            manifest_entries.append({
                "arcname": arc_prefix,
                "kind": "symlink",
                "target": target,
                "size": 0,
                "sha256": "",
            })
            return
        resolved = str(path.resolve(strict=False)).rstrip(os.sep)
        raw_abs = os.path.abspath(str(path)).rstrip(os.sep)
        for b_ex in browser_excluded:
            if (
                resolved == b_ex
                or resolved.startswith(b_ex + os.sep)
                or raw_abs == b_ex
                or raw_abs.startswith(b_ex + os.sep)
            ):
                return
        if path.name == ".env" or path.name.endswith(".env") or path.name.endswith(".lock"):
            return
        if path.is_dir():
            try:
                children = sorted(path.iterdir(), key=lambda x: x.name)
            except OSError as exc:
                errors.append(f"could not read directory {path}: {exc}")
                return
            for entry in children:
                _add_path(f"{arc_prefix}/{entry.name}", entry)
            return
        if not path.is_file():
            return
        try:
            st = os.lstat(path)
        except OSError as exc:
            errors.append(f"could not stat {path}: {exc}")
            return
        if st.st_nlink > 1:
            manifest_entries.append({
                "arcname": arc_prefix,
                "kind": "hardlink",
                "nlink": st.st_nlink,
                "size": st.st_size,
                "sha256": "",
            })
            return
        if path.suffix in (".db-wal", ".db-shm", ".sqlite-wal", ".sqlite-shm"):
            return
        if path.suffix in (".db", ".sqlite", ".sqlite3"):
            try:
                data = _dump_sqlite_scrubbed(path, scrub_pii=scrub_pii)
                arcname = f"{arc_prefix}.scrubbed.json"
            except sqlite3.Error as exc:
                errors.append(f"could not dump SQLite database {path.name}: {exc}")
                return
        else:
            try:
                raw = path.read_bytes()
            except OSError as exc:
                errors.append(f"could not read file {path}: {exc}")
                return
            decoded = _decode_supported_text(raw)
            if decoded is None:
                # Never copy unscreened binary bytes into a scrubbed archive, AND record the source
                # path so Step 6 preserves unbacked-up Atlas deliverables instead of deleting them!
                omitted_binaries.append(str(path.resolve(strict=False)))
                manifest_entries.append({
                    "arcname": arc_prefix,
                    "kind": "binary-omitted",
                    "size": len(raw),
                    "sha256": "",
                    "reason": "unscreened binary content omitted from scrubbed export (original preserved)",
                })
                return
            data = _scrub_text(decoded, scrub_pii=scrub_pii).encode("utf-8")
            arcname = arc_prefix

        if arcname in archived_members:
            if archived_members[arcname] != data:
                errors.append(f"archive member collision at {arcname}")
            return
        digest = hashlib.sha256(data).hexdigest()
        archived_members[arcname] = data
        manifest_entries.append({
            "arcname": arcname,
            "kind": "file",
            "size": len(data),
            "sha256": digest,
        })

    for arc_prefix, src in sources:
        _add_path(arc_prefix, src)

    if errors:
        detail = "Export aborted due to unreadable source(s): " + "; ".join(errors)
        _log_offboard_error(plan, detail)
        plan["stages"]["export"] = {"status": "failed", "detail": detail, "at": time.time()}
        save_frozen_plan(plan_path, plan)
        return OffboardHookResult(ok=False, detail=detail, items=tuple(errors))

    manifest_bytes = (
        json.dumps({"target_id": target_id, "entries": manifest_entries}, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()

    fd, tmp_name = tempfile.mkstemp(prefix=f".export-{target_id}.", suffix=".writing", dir=export_dir)
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        with tarfile.open(tmp_path, "w:gz") as tf:
            m_info = tarfile.TarInfo(name="manifest.json")
            m_info.size = len(manifest_bytes)
            tf.addfile(m_info, io.BytesIO(manifest_bytes))
            for arcname, data in sorted(archived_members.items()):
                info = tarfile.TarInfo(name=arcname)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))

        with tarfile.open(tmp_path, "r:gz") as tf:
            mf = tf.extractfile("manifest.json")
            if mf is None:
                raise OSError("manifest.json missing from newly written archive")
            loaded = json.loads(mf.read().decode("utf-8"))
            for entry in loaded.get("entries", []):
                if entry.get("kind") != "file":
                    continue
                ef = tf.extractfile(entry["arcname"])
                if ef is None:
                    raise OSError(f"missing archived member {entry['arcname']}")
                got_sha = hashlib.sha256(ef.read()).hexdigest()
                if got_sha != entry["sha256"]:
                    raise OSError(f"checksum mismatch verifying {entry['arcname']}")

        if os.name != "nt":
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
        os.replace(tmp_path, final_archive)
    except BaseException as exc:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        detail = f"Export failed: {exc}"
        _log_offboard_error(plan, detail)
        plan["stages"]["export"] = {"status": "failed", "detail": detail, "at": time.time()}
        save_frozen_plan(plan_path, plan)
        return OffboardHookResult(ok=False, detail=detail)

    archive_sha = _sha256_file(final_archive)
    plan["omitted_binary_files"] = sorted(set(omitted_binaries))
    plan["archive"] = {
        "path": str(final_archive),
        "sha256": archive_sha,
        "manifest_sha256": manifest_sha,
        "file_count": len(archived_members),
    }
    plan["stages"]["export"] = {"status": "done", "at": time.time()}
    save_frozen_plan(plan_path, plan)

    if staging and os.path.lexists(staging):
        _safe_unlink_or_rmdir(Path(staging))

    return OffboardHookResult(ok=True, detail=f"exported {len(archived_members)} files")


# --- Step 6: Wipe (re-verify archive checksum first!) -----------------------------------------

def _unlink_link_or_junction(path: Path) -> None:
    """Remove a symlink or Windows junction itself without touching its target."""
    if os.path.islink(path):
        os.unlink(path)
    else:
        # Windows NTFS junctions are removed with os.rmdir without descending.
        os.rmdir(path)


def _maybe_secure_delete_sqlite(path: Path) -> None:
    """Secure-delete SQLite only when unshared (`st_nlink == 1`) so hard-linked external DBs aren't rewritten."""
    if path.suffix not in (".db", ".sqlite", ".sqlite3"):
        return
    try:
        if os.lstat(path).st_nlink > 1:
            return
    except OSError:
        return
    _secure_delete_sqlite(path)


def _safe_unlink_or_rmdir(path: Path) -> bool:
    """Remove a file, symlink/junction, or directory without ever following a link/junction."""
    if not os.path.lexists(path):
        return False
    if _is_link_or_junction(path):
        _unlink_link_or_junction(path)
        return True
    if path.is_dir():
        _safe_remove_tree(path)
        return True
    _maybe_secure_delete_sqlite(path)
    os.unlink(path)
    return True


def _safe_remove_tree(root: Path) -> None:
    """Recursively delete ``root`` without following symlinks or junctions."""
    if not os.path.lexists(root):
        return
    if _is_link_or_junction(root):
        _unlink_link_or_junction(root)
        return
    if not root.is_dir():
        _maybe_secure_delete_sqlite(root)
        os.unlink(root)
        return
    for entry in list(root.iterdir()):
        _safe_remove_tree(entry)
    os.rmdir(root)


def _safe_remove_tree_preserving(root: Path, preserve: set[str]) -> bool:
    """Recursively delete ``root`` without following links, preserving any files in ``preserve`` and their ancestors."""
    if not os.path.lexists(root):
        return False
    if _is_link_or_junction(root):
        _unlink_link_or_junction(root)
        return True
    if not root.is_dir():
        if str(root) in preserve or str(root.resolve(strict=False)) in preserve:
            return False
        _maybe_secure_delete_sqlite(root)
        os.unlink(root)
        return True
    removed_any = False
    for entry in list(root.iterdir()):
        if _safe_remove_tree_preserving(entry, preserve):
            removed_any = True
    try:
        if not any(root.iterdir()):
            os.rmdir(root)
            removed_any = True
    except OSError:
        pass
    return removed_any


def _clear_uf_append(path: Path) -> None:
    """Clear macOS UF_APPEND flag on tripwire files before owner deletion."""
    if hasattr(os, "chflags") and os.path.lexists(path):
        try:
            st = os.lstat(path)
            flags = getattr(st, "st_flags", 0)
            uf_append = 0x00000004
            if flags & uf_append:
                os.chflags(path, flags & ~uf_append)
        except OSError:
            pass


def wipe_targets(
    settings,
    plan: dict[str, Any],
    plan_path: Path,
    *,
    hooks: OffboardHooks,
    tombstones_path: Path | None = None,
    registry_path: Path | None = None,
) -> OffboardHookResult:
    """Step 6: Re-verify archive checksum, move audit logs, wipe only plan-listed targets."""
    if plan["stages"]["wipe"].get("status") == "done":
        return OffboardHookResult(ok=True, detail="already wiped")

    # 1. Re-verify archive checksum BEFORE deleting anything!
    arch = plan.get("archive") or {}
    arch_path_str = arch.get("path", "")
    expected_sha = arch.get("sha256", "")
    if not arch_path_str or not expected_sha or not Path(arch_path_str).is_file():
        detail = "Export archive is missing; refusing to wipe."
        _log_offboard_error(plan, detail)
        plan["stages"]["wipe"] = {"status": "failed", "detail": detail, "at": time.time()}
        save_frozen_plan(plan_path, plan)
        return OffboardHookResult(ok=False, detail=detail)
    actual_sha = _sha256_file(Path(arch_path_str))
    if actual_sha != expected_sha:
        detail = f"Export archive checksum mismatch (expected {expected_sha}, got {actual_sha}); refusing to wipe."
        _log_offboard_error(plan, detail)
        plan["stages"]["wipe"] = {"status": "failed", "detail": detail, "at": time.time()}
        save_frozen_plan(plan_path, plan)
        return OffboardHookResult(ok=False, detail=detail)

    # 1b. Verify audit chain BEFORE wiping anything (respecting no-follow on state_dir and audit files!).
    from .. import audit as audit_mod
    state_p = Path(plan["state_dir"])
    state_is_real_dir = state_p.is_dir() and not _is_link_or_junction(state_p)
    if state_is_real_dir and (
        ((state_p / "audit.jsonl").is_file() and not _is_link_or_junction(state_p / "audit.jsonl"))
        or ((state_p / "audit.jsonl.1").is_file() and not _is_link_or_junction(state_p / "audit.jsonl.1"))
    ):
        ok_chain, chain_detail, *_ = audit_mod.verify_chain(state_p)
        if not ok_chain:
            detail = f"Audit log failed chain verification before wipe: {chain_detail}"
            _log_offboard_error(plan, detail)
            plan["stages"]["wipe"] = {"status": "failed", "detail": detail, "at": time.time()}
            save_frozen_plan(plan_path, plan)
            return OffboardHookResult(ok=False, detail=detail)

    # 1c. Validate tombstones ledger before starting destructive deletions if managed employee.
    emp_id = plan.get("employee_id") or plan.get("target_id", "")
    if tombstones_path is not None and emp_id:
        ok_tomb, _tomb_found, tomb_detail = check_id_offboarded(tombstones_path, emp_id)
        if not ok_tomb:
            detail = f"Tombstones ledger invalid before wipe: {tomb_detail}"
            _log_offboard_error(plan, detail)
            plan["stages"]["wipe"] = {"status": "failed", "detail": detail, "at": time.time()}
            save_frozen_plan(plan_path, plan)
            return OffboardHookResult(ok=False, detail=detail)

    # Persist `wipe: started` checkpoint BEFORE the very first destructive operation so any retry after
    # an interruption requires the original verified export archive and never rebuilds a partial export!
    plan["stages"]["wipe"] = {"status": "started", "at": time.time()}
    save_frozen_plan(plan_path, plan)

    rec_dir = Path(plan["records_dir"])
    rec_dir.mkdir(parents=True, exist_ok=True)
    deleted_count = 0

    # 2. Move both audit logs to records_dir and record their full SHA-256 checksums (idempotent, no-follow).
    audit_checksums = dict(plan.get("audit_checksums") or {})
    if state_is_real_dir:
        for fname in ("audit.jsonl", "audit.jsonl.1"):
            src = state_p / fname
            dst = rec_dir / fname
            if src.is_file() and not _is_link_or_junction(src):
                shutil.copy2(src, dst)
                if os.name != "nt":
                    try:
                        os.chmod(dst, 0o600)
                    except OSError:
                        pass
                audit_checksums[fname] = _sha256_file(dst)
                src.unlink()
            elif dst.is_file() and fname not in audit_checksums:
                audit_checksums[fname] = _sha256_file(dst)
    plan["audit_checksums"] = audit_checksums

    # 3. Managed employee broker mirror cleanup.
    m_res = hooks.broker_hook.remove_mirrors(emp_id, plan)
    if not m_res.ok:
        _log_offboard_error(plan, f"Step 6 broker remove_mirrors failed: {m_res.detail}")
        plan["stages"]["wipe"] = {"status": "failed", "detail": m_res.detail, "at": time.time()}
        save_frozen_plan(plan_path, plan)
        return m_res

    tripwire = plan.get("managed", {}).get("tripwire_file")
    if tripwire:
        _clear_uf_append(Path(tripwire))

    # 4. Delete single-install keyring entries strictly (fail closed if keyring delete fails!).
    if plan.get("mode") == "single-install":
        from ..secrets import delete_secret_strict
        key_delete_errors: list[str] = []
        for key_name in plan.get("key_names") or []:
            ok, err = delete_secret_strict(key_name)
            if not ok:
                key_delete_errors.append(f"{key_name}: {err}")
        if key_delete_errors:
            detail = "Could not delete keyring entries: " + "; ".join(key_delete_errors)
            _log_offboard_error(plan, detail)
            plan["stages"]["wipe"] = {"status": "failed", "detail": detail, "at": time.time()}
            save_frozen_plan(plan_path, plan)
            return OffboardHookResult(ok=False, detail=detail, items=tuple(key_delete_errors))

    # 5. Delete browser_dir.
    browser_p = Path(plan["browser_dir"])
    if _safe_unlink_or_rmdir(browser_p):
        deleted_count += 1

    # 6. Remove Atlas-owned workspace control files/folders (and any legacy workspace control items),
    # preserving user files and any binary deliverables omitted from scrubbed export!
    ws_p = Path(plan["workspace"])
    omitted_binaries = set(plan.get("omitted_binary_files") or [])
    locs = plan.get("locations") or {}
    ws_bases = [ws_p] + [Path(lws) for lws in (locs.get("legacy_workspaces") or []) if not _is_link_or_junction(Path(lws))]
    for base_ws in ws_bases:
        for ctrl in _WORKSPACE_CONTROL_ITEMS:
            target = base_ws / ctrl
            if omitted_binaries:
                if _safe_remove_tree_preserving(target, omitted_binaries):
                    deleted_count += 1
            elif _safe_unlink_or_rmdir(target):
                deleted_count += 1

    # 7. Remove individually verified Atlas-created files (rechecking identity immediately before unlink!).
    ws_files = plan.get("workspace_files") or {}
    identities = ws_files.get("atlas_created_identities") or {}
    skipped_replaced: list[str] = list(plan.get("skipped_replaced_files") or [])

    for created in ws_files.get("atlas_created") or []:
        cp = Path(created)
        if not os.path.lexists(cp):
            continue
        if cp.is_dir() and not _is_link_or_junction(cp):
            # Never recursively nuke a directory here; handle empty-only dir removal below.
            continue
        # Preserve unbacked-up binary deliverables omitted from scrubbed export.
        if created in omitted_binaries or str(cp.resolve(strict=False)) in omitted_binaries:
            continue
        rec_id = identities.get(created)
        if rec_id is not None and not matches_recorded_identity(cp, rec_id):
            if created not in skipped_replaced:
                skipped_replaced.append(created)
            continue
        if _safe_unlink_or_rmdir(cp):
            deleted_count += 1
    plan["skipped_replaced_files"] = skipped_replaced

    # 8. Remove Atlas-created directories ONLY if empty (deepest first), preserving any user files inside!
    created_dirs = sorted(ws_files.get("atlas_created_dirs") or [], key=lambda s: len(Path(s).parts), reverse=True)
    for d_str in created_dirs:
        dp = Path(d_str)
        if dp.is_dir() and not _is_link_or_junction(dp):
            try:
                os.rmdir(dp)
                deleted_count += 1
            except OSError:
                # Non-empty (contains user files): keep intact!
                pass

    # 9. Remove state_dir and ALL frozen config/state/legacy directories and verified Atlas extra files.
    if _safe_unlink_or_rmdir(state_p):
        deleted_count += 1

    locs = plan.get("locations") or {}
    for group in ("config_dirs", "state_dirs", "legacy_dirs"):
        for d_str in locs.get(group) or []:
            if _safe_unlink_or_rmdir(Path(d_str)):
                deleted_count += 1

    for extra in locs.get("extra_files") or []:
        ep = Path(extra)
        if _safe_unlink_or_rmdir(ep):
            deleted_count += 1

    # Strip only Atlas's own key entries from shared repo-local .env files (preserving unrelated project keys).
    for shared_env in locs.get("shared_env_files") or []:
        if _strip_atlas_keys_from_shared_env(Path(shared_env), plan.get("key_names") or []):
            deleted_count += 1

    for mkey in ("owner_dirs", "owner_files"):
        for item in plan.get("managed", {}).get(mkey) or []:
            if _safe_unlink_or_rmdir(Path(item)):
                deleted_count += 1

    # Delete ONLY target-scoped temp paths recorded in the frozen plan (never blindly wipe shared /tmp!).
    for tpath in plan.get("temp_paths") or []:
        if _safe_unlink_or_rmdir(Path(tpath)):
            deleted_count += 1

    if tombstones_path is not None and emp_id:
        ok_tomb, tomb_found, tomb_detail = check_id_offboarded(tombstones_path, emp_id)
        if not ok_tomb:
            detail = f"Tombstones ledger unreadable or corrupt during wipe: {tomb_detail}"
            _log_offboard_error(plan, detail)
            plan["stages"]["wipe"] = {"status": "failed", "detail": detail, "at": time.time()}
            save_frozen_plan(plan_path, plan)
            return OffboardHookResult(ok=False, detail=detail)
        if not tomb_found:
            record_offboarded_id(
                tombstones_path,
                employee_id=emp_id,
                employee=plan.get("employee", ""),
                records_dir=plan["records_dir"],
            )

    if registry_path is not None and Path(registry_path).is_file() and emp_id:
        try:
            reg = json.loads(Path(registry_path).read_text(encoding="utf-8"))
            if isinstance(reg, dict) and isinstance(reg.get("employees"), dict):
                to_drop = [k for k, v in reg["employees"].items() if isinstance(v, dict) and v.get("employee_id") == emp_id]
                for k in to_drop:
                    reg["employees"].pop(k, None)
                from .offboard_plan import _atomic_write_json
                _atomic_write_json(Path(registry_path), reg)
        except (OSError, ValueError):
            pass

    plan["deleted_count"] = deleted_count
    plan["stages"]["wipe"] = {"status": "done", "at": time.time(), "deleted_count": deleted_count}
    save_frozen_plan(plan_path, plan)
    return OffboardHookResult(ok=True, detail=f"wiped {deleted_count} targets")


# --- Step 7: Prove nothing is left ------------------------------------------------------------

def verify_nothing_left(
    settings,
    plan: dict[str, Any],
    plan_path: Path,
    *,
    hooks: OffboardHooks,
    pin_path: Path | None = None,
    probe_fn: Callable[[Path], VolumeProbeInfo] | None = None,
    require_external_check: bool = False,
    port_checker: Callable[[str, int], bool] | None = None,
    process_finder: Callable[[dict[str, Any]], list[int]] | None = None,
    shell_rc_files: list[Path] | None = None,
    tombstones_path: Path | None = None,
    registry_path: Path | None = None,
    temp_root: Path | None = None,
    startup_entries: list[dict[str, Any]] | None = None,
    scheduler_reader: Callable[[], dict[str, str]] | None = None,
    startup_home: Path | None = None,
    startup_platform: str | None = None,
) -> OffboardHookResult:
    """Step 7: Driven strictly by the frozen plan; fails and names every leftover found."""
    leftovers: list[str] = []

    # 1. Records volume prerequisite still holds (preserve frozen records_volume_pin across config wipe!)
    effective_pin = (
        pin_path
        or (Path(plan["records_volume_pin"]) if plan.get("records_volume_pin") else None)
        or (Path(settings.lifecycle.records_volume_pin) if settings.lifecycle.records_volume_pin else None)
    )
    try:
        check_records_volume(
            Path(plan["records_root"]),
            pin_path=effective_pin,
            require_external_check=require_external_check,
            probe_fn=probe_fn,
        )
    except Exception as exc:  # noqa: BLE001
        leftovers.append(f"records volume check failed: {exc}")

    # 2. Verify retained audit hash chain, anchor (first + last hash), AND per-file checksums before certifying!
    rec_dir = Path(plan["records_dir"])
    anchor = plan.get("audit_anchor") or {}
    audit_checksums = plan.get("audit_checksums") or {}
    for fname, expected_sha in audit_checksums.items():
        fp = rec_dir / fname
        if not fp.is_file():
            leftovers.append(f"retained audit file missing: {fname}")
        else:
            actual_sha = _sha256_file(fp)
            if actual_sha != expected_sha:
                leftovers.append(f"retained audit file {fname} checksum mismatch (expected {expected_sha}, got {actual_sha})")

    if anchor.get("count", 0) > 0 or (rec_dir / "audit.jsonl").is_file() or (rec_dir / "audit.jsonl.1").is_file():
        from .. import audit as audit_mod
        ok_chain, chain_detail, chain_count, first_h, last_h = audit_mod.verify_chain(rec_dir)
        if not ok_chain:
            leftovers.append(f"retained audit log chain failed verification: {chain_detail}")
        elif anchor.get("first_hash") and first_h != anchor.get("first_hash"):
            leftovers.append(
                f"retained audit log anchor mismatch (expected {anchor.get('first_hash')}, got {first_h})"
            )
        elif anchor.get("last_hash") and last_h != anchor.get("last_hash"):
            leftovers.append(
                f"retained audit log tail mismatch (expected {anchor.get('last_hash')}, got {last_h})"
            )
        elif anchor.get("count", 0) > 0 and chain_count < anchor.get("count", 0):
            leftovers.append(
                f"retained audit log truncated (expected at least {anchor.get('count')} entries, got {chain_count})"
            )

    # 3. Files: state_dir, browser_dir, ALL frozen config/state/legacy/extra locations, Atlas-created files
    for label, p_str in (
        ("state folder", plan.get("state_dir")),
        ("browser folder", plan.get("browser_dir")),
    ):
        if p_str and os.path.lexists(p_str):
            leftovers.append(f"{label} still exists: {p_str}")

    skipped_replaced = set(plan.get("skipped_replaced_files") or [])
    omitted_binaries = set(plan.get("omitted_binary_files") or [])
    for created in plan.get("workspace_files", {}).get("atlas_created", []):
        if created in skipped_replaced or created in omitted_binaries:
            continue
        if os.path.lexists(created):
            leftovers.append(f"Atlas-created file still exists: {created}")

    locs = plan.get("locations") or {}
    for label, group in (
        ("config folder", "config_dirs"),
        ("state folder", "state_dirs"),
        ("legacy Atlas folder", "legacy_dirs"),
        ("Atlas config file", "extra_files"),
    ):
        for item in locs.get(group) or []:
            if os.path.lexists(item):
                leftovers.append(f"{label} still exists: {item}")

    for mkey in ("owner_dirs", "owner_files"):
        for item in plan.get("managed", {}).get(mkey) or []:
            if os.path.lexists(item):
                leftovers.append(f"managed employee path still exists: {item}")

    for lws in locs.get("legacy_workspaces") or []:
        lwp = Path(lws)
        if not lwp.is_dir() or _is_link_or_junction(lwp):
            continue
        for ctrl in _WORKSPACE_CONTROL_ITEMS:
            cand = lwp / ctrl
            if not os.path.lexists(cand):
                continue
            if omitted_binaries and (str(cand) in omitted_binaries or any(str(p) in omitted_binaries or str(p.resolve(strict=False)) in omitted_binaries for p in (cand.rglob("*") if cand.is_dir() else []))):
                continue
            leftovers.append(f"legacy workspace control entry still exists: {cand}")

    usage_dir = plan.get("managed", {}).get("usage_dir")
    if usage_dir and os.path.lexists(usage_dir):
        leftovers.append(f"control/usage/ reappeared after wipe: {usage_dir}")

    staging_dir = plan.get("managed", {}).get("staging_dir")
    if staging_dir and os.path.lexists(staging_dir):
        leftovers.append(f"managed staging directory still exists: {staging_dir}")

    # 4. Keys & shell startup files (single-install; fail closed on keyring errors!)
    if plan.get("mode") == "single-install":
        from ..secrets import probe_keyring_secret
        kept = set(plan.get("kept_keys") or [])
        key_results = plan.get("key_results") or {}
        for key_name in plan.get("key_names") or []:
            ok_kr, kr_val, kr_err = probe_keyring_secret(key_name)
            if not ok_kr:
                leftovers.append(f"could not verify keyring removal for {key_name}: {kr_err}")
            elif kr_val:
                leftovers.append(f"keychain item still exists: {key_name}")
            if key_name not in kept:
                kr = key_results.get(key_name) or {}
                if kr.get("status") not in ("absent", "revoked") or (
                    kr.get("status") == "revoked" and kr.get("http_status") != 401
                ):
                    leftovers.append(f"key lacks verified HTTP 401 revocation: {key_name}")

        # Verify no Atlas key remains in shared repo-local .env files
        for shared_env in locs.get("shared_env_files") or []:
            sep = Path(shared_env)
            if not sep.is_file():
                continue
            for key_name in plan.get("key_names") or []:
                if _read_dotenv_values([sep], key_name):
                    leftovers.append(f"Atlas key {key_name} still present in shared .env file {sep}")

        if shell_rc_files is not None:
            rc_list = shell_rc_files
        else:
            home = Path.home()
            rc_list = [home / n for n in (".zshrc", ".zprofile", ".bashrc", ".profile")]
        for rc in rc_list:
            if not rc.is_file():
                continue
            try:
                content = rc.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for key_name in plan.get("key_names") or []:
                if key_name in kept:
                    continue
                if re.search(rf"^\s*(?:export\s+)?{re.escape(key_name)}\s*=", content, re.MULTILINE):
                    leftovers.append(f"key {key_name} still defined in shell startup file {rc}")

    # 5. Processes, cockpit port, and services
    finder = process_finder or _default_find_atlas_processes
    running_pids = finder(plan)
    if running_pids:
        leftovers.append(f"Atlas processes still running: {running_pids}")

    if plan.get("mode") == "single-install":
        check_port = port_checker or _default_port_open
        host = plan.get("cockpit_host", "127.0.0.1")
        port = int(plan.get("cockpit_port", 8765))
        if check_port(host, port):
            leftovers.append(f"cockpit port still open: {host}:{port}")

    svc_res = hooks.service_hook.verify_removed(plan)
    if not svc_res.ok:
        leftovers.append(f"service still present: {svc_res.detail}")
        leftovers.extend(svc_res.items)

    # 6. Employee OS account, groups, registry & tombstones
    acct_res = hooks.account_hook.verify_removed(plan)
    if not acct_res.ok:
        leftovers.append(f"employee OS account/group still present: {acct_res.detail}")
        leftovers.extend(acct_res.items)

    emp_id = plan.get("employee_id")
    if plan.get("mode") == "managed-employee" and emp_id:
        if tombstones_path is not None:
            ok_tomb, tomb_found, tomb_detail = check_id_offboarded(tombstones_path, emp_id)
            if not ok_tomb:
                leftovers.append(f"offboarded-ids.jsonl could not be validated: {tomb_detail}")
            elif not tomb_found:
                leftovers.append(f"employee_id {emp_id} not recorded in offboarded-ids.jsonl")
        if registry_path is not None and Path(registry_path).is_file():
            try:
                reg = json.loads(Path(registry_path).read_text(encoding="utf-8"))
                for entry in (reg.get("employees") or {}).values():
                    if isinstance(entry, dict) and entry.get("employee_id") == emp_id:
                        leftovers.append(f"employee_id {emp_id} still present in registry.json")
            except (OSError, ValueError):
                leftovers.append("registry.json unreadable during verification")

    # 7. Recorded startup entries (files grouped by path so pre-Atlas baseline passes after multiple edits, plus schedulers)
    from .startup_record import _file_fingerprint

    reader = scheduler_reader or default_scheduler_reader
    sched_snap: dict[str, str] | None = None
    file_history: dict[str, list[dict[str, Any]]] = {}
    for row in (startup_entries if startup_entries is not None else plan.get("recorded_startup_entries") or []):
        sp = row.get("path", "")
        if not sp:
            continue
        if sp.startswith("scheduler:"):
            if sched_snap is None:
                try:
                    sched_snap = reader() or {}
                except Exception as exc:  # noqa: BLE001
                    leftovers.append(f"could not query scheduler entries: {exc}")
                    sched_snap = {}
            sname = sp.split(":", 1)[1]
            body = sched_snap.get(sname, "")
            if body.strip():
                cur_fp = "sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest()
                if cur_fp == row.get("fingerprint") or "atlas" in body.lower():
                    leftovers.append(f"recorded scheduler startup entry still present: {sp}")
        else:
            file_history.setdefault(sp, []).append(row)

    restored_startup_paths: set[str] = set()
    for sp, rows in file_history.items():
        if not os.path.lexists(sp):
            continue
        # Compare against the pre-Atlas baseline (earliest recorded transition for this path):
        # if the file existed before Atlas touched it and has been restored to that baseline, accept it.
        first_row = rows[0]
        before_fp = first_row.get("before_fingerprint")
        if first_row.get("kind") == "modified" and before_fp and _file_fingerprint(Path(sp)) == before_fp:
            restored_startup_paths.add(sp)
            continue
        leftovers.append(f"recorded startup entry still exists: {sp}")

    # 7b. Always scan live scheduler entries (crontab/atq) AND live startup locations for pre-existing Atlas references.
    if sched_snap is None:
        try:
            sched_snap = reader() or {}
        except Exception as exc:  # noqa: BLE001
            leftovers.append(f"could not query scheduler entries: {exc}")
            sched_snap = {}
    for err_key in ("crontab_error", "atq_error"):
        if sched_snap.get(err_key):
            leftovers.append(f"scheduler verification error ({err_key}): {sched_snap[err_key]}")
    needles = [
        str(plan.get("state_dir", "")),
        str(plan.get("browser_dir", "")),
        str(plan.get("browser_dir_resolved", "")),
        "atlas.cli",
        "atlas.service",
        "dev.atlas.agent",
    ]
    if plan.get("employee"):
        needles.append(f"dev.atlas.emp.{plan['employee']}")
        needles.append(f"_atlas_{plan['employee']}")
    atlas_cmd_re = re.compile(r"(?:^|[\s/\\>\"'])atlas(?:\.exe)?(?:$|[\s<\"'])", re.IGNORECASE | re.MULTILINE)
    for sname in ("crontab", "atq"):
        body = sched_snap.get(sname, "")
        if not isinstance(body, str) or not body.strip():
            continue
        low = body.lower()
        matched_label = ""
        for needle in needles:
            if needle and needle.lower() in low:
                matched_label = needle.strip()
                break
        if not matched_label and atlas_cmd_re.search(body):
            matched_label = "atlas"
        if matched_label:
            msg = f"existing scheduler entry ({sname}) still references Atlas ({matched_label})"
            if msg not in leftovers:
                leftovers.append(msg)

    # Scan live startup directories (LaunchAgents, systemd/autostart, .git/hooks) for Atlas references.
    live_startup_dirs, _live_files = startup_locations(settings, home=startup_home, platform_name=startup_platform)
    for root_str in [plan.get("workspace", ""), *(plan.get("allowed_roots") or [])]:
        if root_str:
            hdir = Path(root_str) / ".git" / "hooks"
            if hdir.is_dir() and hdir not in live_startup_dirs:
                live_startup_dirs.append(hdir)
    for sdir in live_startup_dirs:
        if not sdir.is_dir() or _is_link_or_junction(sdir):
            continue
        try:
            entries = sorted(sdir.iterdir(), key=lambda x: x.name)
        except OSError:
            continue
        for entry in entries:
            if entry.name.endswith(".sample") or str(entry) in restored_startup_paths:
                continue
            if entry.is_dir() and not _is_link_or_junction(entry):
                continue
            text = ""
            try:
                if os.path.islink(entry):
                    text = os.readlink(entry)
                elif entry.is_file():
                    text = entry.read_bytes()[:262144].decode("utf-8", errors="replace")
            except OSError:
                continue
            if not text:
                continue
            low = text.lower()
            if any(n and n.lower() in low for n in needles) or atlas_cmd_re.search(text):
                msg = f"live startup entry still references Atlas: {entry}"
                if msg not in leftovers:
                    leftovers.append(msg)

    # 8. Target-scoped Atlas temp folders (frozen temp_paths + target-owned entries under temp_root)
    seen_tmp: set[str] = set()
    for tpath in plan.get("temp_paths") or []:
        if os.path.lexists(tpath):
            leftovers.append(f"temporary Atlas folder still exists: {tpath}")
            seen_tmp.add(tpath)
    troot = temp_root if temp_root is not None else (
        Path(plan["managed"]["temp_dir"]) if (plan.get("managed") or {}).get("temp_dir") else Path(tempfile.gettempdir())
    )
    for found_tmp in discover_target_temp_paths(
        managed=plan.get("mode") == "managed-employee",
        employee=plan.get("employee", ""),
        temp_root=troot,
        prefixes=_TEMP_PREFIXES,
    ):
        if found_tmp not in seen_tmp:
            leftovers.append(f"temporary Atlas folder still exists: {found_tmp}")
            seen_tmp.add(found_tmp)

    if leftovers:
        detail = "Leftovers remain: " + "; ".join(leftovers)
        _log_offboard_error(plan, detail)
        plan["stages"]["verify_nothing_left"] = {"status": "failed", "leftovers": leftovers, "at": time.time()}
        save_frozen_plan(plan_path, plan)
        return OffboardHookResult(ok=False, detail=detail, items=tuple(leftovers))

    plan["stages"]["verify_nothing_left"] = {"status": "done", "at": time.time(), "leftovers": []}
    save_frozen_plan(plan_path, plan)
    return OffboardHookResult(ok=True, detail="nothing left")


# --- Step 8: Certificate (plain English + JSON + signing_hook) --------------------------------

def write_certificate(
    settings,
    plan: dict[str, Any],
    plan_path: Path,
    *,
    hooks: OffboardHooks,
    attested_by: str = "",
    reason: str = "offboarding",
) -> OffboardHookResult:
    """Step 8: Write plain-English and JSON certificates, invoke signing_hook, mark complete."""
    if plan["stages"]["verify_nothing_left"].get("status") != "done":
        return OffboardHookResult(ok=False, detail="Cannot issue certificate before Step 7 (verify_nothing_left) passes.")

    rec_dir = Path(plan["records_dir"])
    rec_dir.mkdir(parents=True, exist_ok=True)
    now = time.time()
    emp_id = plan.get("employee_id") or plan.get("target_id", "")

    from .offboard_plan import _atomic_write_json

    snapshot_path = rec_dir / "offboarding-plan-snapshot.json"
    if _is_link_or_junction(snapshot_path):
        return OffboardHookResult(
            ok=False,
            detail=f"Refusing symlink or junction at offboarding plan snapshot path: {snapshot_path}",
        )
    if not snapshot_path.exists():
        plan_snapshot = copy.deepcopy(plan)
        stages = dict(plan_snapshot.get("stages") or {})
        stages["certificate"] = {"status": "pending"}
        plan_snapshot["stages"] = stages
        plan_snapshot["status"] = "in_progress"
        plan_snapshot.pop("completed_at", None)
        _atomic_write_json(snapshot_path, plan_snapshot)

    plan_sha = _sha256_file(snapshot_path)
    archive_sha = str((plan.get("archive") or {}).get("sha256") or "")
    audit_shas = [str(v) for v in (plan.get("audit_checksums") or {}).values() if isinstance(v, str) and v]
    pre_cert_stages = ("stop_everything", "revoke_keys", "accounts", "export", "wipe", "verify_nothing_left")
    checks_passed = all((plan.get("stages") or {}).get(st, {}).get("status") == "done" for st in pre_cert_stages)

    cert: dict[str, Any] = {
        "kind": "offboard",
        "mode": plan.get("mode"),
        "target_id": plan.get("target_id"),
        "employee": plan.get("employee", ""),
        "employee_id": plan.get("employee_id", ""),
        "install_id": plan.get("install_id", ""),
        "completed_at": now,
        "attested_by": attested_by,
        "reason": reason,
        "plan_snapshot_file": snapshot_path.name,
        "plan_sha256": plan_sha,
        "archive_sha256": archive_sha,
        "audit_sha256s": audit_shas,
        "checks_passed": checks_passed,
        "archive": plan.get("archive", {}),
        "audit_anchor": plan.get("audit_anchor", {}),
        "audit_checksums": plan.get("audit_checksums", {}),
        "deleted_count": plan.get("deleted_count", 0),
        "skipped_replaced_files": plan.get("skipped_replaced_files", []),
        "omitted_binary_files": plan.get("omitted_binary_files", []),
        "kept_keys": plan.get("kept_keys", []),
        "key_results": plan.get("key_results", {}),
        "retention_days": plan.get("retention_days", 365),
        "delete_by": plan.get("delete_by", ""),
        "checks": {k: v.get("status") for k, v in (plan.get("stages") or {}).items()},
        "human_checklist": plan.get("human_checklist", []),
        "known_limit": (
            "A program started earlier in the background, detached under another name, "
            "is not recognisable as Atlas's unless recorded in the startup record."
        ),
    }

    sig_res = hooks.signing_hook.sign_offboard_certificate(emp_id, cert)
    if not sig_res.ok:
        _log_offboard_error(plan, f"Step 8 signing_hook failed: {sig_res.detail}")
        plan["stages"]["certificate"] = {"status": "failed", "detail": sig_res.detail, "at": now}
        save_frozen_plan(plan_path, plan)
        return sig_res
    cert["signature"] = sig_res.detail

    cert_json_path = rec_dir / "certificate.json"
    _atomic_write_json(cert_json_path, cert)

    lines = [
        "# Atlas Offboarding Certificate",
        "",
        f"- **Target:** {plan.get('employee') or 'single-install'} (`{plan.get('target_id')}`)",
        f"- **Mode:** {plan.get('mode')}",
        f"- **Completed (UTC):** {datetime.fromtimestamp(now, tz=timezone.utc).isoformat()}",
        f"- **Attested / Signed by:** {attested_by or 'owner'} ({sig_res.detail or 'attested'})",
        f"- **Reason:** {reason}",
        f"- **Archive SHA-256:** `{cert['archive'].get('sha256', '')}`",
        f"- **Audit log SHA-256s:** `{json.dumps(cert['audit_checksums'], sort_keys=True)}`",
        f"- **Deleted targets:** {cert['deleted_count']}",
        f"- **Keys marked kept:** {', '.join(cert['kept_keys']) or 'none'}",
        f"- **Retain records until:** {cert['delete_by']}",
    ]
    if cert["omitted_binary_files"]:
        lines.append(f"- **Preserved binary deliverables omitted from scrubbed export:** {len(cert['omitted_binary_files'])}")
        for ob in cert["omitted_binary_files"]:
            lines.append(f"  - `{ob}`")
    if cert["skipped_replaced_files"]:
        lines.append(f"- **Preserved user-replaced files:** {len(cert['skipped_replaced_files'])}")
        for sr in cert["skipped_replaced_files"]:
            lines.append(f"  - `{sr}`")
    lines.extend([
        "",
        "## Verification checks",
    ])
    for stage, st in cert["checks"].items():
        lines.append(f"- `{stage}`: {st}")
    lines.extend(["", "## Checklist for you"])
    for item in cert["human_checklist"]:
        lines.append(f"- [ ] {item}")
    lines.extend(["", f"**Known limit:** {cert['known_limit']}", ""])

    cert_md_path = rec_dir / "certificate.md"
    fd, tmp = tempfile.mkstemp(prefix=".certificate.", suffix=".writing", dir=rec_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        if os.name != "nt":
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
        os.replace(tmp, cert_md_path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

    plan["stages"]["certificate"] = {"status": "done", "at": now}
    plan["status"] = "complete"
    plan["completed_at"] = now
    save_frozen_plan(plan_path, plan)
    return OffboardHookResult(ok=True, detail=str(cert_json_path))


# --- Record Retention Purge (`atlas records purge`) -------------------------------------------

def purge_expired_records(
    records_root: Path,
    *,
    today: str | None = None,
    dry_run: bool = False,
) -> list[dict[str, Any]]:
    """Delete completed offboarding records whose ``delete_by <= today``, including verified external archives."""
    root = Path(records_root)
    if not root.is_dir():
        return []
    cutoff = today or datetime.now(tz=timezone.utc).date().isoformat()
    purged: list[dict[str, Any]] = []

    candidates = sorted(root.glob(f"*/{OFFBOARDING_FILENAME}")) + sorted(root.glob(f"*/*/{OFFBOARDING_FILENAME}"))
    seen: set[Path] = set()
    for plan_path in candidates:
        rec_dir = plan_path.parent
        if rec_dir in seen:
            continue
        seen.add(rec_dir)
        # Reject symlinks/junctions in ANY component below records_root so we never follow links outside root!
        try:
            rel_parts = rec_dir.relative_to(root).parts
        except ValueError:
            continue
        cur = root
        has_link_ancestor = False
        for part in rel_parts:
            cur = cur / part
            if _is_link_or_junction(cur):
                has_link_ancestor = True
                break
        if has_link_ancestor or _is_link_or_junction(plan_path):
            continue
        try:
            data = json.loads(plan_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict) or data.get("status") != "complete":
            continue
        delete_by = str(data.get("delete_by") or "")
        if not delete_by or delete_by > cutoff:
            continue

        arch = data.get("archive") or {}
        arch_path_str = arch.get("path", "")
        arch_sha = arch.get("sha256", "")
        archive_purged = False
        archive_pending = False

        if arch_path_str:
            ap = Path(arch_path_str)
            inside_rec = False
            try:
                ap.resolve(strict=False).relative_to(rec_dir.resolve(strict=False))
                inside_rec = True
            except ValueError:
                inside_rec = False

            if not inside_rec:
                # External export archive: if its parent volume/folder isn't mounted, or deletion/checksum fails,
                # KEEP the record so a later purge can retry instead of orphaning the expired archive.
                if not ap.parent.exists():
                    archive_pending = True
                elif ap.is_file() and not _is_link_or_junction(ap):
                    try:
                        if arch_sha and _sha256_file(ap) == arch_sha:
                            if not dry_run:
                                ap.unlink()
                            archive_purged = True
                        else:
                            archive_pending = True
                    except OSError:
                        archive_pending = True

        if archive_pending:
            continue

        entry = {
            "purged_at": time.time(),
            "cutoff": cutoff,
            "delete_by": delete_by,
            "target_id": data.get("target_id", rec_dir.name),
            "employee": data.get("employee", ""),
            "records_dir": str(rec_dir),
            "archive_purged": archive_purged,
        }
        if not dry_run:
            _safe_remove_tree(rec_dir)
            ledger = root / PURGE_LEDGER_FILENAME
            with exclusive_lock(root / ".purge-ledger.lock"):
                with ledger.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, sort_keys=True) + "\n")
                if os.name != "nt":
                    try:
                        os.chmod(ledger, 0o600)
                    except OSError:
                        pass
        purged.append(entry)
    return purged
