"""Suspend (lifecycle L1): one switch that stops everything Atlas does, until a person at this computer resumes it.

The record lives in ``state/suspension.json``: whether Atlas is suspended, since when, why, and by whom or which
trigger, plus a short history. It's a protected file (no tool may write it) inside the state folder (which the shell
sandbox hides). Every suspend and resume also goes to the audit log.

Reading is cheap: the record is cached by the file's change time, so the agent can check it before every model call
and every tool call.
"""
from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

FILENAME = "suspension.json"
HISTORY_MAX = 50
REASON_MAX = 500

# Who can resume: a person at this computer, through the signed-in cockpit or the terminal.
RESUME_FROM = ("cockpit", "terminal")


class SuspensionError(ValueError):
    """A plain-English reason a suspend or resume was refused."""


class Suspended(RuntimeError):
    """Raised by work that runs outside the agent (memory upkeep, triage) when Atlas is suspended."""


def ensure_running(settings) -> None:
    if is_suspended(settings):
        raise Suspended(message(settings))


@dataclass
class Suspension:
    suspended: bool = False
    since: float | None = None
    reason: str = ""
    by: str = ""           # "cockpit", "terminal", "telegram", or "trigger"
    trigger: str = ""      # "budget", "blocked", … when a trigger did it
    history: list[dict] = field(default_factory=list)
    count: int = 0         # suspensions so far: a watcher that missed a quick suspend-and-resume still sees it rose

    def public(self) -> dict:
        out = asdict(self)
        out["history"] = self.history[-10:]
        return out


def path(settings) -> Path:
    return Path(settings.state_dir) / FILENAME


_cache: dict[str, tuple[float, Suspension]] = {}
_lock = threading.Lock()
_listeners: list = []


def on_change(callback) -> None:
    """Call `callback(suspension)` in this process whenever Atlas is suspended or resumed here."""
    _listeners.append(callback)


def status(settings, *, missing_means_suspended: bool = False, _check_offboarding: bool = True) -> Suspension:
    p = path(settings)
    key = str(p)
    try:
        st = p.stat()
    except FileNotFoundError:
        with _lock:
            _cache.pop(key, None)
        if missing_means_suspended:
            return Suspension(
                suspended=True,
                since=time.time(),
                reason="The suspension record is missing",
                by="trigger",
                trigger="missing-record",
            )
        if _check_offboarding:
            # Durable offboarding state keeps Atlas suspended even after Step 6 wipes state_dir/suspension.json.
            from .offboard_plan import offboarding_block_reason

            blocked = offboarding_block_reason(settings)
            if blocked is not None:
                return Suspension(
                    suspended=True,
                    since=time.time(),
                    reason=blocked,
                    by="trigger",
                    trigger="offboarding",
                )
        return Suspension()
    # Change time, size and file identity together: a rewrite within one timestamp tick still shows (it's a new
    # file, put in place with a rename).
    mtime = (st.st_mtime_ns, st.st_size, st.st_ino)
    record: Suspension | None = None
    with _lock:
        cached = _cache.get(key)
        if cached and cached[0] == mtime:
            record = cached[1]
    if record is None:
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            record = Suspension(**{k: data[k] for k in Suspension.__dataclass_fields__ if k in data})
        except (OSError, ValueError, TypeError):
            # A damaged record fails safe: suspended, and says so.
            record = Suspension(suspended=True, since=time.time(), reason="The suspension record couldn't be read",
                                by="trigger", trigger="damaged-record")
        with _lock:
            _cache[key] = (mtime, record)
    # Durable offboarding state is authoritative even over a stale `suspended=False` file (cached or fresh).
    if _check_offboarding and not record.suspended:
        from .offboard_plan import offboarding_block_reason

        blocked = offboarding_block_reason(settings)
        if blocked is not None:
            return Suspension(
                suspended=True,
                since=time.time(),
                reason=blocked,
                by="trigger",
                trigger="offboarding",
            )
    return record


def is_suspended(settings) -> bool:
    return status(settings).suspended


def message(settings) -> str:
    """What every refused action says."""
    s = status(settings)
    why = f" ({s.reason})" if s.reason else ""
    return (f"Atlas is suspended{why}. Nothing runs until you resume it in the cockpit or with "
            "atlas resume --reason \"…\" in a terminal.")


def _write(settings, record: Suspension) -> None:
    p = path(settings)
    p.parent.mkdir(parents=True, exist_ok=True)
    import tempfile
    fd, tmp = tempfile.mkstemp(prefix=f".{p.name}.", suffix=".writing", dir=p.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(record), indent=1))
        os.replace(tmp, p)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    with _lock:
        _cache.pop(str(p), None)


def _audit(settings, verdict: str, by: str, trigger: str, why: str) -> None:
    from ..audit import write

    # The person's own words (or the trigger's) go in their own field; the shared `reason` keeps its fixed category.
    write(settings, dict(ts=time.time(), session_id=None, surface=by, tool="atlas_" + verdict, verdict=verdict,
                         reason=f"lifecycle {verdict}", trigger=trigger or None, lifecycle_reason=why,
                         approval=None), {})


def _clean(reason) -> str:
    if not isinstance(reason, str) or not reason.strip():
        raise SuspensionError("Say why, in a few words")
    reason = " ".join(reason.split())
    if len(reason) > REASON_MAX:
        raise SuspensionError(f"The reason is too long (at most {REASON_MAX} characters)")
    return reason


def suspend(settings, reason: str, *, by: str, trigger: str = "") -> Suspension:
    """Suspend Atlas. Suspending while already suspended keeps the first reason."""
    reason = _clean(reason)
    with _lock_file(settings):
        current = status(settings, _check_offboarding=False)
        if current.suspended and path(settings).exists():
            return current
        now = time.time()
        record = Suspension(suspended=True, since=now, reason=reason, by=by, trigger=trigger, count=current.count + 1,
                            history=(current.history + [dict(action="suspend", at=now, by=by, trigger=trigger,
                                                             reason=reason)])[-HISTORY_MAX:])
        # Before the write: this process's watcher, seeing the new record, needn't stop things again (and must not
        # stop work started after a quick suspend and resume).
        folder = str(Path(settings.state_dir).resolve())
        before = _seen.get(folder)
        _seen[folder] = record.count
        try:
            _write(settings, record)
        except BaseException:
            if before is None:
                _seen.pop(folder, None)
            else:
                _seen[folder] = before
            raise
    _audit(settings, "suspended", by, trigger, reason)
    stop_running(settings, record)  # this process at once; other processes through their watchers
    for callback in list(_listeners):
        try:
            callback(record)
        except Exception:  # noqa: BLE001 - one listener failing must not stop the others
            pass
    return record


def resume(
    settings,
    reason: str,
    *,
    by: str,
    employee_id: str | None = None,
    tombstones_path: Path | None = None,
    registry_path: Path | None = None,
) -> Suspension:
    """Resume Atlas: only a person at this computer, with a reason."""
    if by not in RESUME_FROM:
        raise SuspensionError("Atlas can only be resumed at this computer: in the cockpit, or with atlas resume in a terminal")
    if os.environ.get("ATLAS_RUNNING_COMMAND"):
        raise SuspensionError("A command Atlas runs can't resume it; a person resumes Atlas")
    reason = _clean(reason)
    with _lock_file(settings):
        # Re-check offboarding INSIDE the suspension lock so freeze_plan and resume cannot race.
        from .offboard_plan import offboarding_block_reason

        blocked = offboarding_block_reason(
            settings,
            employee_id=employee_id,
            tombstones_path=tombstones_path,
            registry_path=registry_path,
        )
        if blocked is not None:
            raise SuspensionError(blocked)
        current = status(settings)
        if not current.suspended:
            raise SuspensionError("Atlas isn't suspended")
        now = time.time()
        entry = dict(action="resume", at=now, by=by, reason=reason, after=current.trigger or current.by)
        if current.trigger == "budget":
            from .triggers import month_spend
            entry["spend_usd"] = round(month_spend(settings, fresh=True)[0], 6)  # where trigger A re-arms from
        record = Suspension(suspended=False, history=(current.history + [entry])[-HISTORY_MAX:], count=current.count)
        _write(settings, record)
    _audit(settings, "resumed", by, "", reason)
    from .triggers import reset
    reset(settings)  # trigger B counts again from zero
    for callback in list(_listeners):
        try:
            callback(record)
        except Exception:  # noqa: BLE001
            pass
    return record


def _lock_file(settings):
    from .._filelock import exclusive_lock

    Path(settings.state_dir).mkdir(parents=True, exist_ok=True)
    return exclusive_lock(Path(settings.state_dir) / ".suspension.lock")


# --- Stopping what's running (L1 section 3) ----------------------------------------------------------------------
# Agents register while they run. A watcher thread per state folder notices a suspension, whichever process made it
# (`atlas suspend` in a terminal while the cockpit runs), and stops every running agent of that folder: the same
# Stop as the user's, so a running command ends at once and a waiting approval is withdrawn.
import weakref  # noqa: E402

_running: "weakref.WeakSet" = weakref.WeakSet()
_watchers: dict[str, threading.Thread] = {}
_extra: dict[str, list] = {}
_seen: dict[str, int] = {}  # per state folder: the suspension count this process has already acted on
WATCH_INTERVAL = 0.5


def stop_running(settings, record: Suspension | None = None, *, before: float | None = None) -> int:
    """Stop every running agent of this state folder now (only those that started before `before`, when given:
    work started after a quick suspend-and-resume isn't touched). Returns how many were stopped."""
    # Already resumed (`before` given): "is suspended" would be wrong by the time anyone reads it.
    reason = message(settings) if before is None else "Atlas was suspended"
    folder = str(Path(settings.state_dir).resolve())
    stopped = 0
    for agent in list(_running):
        try:
            if str(Path(agent.settings.state_dir).resolve()) != folder or agent.stop_event is None:
                continue
            if before is not None and getattr(agent, "_started_at", 0.0) >= before:
                continue
            agent.stop_reason = reason
            agent.stop_event.set()
            stopped += 1
        except Exception:  # noqa: BLE001 - one odd agent must not keep the others running
            continue
    for callback in list(_extra.get(folder, [])):
        try:
            callback(before)
        except Exception:  # noqa: BLE001
            pass
    return stopped


def when_suspended(settings, callback) -> None:
    """Also call `callback(before)` when this state folder is suspended (the task queue, for one). `before` is the
    suspension's time when it was already resumed, else None."""
    _extra.setdefault(str(Path(settings.state_dir).resolve()), []).append(callback)
    watch(settings)


def forget(settings, callback) -> None:
    """Undo `when_suspended` (a task queue that shuts down)."""
    callbacks = _extra.get(str(Path(settings.state_dir).resolve()), [])
    if callback in callbacks:
        callbacks.remove(callback)


def watch(settings) -> None:
    """Start (once per state folder) the thread that stops running work when Atlas is suspended."""
    folder = str(Path(settings.state_dir).resolve())
    with _lock:
        if folder in _watchers and _watchers[folder].is_alive():
            return
        thread = threading.Thread(target=_watch_loop, args=(settings,), name="atlas-suspension-watch", daemon=True)
        _watchers[folder] = thread
    thread.start()


def _last_suspended_at(record: Suspension) -> float | None:
    times = [h.get("at") for h in record.history if h.get("action") == "suspend" and isinstance(h.get("at"), (int, float))]
    return max(times) if times else record.since


def _watch_loop(settings) -> None:
    folder = str(Path(settings.state_dir).resolve())
    first = status(settings)
    _seen.setdefault(folder, first.count)
    damaged_handled = False
    if first.suspended:
        stop_running(settings)
        damaged_handled = first.trigger == "damaged-record"
    while True:
        time.sleep(WATCH_INTERVAL)
        try:
            now = status(settings)
        except Exception:  # noqa: BLE001 - a read problem changes nothing; try again next time
            continue
        if now.trigger == "damaged-record":
            # An unreadable record counts as suspended: stop what's running once (the record has no count).
            if not damaged_handled:
                stop_running(settings)
                damaged_handled = True
            continue
        damaged_handled = False
        if now.count > _seen.get(folder, 0):
            # A new suspension since the last look. Still suspended: stop everything. Already resumed (a quick
            # suspend-and-resume in another process): stop only what was running then, not work started since.
            stop_running(settings, before=None if now.suspended else _last_suspended_at(now))
        _seen[folder] = now.count


class running:
    """`with running(agent):` while an agent works, so a suspension can stop it."""

    def __init__(self, agent) -> None:
        self.agent = agent

    def __enter__(self):
        self.agent._started_at = time.time()
        _running.add(self.agent)
        watch(self.agent.settings)
        if is_suspended(self.agent.settings):
            stop_running(self.agent.settings)
        return self

    def __exit__(self, *exc) -> None:
        _running.discard(self.agent)
