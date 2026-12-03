from __future__ import annotations

import json
import os
import time
import uuid
import threading
import weakref
from contextlib import contextmanager
from pathlib import Path

from ._filelock import exclusive_lock
from .config import Settings
from .providers.errors import redact_values

PENDING = "pending"
MAX_RECORDS = 200
JOB_APPROVALS_FILENAME = "job_approvals.json"


# Weak subscribers avoid retaining web apps/buses after shutdown. Observers are
# scoped by state directory and never affect queue persistence or execution.
_observers = []
_observer_lock = threading.Lock()


def subscribe(settings: Settings, callback) -> None:
    with _observer_lock:
        _observers[:] = [(path, ref) for path, ref in _observers if ref() is not None]
        _observers.append((settings.state_dir.resolve(), weakref.WeakMethod(callback)))


def _emit(settings: Settings, kind: str, record: dict) -> None:
    with _observer_lock:
        live = [(path, ref) for path, ref in _observers if ref() is not None]
        _observers[:] = live
    for path, ref in live:
        callback = ref()
        if path == settings.state_dir.resolve() and callback is not None:
            try:
                callback(kind, record, record.get("session_id"))
            except Exception:
                pass


def _path(settings: Settings) -> Path:
    return settings.state_dir / JOB_APPROVALS_FILENAME


@contextmanager
def _lock(settings: Settings):
    with exclusive_lock(_path(settings).with_suffix(".lock")):
        yield


def _read(path: Path) -> list[dict]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return []
    return data if isinstance(data, list) else []


def _write(path: Path, records: list[dict]) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(records, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _mutate(settings: Settings, fn):
    with _lock(settings):
        records = _read(_path(settings))
        result = fn(records)
        _write(_path(settings), records)
        return result


def request(
    settings: Settings,
    tool: str,
    args: dict,
    reason: str,
    timeout: float,
    preview: str = "",
    extra: dict | None = None,
) -> str:
    """Queue one approval. ``args`` are the values for the card, with secrets masked.

    Masking is the same as a live card. The activity log is a different record
    and still stores shapes only. Must never store a secret's own characters.
    """
    approval_id = uuid.uuid4().hex[:12]
    record = {
        "id": approval_id,
        "tool": tool,
        "surface": "schedule",
        "reason": reason,
        "args": redact_values(args if isinstance(args, dict) else {}),
        "preview": preview,
        "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "expires": time.time() + max(0.2, float(timeout)),
        "status": PENDING,
    }
    if extra:
        record.update(extra)

    def add(records: list[dict]) -> None:
        records.append(record)
        del records[:-MAX_RECORDS]

    _mutate(settings, add)
    _emit(settings, "approval", dict(record))
    return approval_id


def complete_pending(settings: Settings, approval_id: str, decision: str, *,
                     kind: str | None = None, before=None) -> str:
    """Store ``decision`` on an approval that is still pending.

    ``before`` runs under the same lock, and only when this approval is still
    pending, not expired, and of ``kind`` when one is given. If ``before``
    raises, the approval file is left unchanged. Returns ``ok``, ``missing``,
    ``wrong`` or ``stale``.

    Refuses a decision other than allow or deny. Must never call ``before``
    for an approval that will not change, must never store a decision the
    caller did not pass, and must never create the queue when the approval
    is not there.
    """
    if decision not in {"allow", "deny"}:
        raise ValueError(f"invalid decision: {decision}")
    now = time.time()
    changed = False

    def apply(records: list[dict]) -> str:
        nonlocal changed
        for record in records:
            if record.get("id") != approval_id:
                continue
            if kind is not None and record.get("kind") != kind:
                return "wrong"
            if record.get("status") != PENDING:
                return "stale"
            if float(record.get("expires", 0)) < now:
                record["status"] = "expired"
                changed = True
                return "stale"
            if before is not None:
                before()
            record["status"] = decision
            changed = True
            return "ok"
        return "missing"

    with _lock(settings):
        path = _path(settings)
        records = _read(path)
        outcome = apply(records)
        if changed:
            _write(path, records)
    if outcome == "ok":
        _emit(settings, "approval_resolved", {"id": approval_id, "decision": decision})
    return outcome


def resolve(settings: Settings, approval_id: str, decision: str) -> bool:
    if decision not in {"allow", "deny"}:
        raise ValueError(f"invalid decision: {decision}")
    now = time.time()

    def apply(records: list[dict]) -> bool:
        for record in records:
            if record.get("id") != approval_id or record.get("status") != PENDING:
                continue
            if float(record.get("expires", 0)) < now:
                record["status"] = "expired"
                return False
            record["status"] = decision
            return True
        return False

    resolved = bool(_mutate(settings, apply))
    if resolved:
        _emit(settings, "approval_resolved", {"id": approval_id, "decision": decision})
    return resolved


def status(settings: Settings, approval_id: str) -> str | None:
    with _lock(settings):
        for record in _read(_path(settings)):
            if record.get("id") == approval_id:
                return record.get("status")
    return None


def get(settings: Settings, approval_id: str) -> dict | None:
    with _lock(settings):
        for record in _read(_path(settings)):
            if record.get("id") == approval_id:
                return record
    return None


def list_pending(settings: Settings) -> list[dict]:
    now = time.time()
    with _lock(settings):
        records = _read(_path(settings))
    return [
        record
        for record in records
        if record.get("status") == PENDING and float(record.get("expires", 0)) >= now
    ]


def wait(settings: Settings, approval_id: str, timeout: float, poll: float = 1.0, cancelled=None) -> str:
    """Wait for the user's answer. `cancelled()` true (Atlas was suspended, L1) withdraws the request."""
    deadline = time.time() + max(0.2, float(timeout))
    while time.time() < deadline:
        current = status(settings, approval_id)
        if current in {"allow", "deny"}:
            return current
        if current != PENDING:  # expired or withdrawn elsewhere, or gone: nothing more will come
            return current if current in {"expired", "withdrawn"} else "expired"
        if cancelled is not None and cancelled():
            def withdraw(records: list[dict]) -> None:
                for record in records:
                    if record.get("id") == approval_id and record.get("status") == PENDING:
                        record["status"] = "withdrawn"
            _mutate(settings, withdraw)
            if status(settings, approval_id) == "withdrawn":
                _emit(settings, "approval_resolved", {"id": approval_id, "decision": "withdrawn"})
                return "withdrawn"
            current = status(settings, approval_id)  # answered at the same moment: the answer stands
            if current in {"allow", "deny"}:
                return current
            if current != PENDING:
                return "expired"
        time.sleep(min(poll, 1.0))

    def expire(records: list[dict]) -> None:
        for record in records:
            if record.get("id") == approval_id and record.get("status") == PENDING:
                record["status"] = "expired"

    _mutate(settings, expire)
    current = status(settings, approval_id)
    if current in {"allow", "deny"}:  # answered at the last moment: the answer stands
        return current
    _emit(settings, "approval_resolved", {"id": approval_id, "decision": "expired"})
    return "expired"
