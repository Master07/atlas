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
from .approvals import redact_args
from .config import Settings
from .providers.errors import mask_stored_text, redact_values, sensitive_field

PENDING = "pending"
MAX_RECORDS = 200
JOB_APPROVALS_FILENAME = "job_approvals.json"

# Digests a later check compares character for character. Masking them would
# make every memory proposal look changed, so a real one could not be saved.
# They are not the proposal's text; that text is in the preview, which is masked.
_EXACT_DIGESTS = frozenset({"proposal_sha256", "memory_sha256"})

# What may remain after the card is answered, withdrawn or has expired.
# Anything else can carry the text of the request, so it is dropped.
_KEEP = frozenset({
    "id", "tool", "surface", "reason", "args", "created", "expires", "status",
    "kind", "job_name", "proposal_sha256", "memory_sha256", "os_sandbox",
    "in_workspace", "content_truncated", "tainted", "query_has_tainted_text",
    "session_id",
})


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
    """Write the queue so only its owner can read it.

    The temp file is created owner-only and then renamed over the real file,
    so neither copy is left readable by anyone else on this computer. Windows
    has no POSIX mode; the file follows that system's own rules.
    """
    tmp = path.with_suffix(".tmp")
    payload = json.dumps(records, indent=2).encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if os.name == "nt":
        fd = os.open(tmp, flags)
    else:
        fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    if os.name != "nt":
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
    os.replace(tmp, path)
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _mask_stored(value):
    """Mask every stored string, and the whole value under a credential field.

    Passwords, tokens, authorization headers, user:pass addresses, key shapes
    and registered secrets are covered. A dict is walked, including a list of
    dicts, and the value under a sensitive field name (password, token,
    api_key, and the other names :func:`sensitive_field` matches) is replaced
    whole, so a nested object cannot keep the secret. A number that is itself
    a secret is masked the same way as on a card, so the file and the card
    match. Must never leave one of those values in the clear, and must never
    change an ordinary field such as a path or a note.
    """
    if isinstance(value, str):
        return mask_stored_text(value)
    if isinstance(value, dict):
        masked = {}
        for key, item in value.items():
            name = mask_stored_text(key) if isinstance(key, str) else key
            if isinstance(key, str) and sensitive_field(key):
                masked[name] = "[redacted]"
            else:
                masked[name] = _mask_stored(item)
        return masked
    if isinstance(value, (list, tuple)):
        return [_mask_stored(item) for item in value]
    return redact_values(value)


def _mask_extra(extra: dict) -> dict:
    """Mask values that arrived with the request, except exact digests.

    A credential field is replaced whole, the same way as an argument. A
    digest a later check compares character for character is stored unchanged.
    """
    masked = {}
    for key, value in extra.items():
        if key in _EXACT_DIGESTS and isinstance(value, str):
            masked[key] = value
            continue
        name = mask_stored_text(key) if isinstance(key, str) else key
        if isinstance(key, str) and sensitive_field(key):
            masked[name] = "[redacted]"
            continue
        masked[name] = _mask_stored(value)
    return masked


def _due(record: dict, now: float) -> bool:
    try:
        return float(record.get("expires", 0)) < now
    except (TypeError, ValueError):
        return False


def _stop_waiting(record: dict, new_status: str) -> None:
    """The card is no longer waiting: keep shapes, drop the values.

    Must never leave the text of an argument, a preview, or any other
    value-bearing field on a card that has been answered, withdrawn or has
    expired. Digests a later check compares exactly are kept.
    """
    args = record.get("args")
    record["args"] = redact_args(args if isinstance(args, dict) else {})
    record["status"] = new_status
    for key in list(record):
        if key not in _KEEP:
            del record[key]


def _expire_if_due(settings: Settings, approval_id: str) -> bool:
    """Drop values when a still-waiting card is past its time. Returns whether it was."""
    now = time.time()
    changed = False
    with _lock(settings):
        path = _path(settings)
        records = _read(path)
        for record in records:
            if record.get("id") != approval_id or record.get("status") != PENDING:
                continue
            if _due(record, now):
                _stop_waiting(record, "expired")
                changed = True
            break
        if changed:
            _write(path, records)
    return changed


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
    """Queue one approval. Values stay only while the card is waiting.

    Every stored string is masked with ``mask_stored_text`` (passwords, tokens,
    authorization headers, user:pass addresses, key shapes and registered
    secrets), including the preview, the reason and values passed in
    ``extra``. An ordinary path, file name or sentence is kept. A dict value
    under a credential field name is replaced whole, at every level. The card
    shows those same stored values. The activity log is a different record
    and still stores shapes only. Must never store a secret's own characters,
    must never hide an ordinary path, and must never keep a value after the
    card stops waiting.
    """
    approval_id = uuid.uuid4().hex[:12]
    now = time.time()
    record = {
        "id": approval_id,
        "tool": tool,
        "surface": "schedule",
        "reason": mask_stored_text(reason) if isinstance(reason, str) else reason,
        "args": _mask_stored(args if isinstance(args, dict) else {}),
        "preview": _mask_stored(preview),
        "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "expires": now + max(0.2, float(timeout)),
        "status": PENDING,
    }
    if extra:
        record.update(_mask_extra(extra))

    def add(records: list[dict]) -> None:
        for older in records:
            if older.get("status") == PENDING and _due(older, now):
                _stop_waiting(older, "expired")
        records.append(record)
        del records[:-MAX_RECORDS]

    _mutate(settings, add)
    _emit(settings, "approval", dict(record))
    return approval_id


def complete_pending(settings: Settings, approval_id: str, decision: str, *,
                     kind: str | None = None, before=None) -> str:
    """Store ``decision`` on an approval that is still pending.

    ``before`` is called with the pending record, under the same lock, and
    only when this approval is still pending, not expired, and of ``kind``
    when one is given. If ``before`` raises, the approval file is left
    unchanged. Returns ``ok``, ``missing``, ``wrong`` or ``stale``.

    Refuses a decision other than allow or deny. When the card stops waiting,
    including when it has already expired, its argument values are replaced
    with shapes and its preview and other value-bearing fields are dropped.
    Must never call ``before`` for an approval that will not change, must
    never store a decision the caller did not pass, and must never create
    the queue when the approval is not there.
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
            if _due(record, now):
                _stop_waiting(record, "expired")
                changed = True
                return "stale"
            if before is not None:
                before(record)
            _stop_waiting(record, decision)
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
            if _due(record, now):
                _stop_waiting(record, "expired")
                return False
            _stop_waiting(record, decision)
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
        path = _path(settings)
        records = _read(path)
        changed = False
        pending = []
        for record in records:
            if record.get("status") != PENDING:
                continue
            if _due(record, now):
                _stop_waiting(record, "expired")
                changed = True
                continue
            pending.append(record)
        if changed:
            _write(path, records)
    return pending


def wait(settings: Settings, approval_id: str, timeout: float, poll: float = 1.0, cancelled=None) -> str:
    """Wait for the user's answer. `cancelled()` true (Atlas was suspended, L1) withdraws the request."""
    deadline = time.time() + max(0.2, float(timeout))
    while time.time() < deadline:
        current = status(settings, approval_id)
        if current in {"allow", "deny"}:
            return current
        if current != PENDING:  # expired or withdrawn elsewhere, or gone: nothing more will come
            return current if current in {"expired", "withdrawn"} else "expired"
        if _expire_if_due(settings, approval_id):
            current = status(settings, approval_id)
            if current in {"allow", "deny"}:
                return current
            if current == "withdrawn":
                return "withdrawn"
            _emit(settings, "approval_resolved", {"id": approval_id, "decision": "expired"})
            return "expired"
        if cancelled is not None and cancelled():
            def withdraw(records: list[dict]) -> None:
                for record in records:
                    if record.get("id") == approval_id and record.get("status") == PENDING:
                        _stop_waiting(record, "withdrawn")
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
                _stop_waiting(record, "expired")

    _mutate(settings, expire)
    current = status(settings, approval_id)
    if current in {"allow", "deny"}:  # answered at the last moment: the answer stands
        return current
    _emit(settings, "approval_resolved", {"id": approval_id, "decision": "expired"})
    return "expired"
