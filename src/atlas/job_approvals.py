from __future__ import annotations

import json
import os
import stat
import time
import uuid
import threading
import weakref
from contextlib import contextmanager
from pathlib import Path

from ._filelock import exclusive_lock
from .approvals import redact_args
from .config import Settings
from .providers.errors import mask_everything, mask_location_text, redact_values, sensitive_field

PENDING = "pending"
MAX_RECORDS = 200
JOB_APPROVALS_FILENAME = "job_approvals.json"

# What a person sees when the file is there but cannot be read or parsed.
# Never the parser's text, and never anything from the file.
UNREADABLE = "The scheduled-job approvals could not be read."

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


# The type names redact_args writes. Anything else that looks like <text:digits>
# is still the original value and has to be shaped or dropped.
_SHAPE_KINDS = frozenset({"str", "int", "float", "bool", "list", "dict", "NoneType"})


def _already_shapes(args) -> bool:
    """True when every argument is already a type-and-length shape.

    A string that merely looks like ``<text:digits>`` is not a shape.
    """
    if not isinstance(args, dict):
        return False
    for value in args.values():
        if not isinstance(value, str) or len(value) < 4 or value[0] != "<" or value[-1] != ">":
            return False
        kind, sep, size = value[1:-1].partition(":")
        if not sep or kind not in _SHAPE_KINDS or not size.isascii() or not size.isdigit():
            return False
    return True


# Fields a waiting record must keep exactly. Everything else is masked again.
_STRUCTURAL = _EXACT_DIGESTS | frozenset({
    "id", "tool", "surface", "status", "created", "expires", "kind", "session_id",
})

# A stored string is kept as written only when it is one of these arguments
# of that tool: the place the action applies to. Chosen by the argument's
# name, never by guessing from the text. Every other string is masked with
# mask_everything.
#
# File tools: the card shows the file or folder.
# shell_run "cwd": the card shows the folder the program runs in.
# browser_open and web_fetch "url": those cards already show the address
# (the address table, and the value under the question). A url on any other
# tool is not listed, so it follows the strong masker.
# Screenshot and transcribe "path": the card shows the file the picture or
# the recording comes from.
_LOCATION_ARGS: dict[str, frozenset[str]] = {
    "fs_list": frozenset({"path"}),
    "fs_read": frozenset({"path"}),
    "fs_write": frozenset({"path"}),
    "fs_mkdir": frozenset({"path"}),
    "fs_delete": frozenset({"path"}),
    "fs_move": frozenset({"src", "dst"}),
    "fs_search": frozenset({"root"}),
    "shell_run": frozenset({"cwd"}),
    "browser_open": frozenset({"url"}),
    "web_fetch": frozenset({"url"}),
    # The word list is a file. The address this tool scans is not listed.
    "security_ffuf": frozenset({"wordlist"}),
    "browser_screenshot": frozenset({"path"}),
    "screen_capture": frozenset({"path"}),
    "peekaboo_screenshot": frozenset({"path"}),
    "voice_transcribe": frozenset({"path"}),
}


def _remask_pending(record: dict) -> dict:
    """Mask a waiting record that was saved before the current rules."""
    tool = record.get("tool") if isinstance(record.get("tool"), str) else ""
    updated = {}
    for key, value in record.items():
        if key in _STRUCTURAL:
            updated[key] = value
            continue
        name = mask_everything(key) if isinstance(key, str) else key
        if isinstance(key, str) and sensitive_field(key):
            updated[name] = "[redacted]"
            continue
        if key == "args" and isinstance(value, dict):
            updated[name] = _mask_args(tool, value)
            continue
        updated[name] = _mask_stored(value)
    return updated


def _normalize_record(record: dict) -> dict:
    """Bring one stored record up to the current rules.

    A waiting record is masked again, including a top-level extra field whose
    name is a credential. A finished record is reduced to shapes, and every
    kept field that can hold text, including the reason, is masked. Must
    never change a record that already follows the rules, and must never
    turn a waiting card into a finished one.
    """
    if record.get("status") == PENDING:
        return _remask_pending(record)
    cleaned = dict(record)
    status = cleaned.get("status")
    if not isinstance(status, str) or not status:
        status = "deny"
    _stop_waiting(cleaned, status)
    return cleaned


def _owner_only(path: Path) -> bool:
    if os.name == "nt" or not path.is_file():
        return True
    try:
        return stat.S_IMODE(path.stat().st_mode) == 0o600
    except OSError:
        return False


def _load(path: Path) -> tuple[list[dict], bool]:
    """Read the queue and say whether it must be saved again.

    A missing file is an empty queue. An existing file that cannot be read
    or parsed, or that holds anything but records, raises :data:`UNREADABLE`,
    and nothing is written. The error
    does not quote the file. Old records are masked or reduced here. A
    file that anyone else can read is saved again so it becomes owner-only,
    even when no card changes its answer. Must never replace a file that
    could not be read.
    """
    if not path.is_file():
        return [], False
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ValueError(UNREADABLE) from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        # The parser's own message quotes the file. Keep that off the error.
        raise ValueError(UNREADABLE) from None
    if not isinstance(data, list):
        raise ValueError(UNREADABLE)
    records: list[dict] = []
    changed = False
    for item in data:
        if not isinstance(item, dict):
            # A record that is not an object means the file is damaged.
            raise ValueError(UNREADABLE)
        updated = _normalize_record(item)
        if updated != item:
            changed = True
        records.append(updated)
    return records, changed or not _owner_only(path)


def _require_private(fd: int) -> None:
    """Raise unless this new file is owner-only. Nothing has been written yet.

    Windows has no POSIX mode. Must never return when the file is still
    readable by anyone else.
    """
    if os.name == "nt":
        return
    if stat.S_IMODE(os.fstat(fd).st_mode) == 0o600:
        return
    try:
        os.fchmod(fd, 0o600)
    except OSError as exc:
        raise PermissionError("The approval file could not be kept private.") from exc
    if stat.S_IMODE(os.fstat(fd).st_mode) != 0o600:
        raise PermissionError("The approval file could not be kept private.")


def _write(path: Path, records: list[dict]) -> None:
    """Replace the queue through a new private file in the same folder.

    The file is created exclusively, checked to be owner-only, and only then
    written. If the mode cannot be set, this raises and the queue is left as
    it was. A temp file left by an earlier crash is removed and never reused.
    Windows has no POSIX mode; the file follows that system's own rules.
    Must never write the payload into a file anyone else can read.
    """
    payload = json.dumps(records, indent=2).encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    leftover = path.with_suffix(".tmp")
    try:
        leftover.unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise PermissionError("The approval file could not be kept private.") from exc
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if os.name == "nt":
        fd = os.open(tmp, flags)
    else:
        fd = os.open(tmp, flags, 0o600)
    try:
        _require_private(fd)
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written == 0:
                raise OSError("The approval file could not be written.")
            view = view[written:]
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    os.close(fd)
    try:
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError as exc:
            if stat.S_IMODE(path.stat().st_mode) != 0o600:
                raise PermissionError("The approval file could not be kept private.") from exc


def _mask_stored(value, *, location: bool = False):
    """Mask every stored string, and the whole value under a credential field.

    A string is masked with :func:`mask_everything`, with no exception, unless
    ``location`` is set. That is used only for a location argument named in
    :data:`_LOCATION_ARGS`: the text is kept, and a password, a registered
    secret or a key shape inside it is still masked. A dict is walked,
    including a list of dicts, and the value under a sensitive field name
    (password, token, api_key, and the other names :func:`sensitive_field`
    matches) is replaced whole, so a nested object cannot keep the secret.
    A number that is itself a secret is masked the same way as on a card, so
    the file and the card match. Must never leave one of those values in the
    clear. Must never keep a string just because it looks like a path.
    """
    if isinstance(value, str):
        return mask_location_text(value) if location else mask_everything(value)
    if isinstance(value, dict):
        masked = {}
        for key, item in value.items():
            name = mask_everything(key) if isinstance(key, str) else key
            if isinstance(key, str) and sensitive_field(key):
                masked[name] = "[redacted]"
            else:
                masked[name] = _mask_stored(item)
        return masked
    if isinstance(value, (list, tuple)):
        return [_mask_stored(item) for item in value]
    return redact_values(value)


def _mask_args(tool: str, args: dict) -> dict:
    """Mask a tool's arguments. Only a named location argument is kept."""
    locations = _LOCATION_ARGS.get(tool, frozenset())
    masked = {}
    for key, item in args.items():
        name = mask_everything(key) if isinstance(key, str) else key
        if isinstance(key, str) and sensitive_field(key):
            masked[name] = "[redacted]"
            continue
        is_location = isinstance(key, str) and isinstance(item, str) and key in locations
        masked[name] = _mask_stored(item, location=is_location)
    return masked


def _mask_extra(extra: dict) -> dict:
    """Mask values that arrived with the request, except exact digests.

    A credential field is replaced whole, the same way as an argument. A
    digest a later check compares character for character is stored unchanged.
    Nothing here is a location argument: those are only the tool's own
    arguments named in :data:`_LOCATION_ARGS`.
    """
    masked = {}
    for key, value in extra.items():
        if key in _EXACT_DIGESTS and isinstance(value, str):
            masked[key] = value
            continue
        name = mask_everything(key) if isinstance(key, str) else key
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


# Kept after the card stops waiting, but not free text: identifiers, digests
# and the shaped arguments. Every other kept field is masked.
_LEFT_AS_IS = _EXACT_DIGESTS | frozenset({
    "id", "tool", "surface", "status", "kind", "session_id", "created", "expires", "args",
})


def _stop_waiting(record: dict, new_status: str) -> None:
    """The card is no longer waiting: keep shapes, mask or drop the values.

    Must never leave the text of an argument, a preview, a reason, or any
    other value-bearing field on a card that has been answered, withdrawn
    or has expired. Digests a later check compares exactly are kept.
    """
    args = record.get("args")
    if not _already_shapes(args):
        record["args"] = redact_args(args if isinstance(args, dict) else {})
    record["status"] = new_status
    for key in list(record):
        if key not in _KEEP:
            del record[key]
            continue
        if key in _LEFT_AS_IS:
            continue
        value = record[key]
        if isinstance(value, str):
            record[key] = mask_everything(value)
        else:
            record[key] = _mask_stored(value)


def _expire_if_due(settings: Settings, approval_id: str) -> bool:
    """Drop values when a still-waiting card is past its time. Returns whether it was."""
    now = time.time()
    changed = False
    with _lock(settings):
        path = _path(settings)
        records, dirty = _load(path)
        for record in records:
            if record.get("id") != approval_id or record.get("status") != PENDING:
                continue
            if _due(record, now):
                _stop_waiting(record, "expired")
                changed = True
            break
        if changed or dirty:
            _write(path, records)
    return changed


def _mutate(settings: Settings, fn):
    with _lock(settings):
        path = _path(settings)
        records, _dirty = _load(path)
        result = fn(records)
        _write(path, records)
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

    Every stored string is masked with ``mask_everything``, including the
    preview, the reason and values passed in ``extra``. The one exception is
    a location argument named for that tool in ``_LOCATION_ARGS`` (a file
    path, a folder, or an address the card already shows): that value is
    kept, unless it holds a password, a registered secret or a key shape.
    A dict value under a credential field name is replaced whole, at every
    level. The card shows those same stored values. The activity log is a
    different record and still stores shapes only. Must never store a
    secret's own characters, must never keep a string just because it looks
    like a path, and must never keep a value after the card stops waiting.
    """
    approval_id = uuid.uuid4().hex[:12]
    now = time.time()
    record = {
        "id": approval_id,
        "tool": tool,
        "surface": "schedule",
        "reason": mask_everything(reason) if isinstance(reason, str) else reason,
        "args": _mask_args(tool, args if isinstance(args, dict) else {}),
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
        records, dirty = _load(path)
        outcome = apply(records)
        if changed or dirty:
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
        path = _path(settings)
        records, dirty = _load(path)
        found = None
        for record in records:
            if record.get("id") == approval_id:
                found = record.get("status")
                break
        if dirty:
            _write(path, records)
    return found


def get(settings: Settings, approval_id: str) -> dict | None:
    with _lock(settings):
        path = _path(settings)
        records, dirty = _load(path)
        found = None
        for record in records:
            if record.get("id") == approval_id:
                found = record
                break
        if dirty:
            _write(path, records)
    return found


def read_pending(settings: Settings) -> tuple[list[dict], bool]:
    """Waiting scheduled approvals, and whether that list could be read.

    Returns the waiting records and True when the file could be read. A
    missing file is an empty list and still True. Returns an empty list
    and False when the file is there but could not be read or parsed.
    That failure does not write and does not raise, so a screen or a
    notification can carry on. A change to the list still goes through
    the functions that raise, so a damaged file is never replaced. Must
    never return records from a file that could not be read, and must
    never include the file's own text.
    """
    try:
        return list_pending(settings), True
    except ValueError as exc:
        if str(exc) != UNREADABLE:
            raise
        return [], False


def list_pending(settings: Settings) -> list[dict]:
    now = time.time()
    with _lock(settings):
        path = _path(settings)
        records, dirty = _load(path)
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
        if changed or dirty:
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
