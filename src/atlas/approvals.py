from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import threading
import time
import uuid
import weakref

from .config import Settings
from .logs import DEFAULT_MAX_BYTES, append_log
from .providers.errors import (
    mask_everything,
    mask_location_text,
    redact_secrets,
    redact_values,
    sensitive_field,
)
from .taint import url_parts

DECISIONS = {"allow", "session", "deny", "allow_read"}
PENDING = "pending"
APPROVALS_DB_FILENAME = "approvals.db"
JOB_APPROVALS_FILENAME = "job_approvals.json"
UNREADABLE = "The scheduled-job approvals could not be read."

#: Tools that always need a human decision. Teaching or forgetting a skill can
#: never be auto-approved (not even in full-auto mode or via auto_approve) and
#: can never be session-granted ("always allow"). Enforced in
#: :func:`atlas.safety.policy.decide` so every surface inherits it.
ALWAYS_ASK_TOOLS = frozenset({"skill_propose", "skill_forget", "tool_propose"})


def is_session_grantable(tool_name: str) -> bool:
    """Whether the "Allow session" option may be offered for a tool."""
    return (
        tool_name not in ALWAYS_ASK_TOOLS
        and not tool_name.startswith(("security_", "learned_", "gh_"))
        and tool_name != "shell_run"
    )


@dataclass
class Confirmation:
    tool: str
    question: str
    args: dict = field(default_factory=dict)
    reason: str = ""
    # Full review text for tools whose args don't show what they do — currently
    # the rendered SKILL.md (or its diff) for skill_propose. Always displayed
    # untruncated: truncation here would hide what the user is approving.
    preview: str = ""
    risk: str = "confirm"
    session_id: str | None = None
    tainted: bool = False
    tainted_args: list[str] = field(default_factory=list)
    query_has_tainted_text: bool = False
    approval_decision: str | None = None
    call_id: str | None = None
    kind: str = ""
    manifest: dict = field(default_factory=dict)
    os_sandbox: dict = field(default_factory=dict)
    description: str = ""
    code: str = ""
    input_descriptions: dict = field(default_factory=dict)
    display_name: str = ""
    operation: str = ""
    target: str = ""
    in_workspace: bool = False
    content: str = ""
    content_truncated: bool = False
    # Atlas's own browser (P4e): the page, the outlined screenshot, and why it needs care.
    browser_url: str = ""
    screenshot: str = ""
    always_ask: str = ""
    # A background task's request (P5a): shown with the task's title in Waiting for you.
    task_id: str | None = None
    task_title: str = ""


def input_lines(args: dict, descriptions: dict | None = None) -> str:
    """Plain labelled inputs shared by local and remote text surfaces."""
    def value_text(value):
        if value is None:
            return "Not supplied"
        if isinstance(value, bool):
            return "Yes" if value else "No"
        if isinstance(value, list):
            return ", ".join(value_text(v) for v in value) or "None"
        if isinstance(value, dict):
            return input_lines(value)
        return str(value)
    lines = []
    for key, value in args.items():
        label = key.replace('_', ' ').replace('-', ' ')
        lines.append(f"{label[:1].upper() + label[1:]}: {value_text(value)}")
        if (descriptions or {}).get(key):
            lines.append(descriptions[key])
    return "\n".join(lines) or "No inputs"


def protection_text(state: str, reason: str) -> str:
    if state != "on":
        return "Extra protection: not available on this computer. Atlas's own checks still apply."
    computer = "macOS" if "macos" in reason.lower() else "This computer"
    return (f"Extra protection: on. {computer} keeps this tool away from the network "
            "and from files outside its own folder.")


def format_confirmation(confirmation: Confirmation) -> str:
    """Render a confirmation as text: tool, then each arg, then the reason."""
    if confirmation.kind in {"tool_propose", "learned_call", "tool_operation"}:
        return redact_secrets(confirmation.question)
    lines = [confirmation.tool]
    for key, value in confirmation.args.items():
        text = redact_secrets(str(value))
        if len(text) > 300:
            text = text[:300] + "…"
        lines.append(f"  {key}: {text}")
    if confirmation.reason:
        lines.append(f"({confirmation.reason})")
    if confirmation.preview:
        lines.append("preview:")
        lines.append(confirmation.preview)
    return redact_secrets("\n".join(lines))


def _grantable(confirmation: Confirmation) -> bool:
    """Only non-security, non-shell, non-skill calls may be granted for a session.

    A background task's requests are never grantable: a task asks every time it writes outside its folders (P5a).
    """
    if confirmation.task_id is not None:
        return False
    return confirmation.kind not in {"tool_propose", "learned_call", "tool_operation", "browser_action",
                                     "browser_site"} and (
        is_session_grantable(confirmation.tool))


def _args_hash(args: dict) -> str:
    payload = json.dumps(args, sort_keys=True, default=str)
    return hashlib.sha1(payload.encode()).hexdigest()[:12]


def _grant_key(confirmation: Confirmation) -> str:
    return f"{confirmation.session_id}:{confirmation.tool}:{_args_hash(confirmation.args)}"


def redact_args(args: dict) -> dict:
    """The shape of each argument: its type and how long it is, never the value.

    The activity log uses this, and a job approval uses it once the card is no
    longer waiting. Must never copy an argument's own characters.
    """
    return {
        str(key): f"<{type(value).__name__}:{len(str(value))}>"
        for key, value in args.items()
    }


_redact_args = redact_args


@dataclass
class Approval:
    id: str
    surface: str
    confirmation: Confirmation
    requester: str | None = None
    created_at: float = field(default_factory=time.time)
    decision: str | None = None
    event: threading.Event = field(default_factory=threading.Event)
    timeout: float | None = None  # this request's own wait, when it differs from the broker's
    resolved_externally: bool = False


_EXACT_DIGESTS = frozenset({"proposal_sha256", "memory_sha256"})
_KEEP = frozenset({
    "id", "tool", "surface", "reason", "args", "created", "expires", "status",
    "kind", "job_name", "proposal_sha256", "memory_sha256", "os_sandbox",
    "in_workspace", "content_truncated", "tainted", "query_has_tainted_text",
    "session_id", "task_id", "live",
})
_LEFT_AS_IS = _EXACT_DIGESTS | frozenset({
    "id", "tool", "surface", "status", "kind", "session_id", "created", "expires", "args",
    "task_id", "live",
})
_SHAPED_VALUES = frozenset({
    "str", "int", "float", "bool", "NoneType", "list", "dict", "tuple",
})
_STRUCTURAL = _EXACT_DIGESTS | frozenset({
    "id", "tool", "surface", "status", "created", "expires", "kind", "session_id",
    "task_id", "live", "call_id", "requester",
})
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
    "security_ffuf": frozenset({"wordlist"}),
    "browser_screenshot": frozenset({"path"}),
    "screen_capture": frozenset({"path"}),
    "peekaboo_screenshot": frozenset({"path"}),
    "voice_transcribe": frozenset({"path"}),
}
MAX_RECORDS = 200

_DB_LOCKS_GUARD = threading.Lock()
_DB_LOCKS: dict[Path, threading.RLock] = {}
_SUBSCRIBERS_LOCK = threading.Lock()
_SUBSCRIBERS: dict[Path, list[object]] = {}
_WAITERS_LOCK = threading.Lock()
_WAITERS: dict[tuple[Path, str], list[threading.Event]] = {}


def _db_lock(db_path: Path) -> threading.RLock:
    key = db_path.resolve()
    with _DB_LOCKS_GUARD:
        lock = _DB_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _DB_LOCKS[key] = lock
        return lock


def _record_is_session_grantable(record: dict) -> bool:
    """Only live conversational requests without task/job/explicit-ask constraints are session-grantable."""
    if not record.get("live"):
        return False
    if record.get("task_id") is not None or record.get("job_name"):
        return False
    if record.get("surface") in {"scheduler", "job", "memory"}:
        return False
    kind = str(record.get("kind") or "tool")
    if kind in {
        "tool_propose", "learned_call", "tool_operation",
        "browser_action", "browser_site", "memory_proposal",
    }:
        return False
    if record.get("employee") or record.get("connector"):
        return False
    if record.get("always_ask"):
        return False
    return is_session_grantable(str(record.get("tool") or ""))


def _already_shapes(args) -> bool:
    """True when every argument is already a type-and-length shape."""
    if not isinstance(args, dict):
        return False
    for val in args.values():
        if not isinstance(val, str) or len(val) < 4 or not (val.startswith("<") and val.endswith(">")):
            return False
        kind, sep, length = val[1:-1].partition(":")
        if sep != ":" or kind not in _SHAPED_VALUES or not length.isascii() or not length.isdigit():
            return False
    return True


def _mask_stored(value, *, location: bool = False):
    """Mask every stored string, and the whole value under a credential field."""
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
    """Mask a tool's arguments. Only a named location argument keeps URL/path context."""
    if not isinstance(args, dict):
        return {}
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
    """Mask extra values attached to an approval request, preserving exact SHA-256 digests."""
    if not isinstance(extra, dict):
        return {}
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


def _remask_pending(record: dict) -> dict:
    """Normalize and mask every value-bearing field on a pending approval dict."""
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
    """Bring one stored record up to current redaction and status rules."""
    if record.get("status") == PENDING:
        return _remask_pending(record)
    cleaned = dict(record)
    status = cleaned.get("status")
    if not isinstance(status, str) or not status:
        status = "deny"
    _stop_waiting(cleaned, status)
    return cleaned


def _parse_timestamp(value) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str) and value.strip():
        try:
            return float(value)
        except ValueError:
            pass
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def _due(record: dict, now: float) -> bool:
    """True when a card has a finite expiration deadline earlier than ``now``."""
    expires = _parse_timestamp(record.get("expires"))
    if expires is None:
        return False
    return expires < now


def _stop_waiting(record: dict, new_status: str) -> None:
    """Scrub value-bearing fields once an approval leaves the pending state."""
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


def _owner_only(path: Path) -> bool:
    if os.name == "nt" or not path.exists():
        return True
    try:
        return stat.S_IMODE(path.stat().st_mode) == 0o600
    except OSError:
        return False


def _register_waiter(db_path: Path, approval_id: str, ev: threading.Event) -> None:
    key = (db_path.resolve(), approval_id)
    with _WAITERS_LOCK:
        _WAITERS.setdefault(key, []).append(ev)


def _unregister_waiter(db_path: Path, approval_id: str, ev: threading.Event) -> None:
    key = (db_path.resolve(), approval_id)
    with _WAITERS_LOCK:
        items = _WAITERS.get(key)
        if not items:
            return
        _WAITERS[key] = [x for x in items if x is not ev]
        if not _WAITERS[key]:
            _WAITERS.pop(key, None)


def _notify_waiters(db_path: Path, approval_id: str) -> None:
    key = (db_path.resolve(), approval_id)
    with _WAITERS_LOCK:
        events = list(_WAITERS.get(key, ()))
    for ev in events:
        ev.set()


def subscribe_store(settings: Settings, callback):
    """Register an observer for unified approval store events for ``settings`` and return an unsubscribe callback."""
    key = settings.approvals_db.resolve()
    ref: object
    if getattr(callback, "__self__", None) is not None and hasattr(weakref, "WeakMethod"):
        try:
            ref = weakref.WeakMethod(callback)
        except TypeError:
            ref = callback
    else:
        ref = callback
    with _SUBSCRIBERS_LOCK:
        items = _SUBSCRIBERS.setdefault(key, [])
        items.append(ref)

    def _unsubscribe() -> None:
        with _SUBSCRIBERS_LOCK:
            current = _SUBSCRIBERS.get(key)
            if not current:
                return
            remaining = [r for r in current if r is not ref]
            if remaining:
                _SUBSCRIBERS[key] = remaining
            else:
                _SUBSCRIBERS.pop(key, None)

    return _unsubscribe


def _emit_store(db_path: Path, kind: str, data: dict, session_id: str | None = None) -> None:
    key = db_path.resolve()
    with _SUBSCRIBERS_LOCK:
        refs = list(_SUBSCRIBERS.get(key, ()))
    dead_found = False
    for ref in refs:
        cb = ref() if isinstance(ref, weakref.ReferenceType) else ref
        if cb is not None:
            try:
                cb(kind, data, session_id)
            except Exception:
                pass
        else:
            dead_found = True
    if dead_found:
        with _SUBSCRIBERS_LOCK:
            current = _SUBSCRIBERS.get(key)
            if current:
                pruned = [
                    r for r in current
                    if not isinstance(r, weakref.ReferenceType) or r() is not None
                ]
                if pruned:
                    _SUBSCRIBERS[key] = pruned
                else:
                    _SUBSCRIBERS.pop(key, None)


class ApprovalStore:
    """Unified SQLite-backed approval queue (``state/approvals.db``).

    Consolidates web cockpit, background tasks, scheduler jobs, Telegram and CLI
    approvals behind a single conditional SQLite update (``WHERE status = 'pending'``)
    with POSIX ``0o600`` storage and automatic secret masking.
    """

    def __init__(self, settings: Settings | None = None, *, db_path: Path | None = None) -> None:
        if settings is None and db_path is None:
            raise ValueError("ApprovalStore requires either settings or db_path")
        self.settings = settings
        self.db_path = Path(db_path) if db_path is not None else settings.approvals_db  # type: ignore[union-attr]
        self.legacy_json_path: Path | None = (
            self.db_path.parent / JOB_APPROVALS_FILENAME if settings is not None and db_path is None else None
        )
        self._lock = _db_lock(self.db_path)

    def _check_legacy_json(self) -> tuple[list[dict], bool]:
        """Inspect legacy ``job_approvals.json``. Raises ``ValueError(UNREADABLE)`` if unreadable/damaged."""
        legacy = self.legacy_json_path
        if legacy is None:
            return [], False
        if legacy.is_symlink() or (legacy.exists() and not legacy.is_file()):
            raise ValueError(UNREADABLE)
        if not legacy.is_file():
            return [], False
        try:
            raw = legacy.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise ValueError(UNREADABLE) from exc
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            raise ValueError(UNREADABLE) from None
        if not isinstance(data, list):
            raise ValueError(UNREADABLE)
        records: list[dict] = []
        for item in data:
            if not isinstance(item, dict):
                raise ValueError(UNREADABLE)
            records.append(_normalize_record(item))
        return records, True

    def _ensure_private_file(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        if self.db_path.is_symlink():
            raise ValueError(UNREADABLE)
        if not self.db_path.exists():
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(self.db_path), flags, 0o600)
            try:
                if os.name != "nt":
                    mode = stat.S_IMODE(os.fstat(fd).st_mode)
                    if mode != 0o600:
                        if hasattr(os, "fchmod"):
                            os.fchmod(fd, 0o600)
                        else:
                            os.chmod(self.db_path, 0o600)
            except BaseException:
                os.close(fd)
                self.db_path.unlink(missing_ok=True)
                raise
            os.close(fd)
        elif os.name != "nt" and not _owner_only(self.db_path):
            os.chmod(self.db_path, 0o600)

    def _init_schema(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS approvals (
                id TEXT PRIMARY KEY,
                status TEXT NOT NULL DEFAULT 'pending',
                decision TEXT,
                kind TEXT NOT NULL DEFAULT 'tool',
                surface TEXT NOT NULL DEFAULT '',
                tool TEXT NOT NULL DEFAULT '',
                live INTEGER NOT NULL DEFAULT 0,
                session_id TEXT,
                task_id TEXT,
                requester TEXT,
                job_name TEXT,
                created REAL NOT NULL,
                expires REAL,
                decided_at REAL,
                decided_by TEXT,
                notified INTEGER NOT NULL DEFAULT 0,
                data TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_approvals_status_created ON approvals(status, created)"
        )

    def _verify_readable_db(
        self, conn: sqlite3.Connection, *, allow_empty_init: bool, verify_all_rows: bool = True
    ) -> None:
        try:
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='approvals'"
            ).fetchone()
        except sqlite3.DatabaseError as exc:
            raise ValueError(UNREADABLE) from exc
        if row is None:
            if allow_empty_init and self.db_path.stat().st_size == 0:
                self._init_schema(conn)
                return
            raise ValueError(UNREADABLE)
        if not verify_all_rows:
            return
        try:
            rows = conn.execute("SELECT id, data FROM approvals").fetchall()
        except sqlite3.DatabaseError as exc:
            raise ValueError(UNREADABLE) from exc
        for _id, raw in rows:
            try:
                decoded = json.loads(raw)
            except (TypeError, json.JSONDecodeError) as exc:
                raise ValueError(UNREADABLE) from exc
            if not isinstance(decoded, dict):
                raise ValueError(UNREADABLE)

    def _migrate_legacy_records(self, conn: sqlite3.Connection, records: list[dict]) -> None:
        if not records:
            return
        for rec in records:
            aid = str(rec.get("id") or "")
            if not aid:
                continue
            status = str(rec.get("status") or PENDING)
            conn.execute(
                """
                INSERT OR IGNORE INTO approvals (
                    id, status, decision, kind, surface, tool, live,
                    session_id, task_id, requester, job_name,
                    created, expires, decided_at, decided_by, notified, data
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    aid,
                    status,
                    rec.get("decision") or (status if status != PENDING else None),
                    str(rec.get("kind") or "tool"),
                    str(rec.get("surface") or "scheduler"),
                    str(rec.get("tool") or ""),
                    1 if rec.get("live") else 0,
                    rec.get("session_id"),
                    rec.get("task_id"),
                    rec.get("requester"),
                    rec.get("job_name"),
                    _parse_timestamp(rec.get("created")) or 0.0,
                    _parse_timestamp(rec.get("expires")),
                    _parse_timestamp(rec.get("decided_at")),
                    rec.get("decided_by"),
                    1 if rec.get("notified") else 0,
                    json.dumps(rec, sort_keys=True),
                ),
            )
        conn.commit()
        legacy = self.legacy_json_path
        if legacy is not None:
            if legacy.is_symlink():
                raise ValueError(UNREADABLE)
            if legacy.is_file():
                tmp_path = legacy.parent / f".{JOB_APPROVALS_FILENAME}.{os.getpid()}.{threading.get_ident()}.tmp"
                try:
                    tmp_fd = os.open(
                        str(tmp_path),
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                        0o600,
                    )
                    try:
                        os.write(tmp_fd, b"[]")
                        if os.name != "nt" and hasattr(os, "fchmod"):
                            os.fchmod(tmp_fd, 0o600)
                    finally:
                        os.close(tmp_fd)
                    if os.name != "nt" and not hasattr(os, "fchmod"):
                        os.chmod(tmp_path, 0o600)
                    os.replace(str(tmp_path), str(legacy))
                except OSError:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass

    @contextmanager
    def _connect(self, *, create: bool, verify_all_rows: bool = True):
        legacy_records, has_legacy = self._check_legacy_json()
        should_create = create or bool(legacy_records)
        if not self.db_path.exists() and not should_create:
            yield None
            return
        if self.db_path.is_symlink() or (self.db_path.exists() and not self.db_path.is_file()):
            raise ValueError(UNREADABLE)
        existed = self.db_path.exists()
        if not existed:
            self._ensure_private_file()
        elif os.name != "nt" and not _owner_only(self.db_path):
            try:
                os.chmod(self.db_path, 0o600)
            except OSError as exc:
                if create:
                    raise
                raise ValueError(UNREADABLE) from exc
        try:
            conn = sqlite3.connect(self.db_path, timeout=30)
        except (sqlite3.Error, OSError) as exc:
            raise ValueError(UNREADABLE) from exc
        try:
            conn.execute("PRAGMA secure_delete = ON")
            if not existed or (self.db_path.stat().st_size == 0 and should_create):
                self._init_schema(conn)
            else:
                self._verify_readable_db(
                    conn,
                    allow_empty_init=should_create,
                    verify_all_rows=verify_all_rows,
                )
            if has_legacy and legacy_records:
                self._migrate_legacy_records(conn, legacy_records)
            yield conn
            conn.commit()
        except ValueError:
            conn.rollback()
            raise
        except (sqlite3.Error, OSError) as exc:
            conn.rollback()
            raise ValueError(UNREADABLE) from exc
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _decode_row(self, raw_data: str, *, notified: int = 0) -> dict:
        rec = json.loads(raw_data)
        if not isinstance(rec, dict):
            raise ValueError(UNREADABLE)
        normalized = _normalize_record(rec)
        if normalized.get("status") == PENDING and notified:
            normalized["notified"] = True
        return normalized

    def _has_due_pending(self, conn: sqlite3.Connection, now: float) -> bool:
        row = conn.execute(
            "SELECT 1 FROM approvals WHERE status = ? AND expires IS NOT NULL AND expires <= ? LIMIT 1",
            (PENDING, now),
        ).fetchone()
        if row is not None:
            return True
        rows = conn.execute(
            "SELECT data FROM approvals WHERE status = ? AND expires IS NULL",
            (PENDING,),
        ).fetchall()
        for (raw,) in rows:
            try:
                decoded = json.loads(raw)
            except (TypeError, json.JSONDecodeError) as exc:
                raise ValueError(UNREADABLE) from exc
            if not isinstance(decoded, dict):
                raise ValueError(UNREADABLE)
            if _due(_normalize_record(decoded), now):
                return True
        return False

    def _expire_due_locked(self, conn: sqlite3.Connection, now: float) -> list[tuple[str, str | None]]:
        expired: list[tuple[str, str | None]] = []
        rows = conn.execute(
            "SELECT id, session_id, data FROM approvals WHERE status = ?",
            (PENDING,),
        ).fetchall()
        for aid, session_id, raw in rows:
            rec = _normalize_record(json.loads(raw))
            if not _due(rec, now):
                continue
            settled = dict(rec)
            _stop_waiting(settled, "expired")
            cur = conn.execute(
                "UPDATE approvals SET status = ?, decision = ?, decided_at = ?, decided_by = ?, data = ? "
                "WHERE id = ? AND status = ?",
                ("expired", "expired", now, "system:expired", json.dumps(settled, sort_keys=True), aid, PENDING),
            )
            if cur.rowcount == 1:
                expired.append((aid, session_id))
        return expired

    def create_pending(
        self,
        *,
        surface: str = "scheduler",
        kind: str = "tool",
        tool: str,
        args: dict,
        reason: str = "",
        timeout: float = 60,
        preview: str | None = None,
        question: str = "",
        risk: str = "",
        session_id: str | None = None,
        task_id: str | None = None,
        task_title: str | None = None,
        requester: str | None = None,
        call_id: str | None = None,
        job_name: str | None = None,
        live: bool = False,
        extra: dict | None = None,
        approval_id: str | None = None,
        emit: bool = True,
    ) -> str:
        """Persist a new masked pending approval row into ``state/approvals.db``."""
        now = time.time()
        aid = approval_id or secrets.token_hex(6)
        record: dict = {
            "id": aid,
            "kind": kind,
            "surface": surface,
            "tool": tool,
            "args": _mask_args(tool, args),
            "reason": mask_everything(reason),
            "preview": mask_everything(preview) if preview is not None else None,
            "created": now,
            "expires": now + timeout if timeout is not None else None,
            "status": PENDING,
        }
        if live:
            record["live"] = True
            record["created_at"] = now
            if timeout is not None:
                record["expires_at"] = now + timeout
        if question:
            record["question"] = mask_everything(question)
        if risk:
            record["risk"] = mask_everything(risk)
        if session_id is not None:
            record["session_id"] = session_id
        if task_id is not None:
            record["task_id"] = task_id
        if task_title is not None:
            record["task_title"] = mask_everything(task_title)
        if requester is not None:
            record["requester"] = str(requester)
        if call_id is not None:
            record["call_id"] = call_id
        if job_name is not None:
            record["job_name"] = job_name
        if extra:
            for k, v in _mask_extra(extra).items():
                if k not in record:
                    record[k] = v
        record["grantable"] = _record_is_session_grantable(record)
        record = _remask_pending(record)

        expired_events: list[tuple[str, str | None]] = []
        with self._lock, self._connect(create=True) as conn:
            assert conn is not None
            if not conn.in_transaction:
                conn.execute("BEGIN IMMEDIATE")
            expired_events = self._expire_due_locked(conn, now)
            conn.execute(
                """
                INSERT INTO approvals (
                    id, status, decision, kind, surface, tool, live,
                    session_id, task_id, requester, job_name,
                    created, expires, decided_at, decided_by, notified, data
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    aid,
                    PENDING,
                    None,
                    str(record.get("kind") or "tool"),
                    surface,
                    tool,
                    1 if live else 0,
                    session_id,
                    task_id,
                    str(requester) if requester is not None else None,
                    record.get("job_name"),
                    now,
                    record.get("expires"),
                    None,
                    None,
                    0,
                    json.dumps(record, sort_keys=True),
                ),
            )
            conn.execute(
                "DELETE FROM approvals WHERE status != ? AND id IN ("
                "SELECT id FROM approvals WHERE status != ? ORDER BY created DESC LIMIT -1 OFFSET ?"
                ")",
                (PENDING, PENDING, MAX_RECORDS),
            )
        for exp_id, exp_sid in expired_events:
            _notify_waiters(self.db_path, exp_id)
            if emit:
                _emit_store(self.db_path, "approval_resolved", {"id": exp_id, "decision": "expired"}, exp_sid)
        if emit:
            _emit_store(self.db_path, "approval", dict(record), session_id)
        return aid

    def _validate_resolution(
        self,
        rec: dict,
        decision: str,
        *,
        allow_session: bool,
        enforce_suspension: bool,
    ) -> str | None:
        """Return refusal string if ``decision`` is blocked by policy or suspension."""
        if decision in {"allow", "session", "allow_read"} and enforce_suspension and self.settings is not None:
            from .lifecycle.suspension import is_suspended, message

            if is_suspended(self.settings):
                return message(self.settings)
        if decision == "session" and (not allow_session or not _record_is_session_grantable(rec)):
            return "This action asks every time. Choose Allow this time or Don't allow."
        return None

    def resolve(
        self,
        approval_id: str,
        decision: str,
        *,
        decided_by: str | None = None,
        before=None,
        kind: str | None = None,
        allow_session: bool = True,
        enforce_suspension: bool = True,
        emit: bool = True,
    ) -> tuple[bool, str, dict | None]:
        """Atomically resolve a pending approval via one conditional SQLite ``UPDATE ... WHERE status = 'pending'``."""
        if decision not in {"allow", "session", "deny", "allow_read", "expired", "withdrawn", "cancelled"}:
            raise ValueError(f"invalid decision: {decision}")
        now = time.time()
        session_id: str | None = None
        expired_now = False
        settled: dict | None = None
        outcome = "missing"
        refusal = ""

        with self._lock, self._connect(create=False) as conn:
            if conn is None:
                return False, "not_found", None
            if not conn.in_transaction:
                conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT status, session_id, notified, data FROM approvals WHERE id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                return False, "not_found", None
            status_val, session_id, notified, raw = row
            rec = self._decode_row(raw, notified=notified)
            if kind is not None and rec.get("kind") != kind:
                return False, "wrong", rec
            if status_val != PENDING or rec.get("status") != PENDING:
                return False, "already_resolved", rec

            if decision in {"allow", "session", "deny", "allow_read"} and _due(rec, now):
                settled = dict(rec)
                _stop_waiting(settled, "expired")
                cur = conn.execute(
                    "UPDATE approvals SET status = ?, decision = ?, decided_at = ?, decided_by = ?, data = ? "
                    "WHERE id = ? AND status = ?",
                    ("expired", "expired", now, "system:expired", json.dumps(settled, sort_keys=True), approval_id, PENDING),
                )
                expired_now = cur.rowcount == 1
                outcome = "expired"
            else:
                if decision in {"allow", "session", "allow_read"}:
                    refusal_msg = self._validate_resolution(
                        rec,
                        decision,
                        allow_session=allow_session,
                        enforce_suspension=enforce_suspension,
                    )
                    if refusal_msg is not None:
                        return False, refusal_msg, rec
                if before is not None:
                    before(dict(rec))
                settled = dict(rec)
                _stop_waiting(settled, decision)
                cur = conn.execute(
                    "UPDATE approvals SET status = ?, decision = ?, decided_at = ?, decided_by = ?, data = ? "
                    "WHERE id = ? AND status = ?",
                    (
                        decision,
                        decision,
                        now,
                        decided_by,
                        json.dumps(settled, sort_keys=True),
                        approval_id,
                        PENDING,
                    ),
                )
                if cur.rowcount == 1:
                    outcome = "ok"
                else:
                    outcome = "already_resolved"

        if expired_now:
            _notify_waiters(self.db_path, approval_id)
            if emit:
                _emit_store(self.db_path, "approval_resolved", {"id": approval_id, "decision": "expired"}, session_id)
            return False, "expired", settled
        if outcome == "ok":
            _notify_waiters(self.db_path, approval_id)
            if emit:
                _emit_store(self.db_path, "approval_resolved", {"id": approval_id, "decision": decision}, session_id)
            return True, "", settled
        return False, refusal or outcome, settled

    def complete_pending(
        self,
        approval_id: str,
        decision: str,
        *,
        kind: str | None = None,
        before=None,
        decided_by: str | None = None,
        enforce_suspension: bool = False,
        emit: bool = True,
    ) -> str:
        """Resolve a pending approval with optional ``before(record)`` precheck, returning ``ok|missing|wrong|stale``."""
        if decision not in {"allow", "deny"}:
            raise ValueError(f"invalid decision: {decision}")
        ok, code, _rec = self.resolve(
            approval_id,
            decision,
            decided_by=decided_by,
            before=before,
            kind=kind,
            allow_session=False,
            enforce_suspension=enforce_suspension,
            emit=emit,
        )
        if ok:
            return "ok"
        if code == "not_found":
            return "missing"
        if code == "wrong":
            return "wrong"
        return "stale"

    def get(self, approval_id: str, *, expire_due: bool = True) -> dict | None:
        now = time.time()
        expired_ids: list[tuple[str, str | None]] = []
        result: dict | None = None
        with self._lock, self._connect(create=False, verify_all_rows=expire_due) as conn:
            if conn is None:
                return None
            if expire_due and self._has_due_pending(conn, now):
                if not conn.in_transaction:
                    conn.execute("BEGIN IMMEDIATE")
                expired_ids = self._expire_due_locked(conn, now)
            row = conn.execute(
                "SELECT notified, data FROM approvals WHERE id = ?",
                (approval_id,),
            ).fetchone()
            if row is not None:
                result = self._decode_row(row[1], notified=row[0])
        for exp_id, exp_sid in expired_ids:
            _notify_waiters(self.db_path, exp_id)
            _emit_store(self.db_path, "approval_resolved", {"id": exp_id, "decision": "expired"}, exp_sid)
        return result

    def status(self, approval_id: str) -> str | None:
        rec = self.get(approval_id, expire_due=True)
        return rec.get("status") if rec is not None else None

    def read_pending(
        self, *, live_only: bool | None = None, kind: str | None = None
    ) -> tuple[list[dict], bool]:
        """Return ``(pending_records, readable)``. Never discards corrupt files."""
        now = time.time()
        expired_ids: list[tuple[str, str | None]] = []
        items: list[dict] = []
        try:
            with self._lock, self._connect(create=False) as conn:
                if conn is None:
                    return [], True
                if self._has_due_pending(conn, now):
                    if not conn.in_transaction:
                        conn.execute("BEGIN IMMEDIATE")
                    expired_ids = self._expire_due_locked(conn, now)
                rows = conn.execute(
                    "SELECT notified, data FROM approvals WHERE status = ? ORDER BY created ASC",
                    (PENDING,),
                ).fetchall()
                for notified, raw in rows:
                    rec = self._decode_row(raw, notified=notified)
                    if live_only is True and not rec.get("live"):
                        continue
                    if live_only is False and rec.get("live"):
                        continue
                    if kind is not None and rec.get("kind") != kind:
                        continue
                    items.append(rec)
        except ValueError as exc:
            if str(exc) == UNREADABLE:
                return [], False
            raise
        for exp_id, exp_sid in expired_ids:
            _notify_waiters(self.db_path, exp_id)
            _emit_store(self.db_path, "approval_resolved", {"id": exp_id, "decision": "expired"}, exp_sid)
        return items, True

    def list_pending(self, *, live_only: bool | None = None, kind: str | None = None) -> list[dict]:
        items, ok = self.read_pending(live_only=live_only, kind=kind)
        if not ok:
            raise ValueError(UNREADABLE)
        return items

    def mark_notified(self, approval_ids: list[str]) -> None:
        if not approval_ids:
            return
        with self._lock, self._connect(create=False) as conn:
            if conn is None:
                return
            for aid in approval_ids:
                conn.execute("UPDATE approvals SET notified = 1 WHERE id = ?", (aid,))

    def wait_for_resolution(
        self,
        approval_id: str,
        timeout: float,
        *,
        poll: float = 0.2,
        cancelled=None,
        stop: threading.Event | None = None,
    ) -> str:
        """Wait for an approval decision, waking immediately on in-process resolve or DB update."""
        ev = threading.Event()
        _register_waiter(self.db_path, approval_id, ev)
        deadline = time.monotonic() + max(0.0, timeout)
        try:
            while True:
                current = self.status(approval_id)
                if current in {"allow", "session", "allow_read"}:
                    return current
                if current is None:
                    return "deny"
                if current != PENDING:
                    return current
                if (stop is not None and stop.is_set()) or (cancelled is not None and cancelled()):
                    ok, _msg, _rec = self.resolve(
                        approval_id,
                        "withdrawn",
                        decided_by="system:cancelled",
                        enforce_suspension=False,
                    )
                    after = self.status(approval_id)
                    if after in {"allow", "session", "allow_read"} and not ok:
                        return after
                    return after or "withdrawn"
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    ok, _msg, _rec = self.resolve(
                        approval_id,
                        "expired",
                        decided_by="system:expired",
                        enforce_suspension=False,
                    )
                    after = self.status(approval_id)
                    if after in {"allow", "session", "allow_read"} and not ok:
                        return after
                    return after or "expired"
                ev.wait(timeout=min(poll, remaining))
                ev.clear()
        finally:
            _unregister_waiter(self.db_path, approval_id, ev)


class ApprovalBroker:
    """Gates confirm-risk tools for remote surfaces, backed by unified ``ApprovalStore`` when configured.

    Decisions: ``allow`` (once) | ``session`` (grant this tool for the session) | ``deny`` | ``allow_read``.
    Security scans and background tasks are never session-granted.
    """

    def __init__(
        self,
        timeout: float = 300.0,
        log_path: Path | None = None,
        allow_mutations: tuple[str, ...] = ("web", "telegram"),
        allow_security: tuple[str, ...] = (),
        max_log_bytes: int = DEFAULT_MAX_BYTES,
        *,
        settings: Settings | None = None,
        store: ApprovalStore | None = None,
    ) -> None:
        self.on_event = lambda kind, data, session_id: None
        self.timeout = timeout
        self.log_path = log_path
        self.max_log_bytes = max_log_bytes
        self.allow_mutations = set(allow_mutations)
        self.allow_security = set(allow_security)
        self.settings = settings
        self.store: ApprovalStore | None = store if store is not None else (
            ApprovalStore(settings) if settings is not None else None
        )
        self._lock = threading.Lock()
        self._pending: dict[str, Approval] = {}
        self._grants: set[str] = set()
        if self.store is not None and self.store.settings is not None:
            subscribe_store(self.store.settings, self._on_store_event)

    def _on_store_event(self, kind: str, data: dict, session_id: str | None = None) -> None:
        if kind != "approval_resolved":
            return
        aid = str(data.get("id") or "")
        decision = str(data.get("decision") or "deny")
        if not aid:
            return
        with self._lock:
            approval = self._pending.get(aid)
            if approval is not None and approval.decision is None:
                approval.decision = decision
                approval.resolved_externally = True
                approval.event.set()

    def _is_suspended(self) -> bool:
        if self.settings is None:
            return False
        from .lifecycle.suspension import is_suspended

        return is_suspended(self.settings)

    def _suspension_message(self) -> str:
        if self.settings is None:
            return "Atlas is suspended."
        from .lifecycle.suspension import message

        return message(self.settings)

    def decide(
        self,
        surface: str,
        confirmation: Confirmation,
        notify=None,
        requester: str | None = None,
        stop: threading.Event | None = None,
        timeout: float | None = None,
        on_wait=None,
    ) -> bool:
        """Ask and wait. Returns True on allow/session/allow_read."""
        result = self._decide(surface, confirmation, notify, requester, stop, timeout, on_wait)
        confirmation.approval_decision = result
        self._log(surface, confirmation, result)
        return result in {"allow", "session", "allow_read"}

    def _decide(
        self, surface: str, confirmation: Confirmation, notify, requester: str | None,
        stop: threading.Event | None = None, timeout: float | None = None, on_wait=None,
    ) -> str:
        is_security = confirmation.tool.startswith("security_")
        grantable = _grantable(confirmation)

        if is_security and surface not in self.allow_security:
            return "blocked-security"
        if not is_security and surface not in self.allow_mutations:
            return "blocked-mutation"
        if self._is_suspended():
            return "suspended"
        if grantable and _grant_key(confirmation) in self._grants:
            return "allow"  # this exact call was granted for the session

        effective_timeout = self.timeout if timeout is None else timeout
        approval = Approval(
            id=uuid.uuid4().hex[:8],
            surface=surface,
            confirmation=confirmation,
            requester=requester,
            timeout=timeout,
        )
        with self._lock:
            self._pending[approval.id] = approval
        if self.store is not None:
            extra = {
                "call_id": confirmation.call_id,
                "kind": confirmation.kind,
                "manifest": confirmation.manifest,
                "os_sandbox": confirmation.os_sandbox,
                "description": confirmation.description,
                "code": confirmation.code,
                "input_descriptions": confirmation.input_descriptions,
                "display_name": confirmation.display_name,
                "operation": confirmation.operation,
                "target": confirmation.target,
                "in_workspace": confirmation.in_workspace,
                "content": confirmation.content,
                "content_truncated": confirmation.content_truncated,
                "tainted": confirmation.tainted,
                "tainted_args": confirmation.tainted_args,
                "query_has_tainted_text": confirmation.query_has_tainted_text,
                "browser_url": confirmation.browser_url,
                "screenshot": confirmation.screenshot,
                "always_ask": confirmation.always_ask,
            }
            extra = {k: v for k, v in extra.items() if v is not None}
            try:
                self.store.create_pending(
                    approval_id=approval.id,
                    surface=surface,
                    kind=confirmation.kind,
                    tool=confirmation.tool,
                    args=confirmation.args,
                    reason=confirmation.reason,
                    preview=confirmation.preview,
                    question=confirmation.question,
                    risk=confirmation.risk,
                    session_id=confirmation.session_id,
                    task_id=confirmation.task_id,
                    task_title=confirmation.task_title,
                    requester=requester,
                    call_id=confirmation.call_id,
                    timeout=effective_timeout,
                    live=True,
                    extra=extra,
                    emit=False,
                )
            except ValueError as exc:
                if str(exc) != UNREADABLE:
                    raise
        self._emit("approval", self.payload(approval), confirmation.session_id)
        try:
            if notify is not None:
                notify(approval)
            if on_wait is not None:
                on_wait(True)
            completed = False
            try:
                completed = self._wait(approval, stop, timeout)
            finally:
                if on_wait is not None:
                    on_wait(False, approval.decision if completed and approval.decision else "timeout")
        finally:
            with self._lock:
                self._pending.pop(approval.id, None)

        result = approval.decision if (completed and approval.decision) else "timeout"
        resolved_externally = approval.resolved_externally
        if self.store is not None:
            settled_status = "expired" if result == "timeout" else ("withdrawn" if result == "deny" and stop is not None and stop.is_set() else result)
            try:
                ok_settle, _msg, rec = self.store.resolve(
                    approval.id,
                    settled_status if settled_status in {"allow", "session", "deny", "allow_read", "expired", "withdrawn", "cancelled"} else "expired",
                    decided_by=f"broker:{result}",
                    allow_session=grantable,
                    enforce_suspension=False,
                    emit=False,
                )
                if not ok_settle and rec is not None and rec.get("status") in {"allow", "session", "allow_read"}:
                    result = str(rec["status"])
            except ValueError as exc:
                if str(exc) != UNREADABLE:
                    raise
        if not resolved_externally:
            self._emit("approval_resolved", {"id": approval.id, "decision": result}, confirmation.session_id)
        if result == "session" and grantable:
            self._grants.add(_grant_key(confirmation))
        return result

    def _wait(self, approval: Approval, stop: threading.Event | None, timeout: float | None = None) -> bool:
        """Wait for a decision; a Stop on the run declines the approval at once."""
        timeout = self.timeout if timeout is None else timeout
        if stop is None and self.store is None:
            return approval.event.wait(timeout)
        give_up = time.monotonic() + timeout
        step = 0.1
        while not approval.event.wait(max(0.0, min(step, give_up - time.monotonic()))):
            if self.store is not None:
                try:
                    rec = self.store.get(approval.id, expire_due=False)
                except ValueError as exc:
                    if str(exc) != UNREADABLE:
                        raise
                    rec = None
                if rec is not None and rec.get("status") != PENDING:
                    with self._lock:
                        if approval.decision is None:
                            approval.decision = str(rec.get("status") or "deny")
                            approval.event.set()
                    return True
            if stop is not None and stop.is_set():
                with self._lock:
                    if approval.decision is None:
                        approval.decision = "deny"
                        approval.event.set()
                return True
            if time.monotonic() >= give_up:
                return False
        return True

    def withdraw_session(self, session_id: str) -> int:
        """Decline every request still waiting from this conversation (a task that ended). Returns how many."""
        withdrawn_ids: list[str] = []
        with self._lock:
            for approval in self._pending.values():
                if approval.confirmation.session_id == session_id and approval.decision is None:
                    approval.decision = "deny"
                    approval.event.set()
                    withdrawn_ids.append(approval.id)
        if self.store is not None:
            for aid in withdrawn_ids:
                try:
                    self.store.resolve(
                        aid,
                        "withdrawn",
                        decided_by="session:withdrawn",
                        enforce_suspension=False,
                        emit=False,
                    )
                except ValueError as exc:
                    if str(exc) != UNREADABLE:
                        raise
        return len(withdrawn_ids)

    def clear_session(self, session_id: str) -> None:
        with self._lock:
            prefix = f"{session_id}:"
            self._grants = {grant for grant in self._grants if not grant.startswith(prefix)}

    def resolve_detailed(
        self,
        approval_id: str,
        decision: str,
        requester: str | None = None,
        *,
        enforce_requester: bool = True,
        decided_by: str | None = None,
    ) -> tuple[bool, str, dict | None]:
        """Resolve a live or persisted pending approval and return ``(ok, code_or_message, record)``."""
        if decision not in DECISIONS:
            decision = "deny"
        found_local = False
        local_grantable = False
        with self._lock:
            approval = self._pending.get(approval_id)
            if approval is not None:
                found_local = True
                wait = self.timeout if approval.timeout is None else approval.timeout
                if approval.decision is not None or time.time() >= approval.created_at + wait:
                    return False, "already_resolved", None
                if enforce_requester and approval.requester is not None and requester != approval.requester:
                    return False, "wrong_requester", None
                if decision == "session" and not _grantable(approval.confirmation):
                    raise ValueError("This action asks every time. Choose Allow this time or Don't allow.")
                if decision == "allow_read":
                    conf = approval.confirmation
                    args = conf.args if isinstance(conf.args, dict) else {}
                    if conf.tool != "browser_allow_site" or conf.kind != "browser_site":
                        raise ValueError("That decision does not apply here.")
                    if args.get("level") != "act":
                        raise ValueError("This already asks only to read.")
                local_grantable = _grantable(approval.confirmation)

        if found_local:
            if decision != "deny" and self._is_suspended():
                return False, self._suspension_message(), None
            if self.store is not None:
                try:
                    ok, msg, rec = self.store.resolve(
                        approval_id,
                        decision,
                        decided_by=decided_by or requester,
                        allow_session=local_grantable,
                        enforce_suspension=True,
                        emit=False,
                    )
                except ValueError as exc:
                    if str(exc) != UNREADABLE:
                        raise
                    # Legacy queue on disk damaged: allow pre-existing live card to resolve.
                    ok, msg, rec = True, "", None
                if not ok and msg != "not_found":
                    return False, msg, rec
            with self._lock:
                approval = self._pending.get(approval_id)
                if approval is None or approval.decision is not None:
                    return False, "already_resolved", None
                approval.decision = decision
                approval.event.set()
            return True, "", {"id": approval_id, "status": decision, "live": True}

        if self.store is not None:
            rec = self.store.get(approval_id, expire_due=True)
            if rec is None:
                return False, "not_found", None
            if rec.get("status") != PENDING:
                return False, "already_resolved", rec
            if enforce_requester and rec.get("requester") is not None and requester != rec.get("requester"):
                return False, "wrong_requester", rec
            if decision == "session" and not _record_is_session_grantable(rec):
                raise ValueError("This action asks every time. Choose Allow this time or Don't allow.")
            if decision == "allow_read":
                tool = rec.get("tool")
                kind = rec.get("kind")
                args = rec.get("args") if isinstance(rec.get("args"), dict) else {}
                if tool != "browser_allow_site" or kind != "browser_site":
                    raise ValueError("That decision does not apply here.")
                if args.get("level") != "act":
                    raise ValueError("This already asks only to read.")
            return self.store.resolve(
                approval_id,
                decision,
                decided_by=decided_by or requester,
                allow_session=_record_is_session_grantable(rec),
                enforce_suspension=True,
                emit=True,
            )
        return False, "not_found", None

    def resolve(
        self,
        approval_id: str,
        decision: str,
        requester: str | None = None,
        *,
        enforce_requester: bool = True,
        decided_by: str | None = None,
    ) -> bool:
        """Record a decision on a pending approval."""
        ok, _msg, _rec = self.resolve_detailed(
            approval_id,
            decision,
            requester=requester,
            enforce_requester=enforce_requester,
            decided_by=decided_by,
        )
        return ok

    def _emit(self, kind, data, session_id):
        try:
            self.on_event(kind, data, session_id)
        except Exception:
            pass

    def payload(self, a):
        c = a.confirmation
        return dict(id=a.id, surface=a.surface, tool=c.tool, args=c.args, call_id=c.call_id,
                    risk=c.risk, reason=c.reason, question=c.question, preview=c.preview,
                    kind=c.kind, manifest=c.manifest, os_sandbox=c.os_sandbox,
                    description=c.description, code=c.code,
                    input_descriptions=c.input_descriptions, display_name=c.display_name,
                    operation=c.operation, target=c.target,
                    in_workspace=c.in_workspace, content=c.content, content_truncated=c.content_truncated,
                    grantable=_grantable(c), created_at=a.created_at,
                    expires_at=a.created_at + (self.timeout if a.timeout is None else a.timeout),
                    session_id=c.session_id, task_id=c.task_id, task_title=c.task_title,
                    url_parts=url_parts(c.args), tainted=c.tainted,
                    tainted_args=c.tainted_args, query_has_tainted_text=c.query_has_tainted_text,
                    browser_url=c.browser_url, screenshot=c.screenshot, always_ask=c.always_ask)

    def has_local_pending(self, approval_id: str) -> bool:
        """Return True if ``approval_id`` is currently waiting in this broker's in-memory map."""
        with self._lock:
            return approval_id in self._pending

    def list_pending(self) -> list[dict]:
        with self._lock:
            local = []
            for a in self._pending.values():
                item = self.payload(a)
                item["live"] = True
                if a.requester is not None:
                    item["requester"] = a.requester
                local.append(item)
        if self.store is None:
            return local
        by_id = {item["id"]: item for item in local}
        rows, ok = self.store.read_pending(live_only=True)
        if ok:
            for row in rows:
                if row["id"] not in by_id:
                    by_id[row["id"]] = row
        return list(by_id.values())

    def _log(self, surface: str, confirmation: Confirmation, decision: str) -> None:
        if self.log_path is None:
            return
        from .providers.errors import redact_values

        # Redact the record itself, keys included, before serialising (see audit.write).
        append_log(
            self.log_path,
            json.dumps(redact_values(
                {
                    "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                    "surface": surface,
                    "tool": confirmation.tool,
                    "decision": decision,
                    "args": _redact_args(confirmation.args),
                    "args_hash": _args_hash(confirmation.args),
                }
            )),
            self.max_log_bytes,
        )
