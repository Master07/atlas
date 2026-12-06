"""Compatibility facade for persisted scheduled-job and memory approvals.

Backed by the unified SQLite ``ApprovalStore`` (``state/approvals.db``).
"""
from __future__ import annotations

from pathlib import Path

from .approvals import (
    APPROVALS_DB_FILENAME,
    JOB_APPROVALS_FILENAME,
    MAX_RECORDS,
    PENDING,
    UNREADABLE,
    ApprovalStore,
    _already_shapes,
    _due,
    _mask_args,
    _mask_extra,
    _mask_stored,
    _normalize_record,
    _owner_only,
    _remask_pending,
    _stop_waiting,
    subscribe_store,
)
from .config import Settings

__all__ = [
    "APPROVALS_DB_FILENAME",
    "JOB_APPROVALS_FILENAME",
    "MAX_RECORDS",
    "PENDING",
    "UNREADABLE",
    "ApprovalStore",
    "_already_shapes",
    "_due",
    "_mask_args",
    "_mask_extra",
    "_mask_stored",
    "_normalize_record",
    "_owner_only",
    "_remask_pending",
    "_stop_waiting",
    "complete_pending",
    "get",
    "list_pending",
    "mark_notified",
    "read_pending",
    "request",
    "resolve",
    "resolve_detailed",
    "status",
    "subscribe",
    "wait",
]


def _store(settings: Settings) -> ApprovalStore:
    return ApprovalStore(settings)


def _path(settings: Settings) -> Path:
    return settings.approvals_db


def subscribe(settings: Settings, callback) -> None:
    """Subscribe to unified approval events for ``settings``."""
    subscribe_store(settings, callback)


def request(
    settings: Settings,
    tool: str,
    args: dict,
    reason: str,
    timeout: float = 60,
    preview: str | None = None,
    job_name: str | None = None,
    extra: dict | None = None,
) -> str:
    """Persist a non-live queued approval request in ``state/approvals.db``."""
    kind = str(extra.get("kind")) if isinstance(extra, dict) and extra.get("kind") else "tool"
    surface = "memory" if kind == "memory_proposal" else "scheduler"
    effective_job_name = job_name or (
        str(extra.get("job_name")) if isinstance(extra, dict) and extra.get("job_name") is not None else None
    )
    return _store(settings).create_pending(
        surface=surface,
        kind=kind,
        tool=tool,
        args=args,
        reason=reason,
        timeout=timeout,
        preview=preview,
        job_name=effective_job_name,
        live=False,
        extra=extra,
        emit=True,
    )


def complete_pending(
    settings: Settings,
    approval_id: str,
    decision: str,
    *,
    kind: str | None = None,
    before=None,
) -> str:
    """Atomically resolve a still-pending approval after running ``before(record)``."""
    return _store(settings).complete_pending(
        approval_id,
        decision,
        kind=kind,
        before=before,
        enforce_suspension=False,
        emit=True,
    )


def resolve_detailed(
    settings: Settings,
    approval_id: str,
    decision: str,
    *,
    decided_by: str | None = None,
) -> tuple[bool, str, dict | None]:
    """Resolve a pending queued or live approval atomically, enforcing suspension."""
    if decision not in {"allow", "deny"}:
        raise ValueError(f"invalid decision: {decision}")
    return _store(settings).resolve(
        approval_id,
        decision,
        decided_by=decided_by,
        allow_session=False,
        enforce_suspension=True,
        emit=True,
    )


def resolve(settings: Settings, approval_id: str, decision: str) -> bool:
    """Resolve one pending approval, returning True only when this call won."""
    ok, _msg, _rec = resolve_detailed(settings, approval_id, decision)
    return ok


def status(settings: Settings, approval_id: str) -> str | None:
    """Current status string for ``approval_id`` (expiring if past deadline)."""
    return _store(settings).status(approval_id)


def get(settings: Settings, approval_id: str) -> dict | None:
    """Return the normalized stored record for ``approval_id``, or None."""
    return _store(settings).get(approval_id, expire_due=True)


def read_pending(settings: Settings) -> tuple[list[dict], bool]:
    """Return ``(pending_non_live_records, readable)``."""
    return _store(settings).read_pending(live_only=False)


def list_pending(settings: Settings) -> list[dict]:
    """Return pending non-live records, raising ``ValueError(UNREADABLE)`` if damaged."""
    return _store(settings).list_pending(live_only=False)


def mark_notified(settings: Settings, approval_ids: list[str]) -> None:
    """Mark pending approval ids as notified so restarts never repeat them."""
    _store(settings).mark_notified(approval_ids)


def wait(
    settings: Settings,
    approval_id: str,
    timeout: float,
    poll: float = 1.0,
    cancelled=None,
) -> str:
    """Wait until ``approval_id`` is answered, cancelled, or times out."""
    return _store(settings).wait_for_resolution(
        approval_id,
        timeout,
        poll=poll,
        cancelled=cancelled,
    )


def _mutate(settings: Settings, fn):
    """Test/internal helper: apply ``fn(records)`` transactionally on stored non-live records."""
    import json as _json
    store = _store(settings)
    with store._lock, store._connect(create=False) as conn:
        if conn is None:
            return fn([])
        if not conn.in_transaction:
            conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute(
            "SELECT id, notified, data FROM approvals WHERE live = 0 ORDER BY created ASC"
        ).fetchall()
        records = [store._decode_row(raw, notified=notified) for _id, notified, raw in rows]
        result = fn(records)
        for rec in records:
            aid = rec.get("id")
            if not aid:
                continue
            new_status = str(rec.get("status") or PENDING)
            cleaned = _normalize_record(rec)
            conn.execute(
                "UPDATE approvals SET status = ?, expires = ?, data = ? WHERE id = ?",
                (new_status, cleaned.get("expires"), _json.dumps(cleaned, sort_keys=True), aid),
            )
        return result
