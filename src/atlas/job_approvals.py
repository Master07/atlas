from __future__ import annotations

import fcntl
import json
import os
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from .approvals import _redact_args
from .config import Settings

PENDING = "pending"
MAX_RECORDS = 200


def _path(settings: Settings) -> Path:
    return settings.state_dir / "job_approvals.json"


@contextmanager
def _lock(settings: Settings):
    path = _path(settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path.with_suffix(".lock"), "a+") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _read(path: Path) -> list[dict]:
    try:
        data = json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return []
    return data if isinstance(data, list) else []


def _write(path: Path, records: list[dict]) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(records, indent=2))
    os.replace(tmp, path)


def _mutate(settings: Settings, fn):
    with _lock(settings):
        records = _read(_path(settings))
        result = fn(records)
        _write(_path(settings), records)
        return result


def request(settings: Settings, tool: str, args: dict, reason: str, timeout: float) -> str:
    approval_id = uuid.uuid4().hex[:12]
    record = {
        "id": approval_id,
        "tool": tool,
        "surface": "schedule",
        "reason": reason,
        "args": _redact_args(args),
        "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "expires": time.time() + max(0.2, float(timeout)),
        "status": PENDING,
    }

    def add(records: list[dict]) -> None:
        records.append(record)
        del records[:-MAX_RECORDS]

    _mutate(settings, add)
    return approval_id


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

    return bool(_mutate(settings, apply))


def status(settings: Settings, approval_id: str) -> str | None:
    with _lock(settings):
        for record in _read(_path(settings)):
            if record.get("id") == approval_id:
                return record.get("status")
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


def wait(settings: Settings, approval_id: str, timeout: float, poll: float = 1.0) -> str:
    deadline = time.time() + max(0.2, float(timeout))
    while time.time() < deadline:
        current = status(settings, approval_id)
        if current in {"allow", "deny"}:
            return current
        time.sleep(min(poll, 1.0))

    def expire(records: list[dict]) -> None:
        for record in records:
            if record.get("id") == approval_id and record.get("status") == PENDING:
                record["status"] = "expired"

    _mutate(settings, expire)
    return "expired"
