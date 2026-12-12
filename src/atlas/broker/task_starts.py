"""Owner-owned SQLite store of approved employee tasks (`control/task-starts.db`, A2 §6.2)."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Iterable


class UnapprovedTaskError(RuntimeError):
    """Raised fail-closed when a broker request lacks a matching active approved task."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class TaskStartRecord:
    """One owner-approved task record."""

    task_id: str
    employee_id: str
    session_id: str
    lifecycle_gen: int
    status: str  # "active" | "completed" | "stopped" | "cancelled"
    repos: tuple[str, ...]
    allowed_actions: tuple[str, ...]
    max_minutes: float
    max_steps: int
    max_spend_usd: Decimal
    started_at: float
    finished_at: float | None
    steps_used: int
    is_test: bool
    source: str


class TaskStartsStore:
    """Thread-safe owner SQLite store (`0600`) for approved employee tasks and probation counts."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS task_starts (
                        task_id TEXT PRIMARY KEY,
                        employee_id TEXT NOT NULL,
                        session_id TEXT NOT NULL,
                        lifecycle_gen INTEGER NOT NULL,
                        status TEXT NOT NULL,
                        repos_json TEXT NOT NULL,
                        allowed_actions_json TEXT NOT NULL,
                        max_minutes REAL NOT NULL,
                        max_steps INTEGER NOT NULL,
                        max_spend_usd TEXT NOT NULL,
                        started_at REAL NOT NULL,
                        finished_at REAL,
                        steps_used INTEGER NOT NULL DEFAULT 0,
                        is_test INTEGER NOT NULL DEFAULT 0,
                        source TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                conn.commit()
            finally:
                conn.close()
            if self.db_path.exists():
                os.chmod(self.db_path, 0o600)

    def _row_to_record(self, row: sqlite3.Row) -> TaskStartRecord:
        return TaskStartRecord(
            task_id=str(row["task_id"]),
            employee_id=str(row["employee_id"]),
            session_id=str(row["session_id"]),
            lifecycle_gen=int(row["lifecycle_gen"]),
            status=str(row["status"]),
            repos=tuple(json.loads(str(row["repos_json"]))),
            allowed_actions=tuple(json.loads(str(row["allowed_actions_json"]))),
            max_minutes=float(row["max_minutes"]),
            max_steps=int(row["max_steps"]),
            max_spend_usd=Decimal(str(row["max_spend_usd"])),
            started_at=float(row["started_at"]),
            finished_at=None if row["finished_at"] is None else float(row["finished_at"]),
            steps_used=int(row["steps_used"]),
            is_test=bool(row["is_test"]),
            source=str(row["source"]),
        )

    def approve_task(
        self,
        *,
        task_id: str,
        employee_id: str,
        session_id: str,
        lifecycle_gen: int,
        repos: Iterable[str],
        allowed_actions: Iterable[str],
        max_minutes: float = 30.0,
        max_steps: int = 60,
        max_spend_usd: str | Decimal = "1.00",
        started_at: float | None = None,
        is_test: bool = False,
        source: str = "cockpit",
    ) -> TaskStartRecord:
        """Insert an owner-approved active task into `task-starts.db`."""
        ts = time.time() if started_at is None else float(started_at)
        spend_str = str(Decimal(str(max_spend_usd)))
        repos_list = [str(r) for r in repos]
        actions_list = [str(a) for a in allowed_actions]
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO task_starts (
                        task_id, employee_id, session_id, lifecycle_gen, status,
                        repos_json, allowed_actions_json, max_minutes, max_steps,
                        max_spend_usd, started_at, finished_at, steps_used, is_test, source
                    ) VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?)
                    """,
                    (
                        task_id,
                        employee_id,
                        session_id,
                        int(lifecycle_gen),
                        json.dumps(repos_list),
                        json.dumps(actions_list),
                        float(max_minutes),
                        int(max_steps),
                        spend_str,
                        ts,
                        1 if is_test else 0,
                        source,
                    ),
                )
                conn.commit()
                row = conn.execute("SELECT * FROM task_starts WHERE task_id = ?", (task_id,)).fetchone()
                assert row is not None
                return self._row_to_record(row)
            finally:
                conn.close()

    def get(self, task_id: str) -> TaskStartRecord | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM task_starts WHERE task_id = ?", (task_id,)).fetchone()
                return self._row_to_record(row) if row is not None else None
            finally:
                conn.close()

    def set_status(self, task_id: str, status: str, *, finished_at: float | None = None) -> None:
        if status not in ("active", "completed", "stopped", "cancelled"):
            raise ValueError(f"Invalid task status: {status!r}")
        fin = (time.time() if finished_at is None else float(finished_at)) if status != "active" else None
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "UPDATE task_starts SET status = ?, finished_at = ? WHERE task_id = ?",
                    (status, fin, task_id),
                )
                conn.commit()
            finally:
                conn.close()

    def stop_employee_active_tasks(self, employee_id: str, *, finished_at: float | None = None) -> int:
        """Mark all active approved tasks for `employee_id` as `stopped` on suspend or offboard."""
        fin = time.time() if finished_at is None else float(finished_at)
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    "UPDATE task_starts SET status = 'stopped', finished_at = ? WHERE employee_id = ? AND status = 'active'",
                    (fin, employee_id),
                )
                conn.commit()
                return int(cur.rowcount or 0)
            finally:
                conn.close()

    def validate_active_task(
        self,
        *,
        task_id: str,
        session_id: str,
        employee_id: str,
        lifecycle_gen: int,
        repo: str | None = None,
        action: str | None = None,
        now: float | None = None,
        increment_step: bool = False,
    ) -> TaskStartRecord:
        """Fail closed unless `(task_id, session_id, employee_id, lifecycle_gen)` matches an active approved task."""
        if not task_id or not session_id:
            raise UnapprovedTaskError("unapproved_task", "task_id and session_id are required")
        now_ts = time.time() if now is None else float(now)
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM task_starts WHERE task_id = ?", (task_id,)).fetchone()
                if row is None:
                    raise UnapprovedTaskError("unapproved_task", f"Unknown task_id: {task_id}")
                rec = self._row_to_record(row)
                if rec.status != "active":
                    raise UnapprovedTaskError("unapproved_task", f"Task {task_id} status is {rec.status!r}, not active")
                if rec.employee_id != employee_id:
                    raise UnapprovedTaskError("unapproved_task", "Task employee_id mismatch")
                if rec.session_id != session_id:
                    raise UnapprovedTaskError("unapproved_task", "Task session_id mismatch")
                if int(rec.lifecycle_gen) != int(lifecycle_gen):
                    raise UnapprovedTaskError("unapproved_task", "Task lifecycle_gen mismatch")
                if now_ts > rec.started_at + rec.max_minutes * 60.0:
                    raise UnapprovedTaskError("unapproved_task", f"Task {task_id} exceeded max_minutes cap")
                if rec.steps_used >= rec.max_steps:
                    raise UnapprovedTaskError("unapproved_task", f"Task {task_id} exceeded max_steps cap")
                if repo is not None and repo not in rec.repos:
                    raise UnapprovedTaskError("scope_denied", f"Repository {repo!r} not in approved task scope")
                if action is not None and action not in rec.allowed_actions:
                    raise UnapprovedTaskError("scope_denied", f"Action {action!r} not permitted by approved task")
                if increment_step:
                    conn.execute("UPDATE task_starts SET steps_used = steps_used + 1 WHERE task_id = ?", (task_id,))
                    conn.commit()
                    row2 = conn.execute("SELECT * FROM task_starts WHERE task_id = ?", (task_id,)).fetchone()
                    assert row2 is not None
                    return self._row_to_record(row2)
                return rec
            finally:
                conn.close()

    def refund_step(self, task_id: str) -> None:
        """Give back the step a model call took when the broker refused it before anything was sent."""
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "UPDATE task_starts SET steps_used = MAX(steps_used - 1, 0) WHERE task_id = ?", (task_id,)
                )
                conn.commit()
            finally:
                conn.close()

    def count_completed_probation_tasks(self, employee_id: str, *, since_ts: float = 0.0) -> int:
        """Count owner-verified non-test, non-cancelled completed tasks under `employee_id` since hire."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT COUNT(*) AS n
                    FROM task_starts
                    WHERE employee_id = ?
                      AND status = 'completed'
                      AND is_test = 0
                      AND started_at >= ?
                    """,
                    (employee_id, float(since_ts)),
                ).fetchone()
                return int(row["n"]) if row is not None else 0
            finally:
                conn.close()
