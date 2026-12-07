"""Background tasks (P5a): the records behind the Tasks screen.

A task is a conversation plus a goal, the folders it may write to, and limits. It starts life as an inert
*proposal* (from ``task_propose`` or the user); only the user's Start in the cockpit moves it on. States:

    proposed → queued → running ⇄ waiting → done | stopped | failed
    proposed → discarded

Kept in ``state/tasks.db`` (SQLite), next to the conversations.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ..config import Settings, TaskLimits

STATES = ("proposed", "queued", "running", "waiting", "done", "stopped", "failed", "discarded")
ACTIVE = ("queued", "running", "waiting")
FINISHED = ("done", "stopped", "failed")
TITLE_MAX = 80
GOAL_MAX = 4000
FOLDERS_MAX = 8


class TaskError(ValueError):
    """A plain-English reason a task can't be created, started or changed."""


@dataclass
class Task:
    id: str
    title: str
    goal: str
    folders: list[str]
    limits: dict
    state: str = "proposed"
    session_id: str | None = None
    created: float = 0.0
    started: float | None = None
    ended: float | None = None
    steps: int = 0
    cost_usd: float = 0.0
    cost_complete: bool = True
    report: str = ""
    reason: str = ""
    last_step: str = ""
    outside: bool = False  # proposed with text from a page, file or command output
    outside_source: str | None = None  # e.g. "github_issue", "github_pr"
    origin_session: str | None = None
    cleared: bool = False
    extra: dict = field(default_factory=dict)

    def public(self) -> dict:
        return asdict(self)


_COLUMNS = [f for f in Task.__dataclass_fields__]
_JSON = {"folders", "limits", "extra"}
_BOOL = {"cost_complete", "outside", "cleared"}


def own_folder(settings: Settings, task_id: str) -> Path:
    return settings.tasks_dir / task_id


def check_limits(settings: Settings, limits: dict | None) -> dict:
    """The task's limits, from the defaults plus what was given, within the configured bounds."""
    cfg = settings.tasks
    merged = cfg.defaults.model_dump()
    for key, value in (limits or {}).items():
        if key not in merged:
            raise TaskError(f"unknown limit: {key}")
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TaskError(f"the {key} limit must be a number")
        merged[key] = value
    if not 1 <= merged["minutes"] <= cfg.max_minutes:
        raise TaskError(f"the time limit must be between 1 and {cfg.max_minutes:g} minutes")
    if int(merged["steps"]) != merged["steps"] or not 1 <= merged["steps"] <= cfg.max_steps:
        raise TaskError(f"the step limit must be a whole number between 1 and {cfg.max_steps}")
    if not 0 <= merged["spend_usd"] <= cfg.max_spend_usd:
        raise TaskError(f"the spending cap must be between $0 and ${cfg.max_spend_usd:g}")
    merged["steps"] = int(merged["steps"])
    return TaskLimits(**merged).model_dump()


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def check_folders(settings: Settings, folders: list[str] | None) -> list[str]:
    """Extra folders a task may write to: inside Atlas's allowed folders, never denied or protected."""
    from ..safety.policy import _protected_paths

    folders = list(folders or [])
    if len(folders) > FOLDERS_MAX:
        raise TaskError(f"at most {FOLDERS_MAX} extra folders")
    roots = [Path(os.path.realpath(r)) for r in settings.allowed_roots()]
    denied = [Path(os.path.realpath(d)) for d in settings.deny_roots()]
    protected = [Path(os.path.realpath(p)) for p in _protected_paths(settings)]
    out: list[str] = []
    for raw in folders:
        if not isinstance(raw, str) or not raw.strip():
            raise TaskError("a folder must be a path")
        path = Path(os.path.realpath(os.path.expanduser(raw if os.path.isabs(os.path.expanduser(raw))
                                                       else str(settings.workspace / raw))))
        if not any(_within(path, r) for r in roots):
            raise TaskError(f"{raw} is outside the folders Atlas may use")
        if any(_within(path, d) or _within(d, path) for d in denied):
            raise TaskError(f"{raw} is on the deny list, or holds something that is")
        if not path.is_dir():
            raise TaskError(f"{raw} isn't an existing folder; create it first, or leave it out")
        from ..safety.policy import _folder_mode
        denied_rules = [Path(os.path.realpath(k)) for k, v in settings.policy.paths.items() if v == "deny"]
        if _folder_mode(path, settings.policy.paths) == "deny" or any(_within(d, path) for d in denied_rules):
            raise TaskError(f"{raw} is, or holds, a folder your settings deny")
        if any(_within(path, p) or _within(p, path) for p in protected):
            raise TaskError(f"{raw} is, or holds, a protected file (skills, memory, persona or logs)")
        if str(path) not in out:
            out.append(str(path))
    return out


def clean_text(value, limit: int, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TaskError(f"a task needs a {what}")
    value = " ".join(value.split()) if what == "title" else value.strip()
    if len(value) > limit:
        raise TaskError(f"the {what} is too long (at most {limit} characters)")
    return value


class TaskStore:
    """Thread-safe task records in SQLite."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.path = settings.tasks_db
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        with self._connect() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS tasks (id TEXT PRIMARY KEY, created REAL, data TEXT)")
            # Cross-process signals live in their own tables, never in the task
            # row: _save writes the whole row, so anything stored there could be
            # overwritten by the other process a moment later (a lost update).
            conn.execute(
                "CREATE TABLE IF NOT EXISTS task_stop_requests "
                "(task_id TEXT PRIMARY KEY, reason TEXT, requested_at REAL)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS task_announced "
                "(task_id TEXT PRIMARY KEY, announced_at REAL)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS task_end_deliveries "
                "(task_id TEXT, ended REAL, user_id INTEGER, delivered_at REAL, "
                "PRIMARY KEY (task_id, ended, user_id))"
            )
            # Migrate a deliveries table from before the ending was part of
            # the key: its rows were for the then-current ending, kept as 0.
            cols = [r[1] for r in conn.execute("PRAGMA table_info(task_end_deliveries)").fetchall()]
            if cols and "ended" not in cols:
                conn.execute(
                    "CREATE TABLE task_end_deliveries_new "
                    "(task_id TEXT, ended REAL, user_id INTEGER, delivered_at REAL, "
                    "PRIMARY KEY (task_id, ended, user_id))"
                )
                conn.execute(
                    "INSERT OR IGNORE INTO task_end_deliveries_new "
                    "(task_id, ended, user_id, delivered_at) "
                    "SELECT task_id, 0, user_id, delivered_at FROM task_end_deliveries"
                )
                conn.execute("DROP TABLE task_end_deliveries")
                conn.execute("ALTER TABLE task_end_deliveries_new RENAME TO task_end_deliveries")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS task_announcer_meta "
                "(key TEXT PRIMARY KEY, value TEXT)"
            )
            # Desktop notifications (phase 4c): one row per event already
            # notified, so a restart never repeats one.
            conn.execute(
                "CREATE TABLE IF NOT EXISTS notified "
                "(key TEXT PRIMARY KEY, notified_at REAL)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS task_dedup_keys "
                "(dedup_key TEXT PRIMARY KEY, task_id TEXT NOT NULL, created_at REAL NOT NULL)"
            )

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=30)
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _save(self, task: Task) -> Task:
        with self._lock, self._connect() as conn:
            conn.execute("INSERT OR REPLACE INTO tasks (id, created, data) VALUES (?, ?, ?)",
                         (task.id, task.created, json.dumps(task.public())))
        return task

    def _conditional_save(self, task: Task, expected_state: str, *, require_no_stop_request: bool = False) -> bool:
        """Write ``task`` only if the stored row is still in ``expected_state``
        (and, when asked, no stop request is pending). One conditional
        UPDATE in SQLite, so exactly one writer wins across processes and a
        stale snapshot never overwrites a row that has moved on. True when
        the write took effect."""
        with self._lock, self._connect() as conn:
            if require_no_stop_request:
                cur = conn.execute(
                    "UPDATE tasks SET data = ? WHERE id = ? "
                    "AND json_extract(data, '$.state') = ? "
                    "AND NOT EXISTS (SELECT 1 FROM task_stop_requests WHERE task_id = ?)",
                    (json.dumps(task.public()), task.id, expected_state, task.id),
                )
            else:
                cur = conn.execute(
                    "UPDATE tasks SET data = ? WHERE id = ? "
                    "AND json_extract(data, '$.state') = ?",
                    (json.dumps(task.public()), task.id, expected_state),
                )
            return cur.rowcount != 0

    def get(self, task_id: str) -> Task:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT data FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if row is None:
            raise KeyError(task_id)
        data = json.loads(row[0])
        return Task(**{k: data[k] for k in _COLUMNS if k in data})

    def list(self, include_cleared: bool = False) -> list[Task]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT data FROM tasks ORDER BY created").fetchall()
        tasks = [Task(**{k: v for k, v in json.loads(r[0]).items() if k in _COLUMNS}) for r in rows]
        return [t for t in tasks if include_cleared or not (t.cleared or t.state == "discarded")]

    def propose(self, title: str, goal: str, *, folders: list[str] | None = None, limits: dict | None = None,
                outside: bool = False, outside_source: str | None = None,
                origin_session: str | None = None, extra: dict | None = None) -> Task:
        task = Task(
            id=uuid.uuid4().hex[:12], title=clean_text(title, TITLE_MAX, "title"),
            goal=clean_text(goal, GOAL_MAX, "goal"), folders=check_folders(self.settings, folders),
            limits=check_limits(self.settings, limits), created=time.time(), outside=bool(outside),
            outside_source=outside_source, origin_session=origin_session, extra=dict(extra or {}),
        )
        return self._save(task)

    def propose_idempotent(
        self,
        dedup_key: str,
        title: str,
        goal: str,
        *,
        folders: list[str] | None = None,
        limits: dict | None = None,
        outside: bool = False,
        outside_source: str | None = None,
        origin_session: str | None = None,
        extra: dict | None = None,
    ) -> Task:
        """Create or return the existing task bound atomically to `dedup_key`."""
        cleaned_title = clean_text(title, TITLE_MAX, "title")
        cleaned_goal = clean_text(goal, GOAL_MAX, "goal")
        checked_folders = check_folders(self.settings, folders)
        checked_limits = check_limits(self.settings, limits)
        with self._lock, self._connect() as conn:
            existing_row = conn.execute(
                "SELECT t.data FROM task_dedup_keys d JOIN tasks t ON t.id = d.task_id WHERE d.dedup_key = ?",
                (dedup_key,),
            ).fetchone()
            if existing_row is not None:
                data = json.loads(existing_row[0])
                return Task(**{k: data[k] for k in _COLUMNS if k in data})
            now_ts = time.time()
            task = Task(
                id=uuid.uuid4().hex[:12],
                title=cleaned_title,
                goal=cleaned_goal,
                folders=checked_folders,
                limits=checked_limits,
                created=now_ts,
                outside=bool(outside),
                outside_source=outside_source,
                origin_session=origin_session,
                extra=dict(extra or {}),
            )
            try:
                conn.execute(
                    "INSERT INTO task_dedup_keys (dedup_key, task_id, created_at) VALUES (?, ?, ?)",
                    (dedup_key, task.id, now_ts),
                )
            except sqlite3.IntegrityError:
                winner_row = conn.execute(
                    "SELECT t.data FROM task_dedup_keys d JOIN tasks t ON t.id = d.task_id WHERE d.dedup_key = ?",
                    (dedup_key,),
                ).fetchone()
                if winner_row is None:
                    raise
                data = json.loads(winner_row[0])
                return Task(**{k: data[k] for k in _COLUMNS if k in data})
            conn.execute(
                "INSERT OR REPLACE INTO tasks (id, created, data) VALUES (?, ?, ?)",
                (task.id, task.created, json.dumps(task.public())),
            )
            return task

    # --- cross-process signals (their own tables; see __init__) --------------------------------------------

    def request_stop(self, task_id: str, reason: str = "Stopped from Telegram") -> None:
        """Ask the process that runs the task to stop it. Safe to call twice."""
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO task_stop_requests (task_id, reason, requested_at) VALUES (?, ?, ?)",
                (task_id, reason, time.time()),
            )

    def pending_stop_requests(self) -> list[str]:
        """Task ids with a stop waiting, oldest first."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT task_id FROM task_stop_requests ORDER BY requested_at, task_id"
            ).fetchall()
        return [r[0] for r in rows]

    def stop_request_reason(self, task_id: str) -> str | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT reason FROM task_stop_requests WHERE task_id = ?", (task_id,)
            ).fetchone()
        return row[0] if row else None

    def clear_stop_request(self, task_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM task_stop_requests WHERE task_id = ?", (task_id,))

    def is_announced(self, task_id: str) -> bool:
        """Whether the end of this task has already been announced."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT task_id FROM task_announced WHERE task_id = ?", (task_id,)
            ).fetchone()
        return row is not None

    def mark_announced(self, task_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO task_announced (task_id, announced_at) VALUES (?, ?)",
                (task_id, time.time()),
            )

    # --- end-message delivery, per task and per person ---------------------

    def _ending_key(self, task_id: str, ended) -> float:
        """The ended time that keys an announcement. When the caller did
        not give one, the task's current ended time (0 when it has none)."""
        if ended is not None:
            return float(ended)
        try:
            task = self.get(task_id)
        except KeyError:
            return 0.0
        return float(task.ended) if task.ended is not None else 0.0

    def is_delivered(self, task_id: str, ended_or_user, user_id: int | None = None) -> bool:
        """Whether this ending has already been sent to this person.
        Called as ``is_delivered(task_id, ended, user_id)``; the older
        two-argument form ``is_delivered(task_id, user_id)`` checks the
        task's current ending."""
        if user_id is None:
            ended, uid = None, int(ended_or_user)
        else:
            ended, uid = ended_or_user, int(user_id)
        key = self._ending_key(task_id, ended)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT task_id FROM task_end_deliveries "
                "WHERE task_id = ? AND ended = ? AND user_id = ?",
                (task_id, key, uid),
            ).fetchone()
        return row is not None

    def mark_delivered(self, task_id: str, ended_or_user, user_id: int | None = None) -> None:
        if user_id is None:
            ended, uid = None, int(ended_or_user)
        else:
            ended, uid = ended_or_user, int(user_id)
        key = self._ending_key(task_id, ended)
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO task_end_deliveries "
                "(task_id, ended, user_id, delivered_at) VALUES (?, ?, ?, ?)",
                (task_id, key, uid, time.time()),
            )

    def delivered_users(self, task_id: str, ended=None) -> set[int]:
        """People this ending has been sent to. Without ``ended``, every
        person any ending of this task was sent to."""
        with self._lock, self._connect() as conn:
            if ended is None:
                rows = conn.execute(
                    "SELECT user_id FROM task_end_deliveries WHERE task_id = ?", (task_id,)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT user_id FROM task_end_deliveries WHERE task_id = ? AND ended = ?",
                    (task_id, float(ended)),
                ).fetchall()
        return {int(r[0]) for r in rows}

    def has_announcer_started(self) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT value FROM task_announcer_meta WHERE key = 'started'"
            ).fetchone()
        return row is not None

    def mark_announcer_started(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO task_announcer_meta (key, value) VALUES ('started', ?)",
                (str(time.time()),),
            )

    # --- desktop notifications already sent (phase 4c) --------------------

    def is_notified(self, key: str) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT key FROM notified WHERE key = ?", (key,)
            ).fetchone()
        return row is not None

    def mark_notified(self, key: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO notified (key, notified_at) VALUES (?, ?)",
                (key, time.time()),
            )

    def clear_notified(self, key: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM notified WHERE key = ?", (key,))

    def update(self, task_id: str, **fields) -> Task:
        with self._lock:
            task = self.get(task_id)
            for key, value in fields.items():
                if key not in _COLUMNS or key == "id":
                    raise TaskError(f"unknown task field: {key}")
                setattr(task, key, value)
            return self._save(task)

    def start(self, task_id: str, *, folders: list[str] | None = None, limits: dict | None = None) -> Task:
        """The user's Start: the folders and limits they settled on, then the queue.
        Proposed -> queued is one conditional write across processes."""
        with self._lock:
            task = self.get(task_id)
            if task.state != "proposed":
                raise TaskError(f"this task is {task.state}, not waiting to be started")
            task.folders = check_folders(self.settings, task.folders if folders is None else folders)
            task.limits = check_limits(self.settings, task.limits if limits is None else limits)
            own_folder(self.settings, task.id).mkdir(parents=True, exist_ok=True)
            task.state = "queued"
            task.extra = {**(task.extra or {}), "queued_at": time.time()}  # the queue runs in Start order
            if not self._conditional_save(task, "proposed"):
                current = self.get(task_id)
                raise TaskError(f"this task is {current.state}, not waiting to be started")
            return task

    def claim(self, task_id: str) -> Task | None:
        """The runner's start: queued → running in one conditional step.
        None when it was stopped (or changed) meanwhile, or when a stop
        request is pending — exactly one of claim and a queued stop wins."""
        with self._lock:
            task = self.get(task_id)
            if task.state != "queued":
                return None
            task.state = "running"
            if not self._conditional_save(task, "queued", require_no_stop_request=True):
                return None
            return task

    def stop_queued(self, task_id: str, reason: str = "Stopped from Telegram") -> Task | None:
        """Queued → stopped in one conditional step. None when the task is
        no longer queued (the claim won, or it already ended)."""
        with self._lock:
            task = self.get(task_id)
            if task.state != "queued":
                return None
            task.state = "stopped"
            task.reason = reason
            task.ended = time.time()
            if not self._conditional_save(task, "queued"):
                return None
            return task

    def discard(self, task_id: str) -> Task:
        with self._lock:
            task = self.get(task_id)
            if task.state != "proposed":
                raise TaskError("only a proposed task can be discarded; stop it instead")
            task.state = "discarded"
            if not self._conditional_save(task, "proposed"):
                raise TaskError("only a proposed task can be discarded; stop it instead")
            return task

    def clear(self, task_id: str) -> Task:
        with self._lock:
            task = self.get(task_id)
            if task.state not in FINISHED:
                raise TaskError("only a finished task can be cleared from the list")
            task.cleared = True
            return self._save(task)

    def recover_after_restart(self) -> list[Task]:
        """Tasks that were running or waiting when Atlas stopped: stopped, and resumable by the user."""
        changed = []
        with self._lock:
            for task in self.list(include_cleared=True):
                if task.state in ("running", "waiting"):
                    task.state, task.reason, task.ended = "stopped", "Stopped by restart", time.time()
                    changed.append(self._save(task))
        return changed

    def resume(self, task_id: str, limits: dict | None = None) -> Task:
        """The user's Resume for a stopped task: back in the queue, same conversation, its limits or new ones.
        Stopped -> queued is one conditional write across processes."""
        with self._lock:
            task = self.get(task_id)
            if task.state != "stopped":
                raise TaskError(f"only a stopped task can be resumed (this one is {task.state})")
            if limits is not None:
                task.limits = check_limits(self.settings, limits)
            task.state, task.reason, task.ended = "queued", "", None
            task.extra = {**(task.extra or {}), "queued_at": time.time()}
            if not self._conditional_save(task, "stopped"):
                current = self.get(task_id)
                raise TaskError(f"only a stopped task can be resumed (this one is {current.state})")
            return task
