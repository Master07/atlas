"""Desktop notifications for background events (phase 4c).

Runs only inside `atlas service run`. Like a phone notification: a title and
one short line, built from Atlas's own words plus at most a task title —
never a report, a goal, step output, an approval's text or a job's output.
Every event is recorded in the task database's `notified` table before it
counts as sent, so a restart never repeats one, and events from before the
notifier started are never notified.
"""
from __future__ import annotations

import threading
import time
from typing import Callable

from . import job_approvals
from .config import Settings
from .lifecycle import suspension
from .lifecycle.triggers import budget_status as _real_budget_status
from .providers.errors import redact_secrets
from .tasks.store import FINISHED, TaskStore

TITLE_MAX = 60
BODY_MAX = 120

_FINISHED_TITLES = {
    "done": "Atlas: task done",
    "stopped": "Atlas: task stopped",
    "failed": "Atlas: task failed",
}


def build_notification(title: str, body: str) -> tuple[str, str]:
    """Mask the whole text first, then cut it, so a secret crossing the cut
    leaves no fragment the mask would no longer recognise (rule 7)."""
    return redact_secrets(title)[:TITLE_MAX], redact_secrets(body)[:BODY_MAX]


class DesktopNotifier:
    """One pass is `tick()`; tests drive ticks directly, never the clock."""

    def __init__(self, settings: Settings, store: TaskStore, *,
                 notify_fn: Callable[[str, str], bool] | None = None,
                 budget_status_fn: Callable | None = None,
                 interval: float = 3.0) -> None:
        self.settings = settings
        self.store = store
        if notify_fn is None:
            from .platform import notify as platform_notify

            notify_fn = platform_notify
        self._notify = notify_fn
        self._budget_status = budget_status_fn or _real_budget_status
        self.interval = interval
        self._started_at: float | None = None
        self._suspensions_at_start = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- one event ---------------------------------------------------------

    def _send(self, key: str, title: str, body: str) -> int:
        if self.store.is_notified(key):
            return 0
        safe_title, safe_body = build_notification(title, body)
        try:
            self._notify(safe_title, safe_body)
        except Exception:  # noqa: BLE001 - one failed notification must not stop the rest
            pass
        # Recorded even when the OS hand-off failed or was skipped, so one
        # event is never repeated and a missing program can't spam the log.
        self.store.mark_notified(key)
        return 1

    def _baseline(self, now: float) -> None:
        """The first tick: everything already waiting or pending is past."""
        self._started_at = now
        self._suspensions_at_start = suspension.status(self.settings).count
        for task in self.store.list(include_cleared=True):
            if task.state == "waiting":
                self.store.mark_notified(f"task-waiting:{task.id}")
        for record in job_approvals.list_pending(self.settings):
            self.store.mark_notified(f"job-approval:{record.get('id')}")

    # -- one pass ------------------------------------------------------------

    def tick(self) -> int:
        """Notify every new event once. Returns how many were sent."""
        if not self.settings.notifications.desktop:
            return 0
        now = time.time()
        if self._started_at is None:
            self._baseline(now)
        assert self._started_at is not None
        sent = 0
        for task in self.store.list(include_cleared=True):
            if task.state in FINISHED and not task.cleared:
                if task.ended is not None and task.ended >= self._started_at:
                    title = _FINISHED_TITLES.get(task.state, "Atlas: task finished")
                    sent += self._send(
                        f"task-finished:{task.id}:{task.ended}", title,
                        f"Task {task.state}: {task.title}")
            waiting_key = f"task-waiting:{task.id}"
            if task.state == "waiting":
                sent += self._send(waiting_key, "Atlas: task waiting",
                                   f"Task waiting for you: {task.title}")
            elif self.store.is_notified(waiting_key):
                self.store.clear_notified(waiting_key)  # that wait is over; the next one is new
        for record in job_approvals.list_pending(self.settings):
            sent += self._send(f"job-approval:{record.get('id')}", "Atlas: approval needed",
                               "A scheduled job is waiting for your OK.")
        try:
            budget = self._budget_status(self.settings)
        except Exception:  # noqa: BLE001 - a budget read must not stop the other checks
            budget = {}
        if budget.get("warn"):
            month = time.strftime("%Y-%m", time.localtime(now))
            sent += self._send(f"budget:{month}", "Atlas: budget warning",
                               "This month's spending is close to the budget.")
        current = suspension.status(self.settings)
        if current.suspended and current.count > self._suspensions_at_start:
            sent += self._send(f"suspension:{current.count}", "Atlas: suspended",
                               "Atlas is suspended. Nothing runs until you resume it.")
        return sent

    # -- the loop (only inside `atlas service run`) --------------------------

    def run(self, stop: threading.Event | None = None) -> None:
        stop = stop or self._stop
        while not stop.is_set():
            try:
                self.tick()
            except Exception as exc:  # noqa: BLE001 - one bad pass must not end the watching
                from .providers.errors import report_unexpected

                report_unexpected(exc, "desktop notifications")
            stop.wait(self.interval)

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self.run, name="atlas-notifier", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(2)
            self._thread = None
