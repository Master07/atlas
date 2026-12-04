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
    """The title and body a notification may show.

    It does: mask the whole text first, then cut it (title 60, body 120),
    so a secret crossing the cut leaves no fragment the mask would no
    longer recognise. It must never: carry a report, a goal, step output,
    approval text, or a job's output — callers build it from Atlas's own
    words plus at most a task title (rule 7).
    """
    return redact_secrets(title)[:TITLE_MAX], redact_secrets(body)[:BODY_MAX]


class DesktopNotifier:
    """Desktop notifications for events in the background service.

    It does: on each `tick()`, send one notification per new event (a task
    finished or waiting, a job approval waiting, the monthly budget
    warning, a suspension). It refuses: to send anything when desktop
    notifications are switched off, and to send an event from before it
    started. It must never: repeat an event after a restart, or show a
    secret, a report, or other outside text. One pass is `tick()`; tests
    drive ticks and the clock directly, never the wall clock. Every
    outside effect has one injected seam: ``notify_fn`` hands a
    notification to the system, ``budget_status_fn`` reads the budget,
    and ``now_fn`` reads the clock.
    """

    def __init__(self, settings: Settings, store: TaskStore, *,
                 notify_fn: Callable[[str, str], bool] | None = None,
                 budget_status_fn: Callable | None = None,
                 now_fn: Callable[[], float] | None = None,
                 interval: float = 3.0,
                 phone_enabled: bool = False) -> None:
        self.settings = settings
        self.store = store
        # Phone pushes ride the same event seam (P5b): the service says
        # so here, so a desktop-only notifier keeps its old contract.
        self._phone_enabled = phone_enabled
        if notify_fn is None:
            from .platform import notify as platform_notify

            notify_fn = platform_notify
        self._notify = notify_fn
        self._budget_status = budget_status_fn or _real_budget_status
        self._now = now_fn or time.time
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
        # Recorded before the hand-off, even when it then fails or is
        # skipped: one event is never repeated, a missing program can't
        # spam the log, and a process that dies mid-hand-off can't make
        # the restarted service send it again.
        self.store.mark_notified(key)
        try:
            self._notify(safe_title, safe_body)
        except Exception:  # noqa: BLE001 - one failed notification must not stop the rest
            pass
        return 1

    def _waiting_jobs(self) -> list[dict]:
        """Scheduled approvals that are waiting, or none when the file cannot be read.

        A damaged file must not stop the budget warning or a suspension notice.
        """
        records, _ok = job_approvals.read_pending(self.settings)
        return records

    def _baseline(self, now: float) -> None:
        """The first tick: everything already waiting or pending is past."""
        self._started_at = now
        self._suspensions_at_start = suspension.status(self.settings).count
        for task in self.store.list(include_cleared=True):
            if task.state == "waiting":
                self.store.mark_notified(f"task-waiting:{task.id}")
        for record in self._waiting_jobs():
            self.store.mark_notified(f"job-approval:{record.get('id')}")

    # -- one pass ------------------------------------------------------------

    def tick(self) -> int:
        """Notify every new event once. Returns how many were sent.

        It refuses: to send anything when desktop notifications are off.
        It must never: send an event from before the notifier started, or
        one it has already recorded as sent.
        """
        if not self.settings.notifications.desktop and not self._phone_enabled:
            return 0
        now = self._now()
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
        for record in self._waiting_jobs():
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
        """Watch until ``stop`` is set. A failed pass is logged and the
        watching carries on; an ending by a base exception (for example
        SystemExit) is the notifier part dying, which the service treats
        as a dead part and stops for."""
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
