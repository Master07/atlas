"""`atlas service run`: one Atlas process in the background (phase 4c).

The cockpit runs in the main thread (with its background-task runner); the
scheduler runs as a background scheduler in the same process when jobs or
the heartbeat are on; the Telegram bot runs on its own thread and event
loop when it is set up; the desktop notifier watches alongside. If any
component dies, the whole process exits non-zero with a plain-English line,
and the service manager starts it again — never a half-running Atlas.
"""
from __future__ import annotations

import os
import sys
import threading
from pathlib import Path
from typing import Callable

from ..providers.errors import redact_secrets
from .common import (
    ALREADY_RUNNING,
    ServiceError,
    current_euid,
    hold_service_lock,
    log_path,
    loopback_problem,
)

_COMPONENT_NAMES = {
    "scheduler": "the scheduler",
    "telegram": "the Telegram bot",
    "notifier": "the desktop notifications",
}


class _Failure:
    """The first component failure: its name, and an event the main thread
    checks when the cockpit stops."""

    def __init__(self) -> None:
        self.event = threading.Event()
        self.component: str = ""

    def set(self, component: str) -> None:
        if not self.event.is_set():
            self.component = component
            self.event.set()


def _run_component(name: str, fn: Callable, settings, stop: threading.Event,
                   failure: _Failure) -> threading.Thread:
    def target() -> None:
        try:
            fn(settings, stop)
        except BaseException:  # noqa: BLE001 - any end (error, SystemExit, Ctrl-C in
            # this thread) is a dead component; only the fixed plain-English
            # line is ever logged, never the exception's own text, and nothing
            # escapes to Python's thread hook, which would print it unredacted
            failure.set(name)
            _interrupt_main()
            return
        if not stop.is_set():
            # Ending without an error is still ending: a scheduler or bot
            # that simply returns (how polling ends on SystemExit) must not
            # leave a half-running Atlas behind.
            failure.set(name)
            _interrupt_main()

    thread = threading.Thread(target=target, name=f"atlas-service-{name}", daemon=True)
    thread.start()
    return thread


def _interrupt_main() -> None:
    try:
        import _thread

        _thread.interrupt_main()  # stop the cockpit so the process can exit
    except Exception:  # noqa: BLE001 - the failure is recorded either way
        pass


def _web_main(settings) -> None:
    from ..interfaces.web import run_web

    def announce(port: int) -> None:
        print(f"Atlas cockpit: http://{settings.web.host}:{port} (no login token in this log)")

    # login_url=False: under the service, stdout is a log file on disk, so the
    # login URL with its token is never printed (rule 3).
    run_web(settings, login_url=False, on_listening=announce)


def _scheduler_main(settings, stop: threading.Event) -> None:
    from ..scheduler import build_scheduler

    scheduler = build_scheduler(settings, background=True)
    scheduler.start()
    try:
        # A background scheduler whose own thread has died is a dead
        # component: stop waiting so the return is treated as a failure.
        while not stop.wait(0.25):
            if not scheduler.running:
                return
    finally:
        if scheduler.running:
            scheduler.shutdown(wait=False)


def _telegram_main(settings, stop: threading.Event) -> None:
    from ..interfaces.telegram import build_application

    # stop_signals=None: not the main thread, so no signal handlers here.
    build_application(settings).run_polling(stop_signals=None)


def _ensure_log_file(settings) -> Path:
    """The service log exists before anything writes to it, owner-only on
    POSIX (rule 3). The service manager appends the process output to it."""
    path = log_path(settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        os.close(fd)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    else:
        path.touch(exist_ok=True)
    return path


def run_service(settings, *, web_fn: Callable | None = None,
                scheduler_fn: Callable | None = None,
                telegram_fn: Callable | None = None,
                notify_fn: Callable | None = None,
                notifier_interval: float = 3.0,
                euid: int | None = None) -> int:
    """Run the one background process. Returns the process exit code.

    The component functions are injectable so tests never start a real
    cockpit, scheduler or bot: ``web_fn(settings)`` blocks in the main
    thread; the others take ``(settings, stop)`` on their own threads.
    """
    if os.name != "nt" and hasattr(os, "geteuid"):
        effective_euid = current_euid() if euid is None else euid
        if effective_euid == 0:
            print("Don't run this as root (with sudo): Atlas runs at your login, "
                  "as yourself, not as root.")
            return 1
    problem = loopback_problem(settings)
    if problem is not None:
        print(redact_secrets(problem))
        return 1
    try:
        with hold_service_lock(settings):
            return _run_locked(settings, web_fn=web_fn, scheduler_fn=scheduler_fn,
                               telegram_fn=telegram_fn, notify_fn=notify_fn,
                               notifier_interval=notifier_interval)
    except ServiceError:
        print(ALREADY_RUNNING)
        return 1


def _run_locked(settings, *, web_fn, scheduler_fn, telegram_fn, notify_fn,
                notifier_interval: float) -> int:
    from ..providers.errors import (
        capture_log_state,
        install_log_redaction,
        restore_log_state,
        set_error_log,
    )

    _ensure_log_file(settings)
    # Log redaction and the error-log path are process-wide: undo them on the
    # way out so a caller (or a later test) keeps the logging it had.
    log_state = capture_log_state()
    install_log_redaction()
    set_error_log(Path(settings.state_dir) / "errors.log")
    try:
        return _run_locked_body(settings, web_fn=web_fn, scheduler_fn=scheduler_fn,
                                telegram_fn=telegram_fn, notify_fn=notify_fn,
                                notifier_interval=notifier_interval)
    finally:
        restore_log_state(log_state)


def _run_locked_body(settings, *, web_fn, scheduler_fn, telegram_fn, notify_fn,
                     notifier_interval: float) -> int:
    try:
        from ..secrets import register_known_secrets

        register_known_secrets(settings)
    except Exception:  # noqa: BLE001 - a locked keyring must not stop Atlas
        pass

    failure = _Failure()
    stop = threading.Event()
    threads: list[threading.Thread] = []
    code = 0
    cockpit_returned = False
    try:
        from ..scheduler import job_specs

        if scheduler_fn is not None or job_specs(settings):
            threads.append(_run_component("scheduler", scheduler_fn or _scheduler_main,
                                          settings, stop, failure))
        if telegram_fn is not None:
            threads.append(_run_component("telegram", telegram_fn, settings, stop, failure))
        else:
            from ..interfaces.telegram import validate_telegram

            if validate_telegram(settings) is None:
                threads.append(_run_component("telegram", _telegram_main, settings, stop, failure))

        if settings.notifications.desktop:
            from ..notifier import DesktopNotifier
            from ..tasks.store import TaskStore

            notifier = DesktopNotifier(settings, TaskStore(settings), notify_fn=notify_fn,
                                       interval=notifier_interval)
            threads.append(_run_component("notifier",
                                          lambda s, st: notifier.run(st),
                                          settings, stop, failure))

        (web_fn or _web_main)(settings)
        cockpit_returned = True
    except KeyboardInterrupt:
        pass  # Ctrl-C, or a dead component interrupting the main thread
    except Exception as exc:  # noqa: BLE001 - the cockpit itself stopped
        from ..providers.errors import report_unexpected

        report_unexpected(exc, "Atlas cockpit")
        print("Atlas stopped: the cockpit stopped working, so Atlas is stopping too. "
              "It will be started again by the service manager.")
        code = 1
    finally:
        stop.set()
    if cockpit_returned and not failure.event.is_set():
        # The cockpit simply returned: nobody asked it to stop, so this is
        # a failure the service manager should restart from, not a clean exit.
        print("Atlas stopped: the cockpit stopped working, so Atlas is stopping too. "
              "It will be started again by the service manager.")
        return 1
    if failure.event.is_set():
        name = _COMPONENT_NAMES.get(failure.component, failure.component)
        print(redact_secrets(
            f"Atlas stopped: {name} stopped working, so Atlas is stopping too. "
            "It will be started again by the service manager."))
        return 1
    return code
