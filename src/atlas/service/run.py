"""`atlas service run`: one Atlas process in the background (phase 4c).

The cockpit runs in the main thread (with its background-task runner); the
scheduler runs as a background scheduler in the same process when jobs or
the heartbeat are on; the Telegram bot runs on its own thread and event
loop when it is set up; the desktop notifier watches alongside. If any
component dies, the whole process exits non-zero with a plain-English line,
and the service manager starts it again — never a half-running Atlas.
"""
from __future__ import annotations

import inspect
import os
import threading
import time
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
    "connectors": "the connector checks",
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


def _accepts_kw(fn: Callable, name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    return any(
        p.name == name or p.kind == inspect.Parameter.VAR_KEYWORD
        for p in sig.parameters.values()
    )


def _call_component(fn: Callable, settings, stop: threading.Event, *, broker=None) -> None:
    try:
        sig = inspect.signature(fn)
        pos_count = sum(
            1
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        )
        has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
    except (TypeError, ValueError):
        pos_count, has_varargs = 2, False
    args = (settings, stop) if (has_varargs or pos_count >= 2) else (settings,)
    if broker is not None and _accepts_kw(fn, "broker"):
        fn(*args, broker=broker)
    else:
        fn(*args)


def _wait_if_suspended(settings, stop: threading.Event) -> bool:
    """Pause background work until resumed or stopped. Returns True if stopped."""
    from ..lifecycle.suspension import is_suspended

    while not stop.is_set() and is_suspended(settings):
        stop.wait(0.2)
    return stop.is_set()


def _run_component(name: str, fn: Callable, settings, stop: threading.Event,
                   failure: _Failure, *, broker=None, gate_suspension: bool = False) -> threading.Thread:
    def target() -> None:
        if gate_suspension and _wait_if_suspended(settings, stop):
            return
        try:
            _call_component(fn, settings, stop, broker=broker)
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


def _web_main(settings, *, broker=None) -> None:
    from ..interfaces.web import run_web

    def announce(port: int) -> None:
        print(f"Atlas cockpit: http://{settings.web.host}:{port} (no login token in this log)")

    # login_url=False: under the service, stdout is a log file on disk, so the
    # login URL with its token is never printed (rule 3).
    run_web(settings, login_url=False, on_listening=announce, broker=broker)


def scheduler_main(settings, stop: threading.Event, *, broker=None) -> None:
    """The scheduler part of the background process, on its own thread.

    It does: run the background scheduler until `stop` is set or its own
    thread dies (a return the caller treats as the part ending). It must
    never: leave a half-started scheduler's threads behind when starting
    fails. Named without a leading underscore because tests drive this
    part directly; it is still inside the package, not in `__init__`.
    """
    from ..scheduler import build_scheduler

    if _accepts_kw(build_scheduler, "broker"):
        scheduler = build_scheduler(settings, background=True, broker=broker)
    else:
        scheduler = build_scheduler(settings, background=True)
    # The scheduler runs its loop on its own thread, which the supervisor
    # thread below cannot see fail: a loop that raises leaves `running`
    # true and sends its raw text to Python's thread hook. Guard the loop
    # itself, so a death is recorded here with no text attached, and watch
    # the real thread's liveness as well as the `running` flag.
    loop_failed = threading.Event()
    real_loop = getattr(scheduler, "_main_loop", None)
    if callable(real_loop):
        def guarded_loop() -> None:
            try:
                real_loop()
            except BaseException:  # noqa: BLE001 - any death is a dead part;
                # only the fixed plain-English line is ever logged, never
                # the exception's own text, and nothing reaches the hook
                loop_failed.set()

        try:
            scheduler._main_loop = guarded_loop  # noqa: SLF001 - the loop
            # is the one place its thread's failure can be caught
        except Exception:  # noqa: BLE001 - liveness below still supervises it
            pass
    try:
        scheduler.start()
    except BaseException:
        # A start that half-started must not leave its threads behind.
        if scheduler.running:
            try:
                scheduler.shutdown(wait=False)
            except Exception:  # noqa: BLE001 - the start error is the one to report
                pass
        raise
    try:
        # A background scheduler whose own thread has died is a dead
        # component: stop waiting so the return is treated as a failure.
        while not stop.wait(0.25):
            if loop_failed.is_set():
                return
            if not scheduler.running:
                return
            thread = getattr(scheduler, "_thread", None)
            if thread is not None and not thread.is_alive():
                return
    finally:
        if scheduler.running:
            try:
                scheduler.shutdown(wait=False)
            except Exception:  # noqa: BLE001 - already stopping; the
                # recorded failure is the one the supervisor reports
                pass


def _telegram_main(settings, stop: threading.Event, *, broker=None) -> None:
    from ..interfaces.telegram import build_application

    # stop_signals=None: not the main thread, so no signal handlers here.
    build_application(settings, broker=broker).run_polling(stop_signals=None)


def _connector_main(
    settings,
    stop: threading.Event,
    *,
    check_fn: Callable,
    interval: float = 60.0,
    broker=None,
) -> None:
    """Supervise periodic connector health checks inside the single service process."""
    from ..lifecycle.suspension import is_suspended

    wait_s = max(0.01, float(interval))
    while not stop.is_set():
        if not is_suspended(settings):
            _call_component(check_fn, settings, stop, broker=broker)
        stop.wait(timeout=wait_s)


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
                connector_check_fn: Callable | None = None,
                connector_interval: float = 60.0,
                notify_fn: Callable | None = None,
                notifier_interval: float = 3.0,
                notifier_now_fn: Callable | None = None,
                euid: int | None = None) -> int:
    """Run the one background process. Returns the process exit code.

    It does: run the cockpit in this thread with the other parts alongside,
    behind the one-Atlas lock, and stop everything when any part ends.
    It refuses: to run as root, and to run when the cockpit address is not
    on this computer. It must never: print the login token, run a second
    Atlas alongside one that holds the lock, or leave a part running after
    it returns. The component functions are injectable so tests never start
    a real cockpit, scheduler or bot: ``web_fn(settings)`` blocks in the
    main thread; the others take ``(settings, stop)`` on their own threads.
    ``notifier_now_fn`` is the notifier's clock, so a test drives its
    ticks from one controlled moment instead of the wall clock. The
    ``euid`` seam reports who would run it (``-1`` where the system has
    no such id, as on Windows, so no root refusal applies there).
    """
    # Root is a POSIX idea: the current id is -1 where there is none, and an
    # injected id is honoured on every host so tests need no POSIX call.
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
        with hold_service_lock(settings, role="service"):
            return _run_locked(settings, web_fn=web_fn, scheduler_fn=scheduler_fn,
                               telegram_fn=telegram_fn,
                               connector_check_fn=connector_check_fn,
                               connector_interval=connector_interval,
                               notify_fn=notify_fn,
                               notifier_interval=notifier_interval,
                               notifier_now_fn=notifier_now_fn)
    except ServiceError:
        print(ALREADY_RUNNING)
        return 1


def _run_locked(settings, *, web_fn, scheduler_fn, telegram_fn,
                connector_check_fn, connector_interval: float, notify_fn,
                notifier_interval: float, notifier_now_fn=None) -> int:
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
                                telegram_fn=telegram_fn,
                                connector_check_fn=connector_check_fn,
                                connector_interval=connector_interval,
                                notify_fn=notify_fn,
                                notifier_interval=notifier_interval,
                                notifier_now_fn=notifier_now_fn)
    finally:
        restore_log_state(log_state)


def _run_locked_body(settings, *, web_fn, scheduler_fn, telegram_fn,
                     connector_check_fn, connector_interval: float, notify_fn,
                     notifier_interval: float, notifier_now_fn=None) -> int:
    try:
        from ..secrets import register_known_secrets

        register_known_secrets(settings)
    except Exception:  # noqa: BLE001 - a locked keyring must not stop Atlas
        pass
    try:
        from ..phone.access import disable_if_unsafe

        disable_if_unsafe(settings)
    except Exception:  # noqa: BLE001 - the check must not stop Atlas starting
        pass

    # A bot that is switched on but not ready is a part that cannot run:
    # say so and stop before anything starts, never run without it quietly.
    if telegram_fn is None and settings.telegram.enabled:
        from ..interfaces.telegram import validate_telegram

        problem = validate_telegram(settings)
        if problem is not None:
            print(redact_secrets(
                f"Atlas stopped: the Telegram bot is switched on but not ready. {problem}"))
            return 1

    from ..approvals import ApprovalBroker, ApprovalStore
    from ..lifecycle.suspension import is_suspended
    from ..tasks.store import TaskStore

    # Recover stale in-flight tasks immediately at startup; when restarted while suspended,
    # also stop queued tasks and hold background work until the owner resumes.
    task_store = TaskStore(settings)
    task_store.recover_after_restart()
    if is_suspended(settings):
        for task in task_store.list(include_cleared=True):
            if task.state == "queued":
                task_store.stop_queued(task.id, "Atlas was suspended")

    approval_store = ApprovalStore(settings)
    shared_broker = ApprovalBroker(
        timeout=settings.approval_timeout,
        log_path=settings.state_dir / "approvals.log",
        allow_mutations=tuple(settings.surfaces.allow_mutations),
        allow_security=tuple(settings.surfaces.allow_security),
        max_log_bytes=settings.log_max_bytes,
        settings=settings,
        store=approval_store,
    )

    failure = _Failure()
    stop = threading.Event()
    threads: list[threading.Thread] = []
    code = 0
    cockpit_returned = False
    cockpit_failed = False
    try:
        from ..scheduler import job_specs

        if scheduler_fn is not None or job_specs(settings):
            threads.append(_run_component("scheduler", scheduler_fn or scheduler_main,
                                          settings, stop, failure,
                                          broker=shared_broker, gate_suspension=True))
        if telegram_fn is not None:
            threads.append(_run_component("telegram", telegram_fn, settings, stop, failure,
                                          broker=shared_broker))
        elif not settings.telegram.enabled:
            pass  # not set up: no bot is expected, so none is started
        else:
            threads.append(_run_component("telegram", _telegram_main, settings, stop, failure,
                                          broker=shared_broker))
        if connector_check_fn is not None:
            threads.append(_run_component(
                "connectors",
                lambda s, st, *, broker=None: _connector_main(
                    s, st, check_fn=connector_check_fn, interval=connector_interval, broker=broker,
                ),
                settings,
                stop,
                failure,
                broker=shared_broker,
                gate_suspension=True,
            ))

        if settings.notifications.desktop or settings.notifications.phone:
            from ..notifier import DesktopNotifier
            from ..tasks.store import TaskStore

            # One notify_fn for every surface (the notifier's existing
            # seam): desktop where it's on, and the empty phone push
            # where that's on. The phone side ignores the text entirely.
            desktop_fn = notify_fn
            if desktop_fn is None and settings.notifications.desktop:
                from ..platform import notify as desktop_fn  # noqa: F811
            phone_fn = None
            if settings.notifications.phone:
                from ..phone.push import make_notify_fn

                phone_fn = make_notify_fn(settings, now_fn=notifier_now_fn)

            def fan_out(title: str, body: str) -> bool:
                done = False
                if settings.notifications.desktop and desktop_fn is not None:
                    try:
                        done = bool(desktop_fn(title, body)) or done
                    except Exception:  # noqa: BLE001 - one surface must not stop the other
                        pass
                if phone_fn is not None:
                    try:
                        done = bool(phone_fn(title, body)) or done
                    except Exception:  # noqa: BLE001 - one surface must not stop the other
                        pass
                return done

            notifier = DesktopNotifier(settings, TaskStore(settings), notify_fn=fan_out,
                                       now_fn=notifier_now_fn,
                                       interval=notifier_interval,
                                       phone_enabled=settings.notifications.phone)
            threads.append(_run_component("notifier",
                                          lambda s, st: notifier.run(st),
                                          settings, stop, failure))

        web_entry = web_fn or _web_main
        if _accepts_kw(web_entry, "broker"):
            web_entry(settings, broker=shared_broker)
        else:
            web_entry(settings)
        cockpit_returned = True
    except KeyboardInterrupt:
        pass  # Ctrl-C, or a dead component interrupting the main thread
    except Exception as exc:  # noqa: BLE001 - the cockpit itself stopped
        from ..providers.errors import report_unexpected

        report_unexpected(exc, "Atlas cockpit")
        print("Atlas stopped: the cockpit stopped working, so Atlas is stopping too. "
              "It will be started again by the service manager.")
        code = 1
    except BaseException:  # noqa: BLE001 - SystemExit and friends from the cockpit
        # Ending by raising SystemExit (or any other base exception) is still
        # the cockpit stopping: never let its own text or code escape as the
        # process result, and never leave the other parts running.
        cockpit_failed = True
        code = 1
    finally:
        stop.set()
        # No part is left running behind the return: every component is
        # asked to stop above, and given a short while to finish. A thread
        # that still ignores the ask is a daemon, so the process can exit;
        # it is never joined without a bound, which would hang the exit.
        deadline = time.monotonic() + 2.0
        for thread in threads:
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
    if cockpit_failed and not failure.event.is_set():
        print("Atlas stopped: the cockpit stopped working, so Atlas is stopping too. "
              "It will be started again by the service manager.")
        return 1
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
