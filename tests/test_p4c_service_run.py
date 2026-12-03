"""Phase 4c section 2: `atlas service run` (brief rules 2, 3, 9, 10).

Everything is faked: no real cockpit server, scheduler, Telegram bot or
service manager ever starts.
"""
from __future__ import annotations

import os
import threading
from pathlib import Path

import pytest

from atlas.config import Settings

ALREADY_RUNNING = "Atlas is already running in the background"


def _settings(tmp_path: Path, **kw) -> Settings:
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state", **kw)
    return settings


@pytest.fixture(autouse=True)
def _run_as_an_ordinary_user(monkeypatch):
    """`service run` refuses root, and a CI container may run the tests as
    root: unless a test passes its own ``euid``, the service sees an ordinary
    user, so these tests don't depend on who runs them."""
    import atlas.service.run as service_run

    monkeypatch.setattr(service_run, "current_euid", lambda: 1000)


@pytest.fixture(autouse=True)
def _restore_logging_state():
    """`run_service` installs log redaction and an error-log path; a later
    test in the same process must see the logging it had before."""
    import logging

    from atlas.providers.errors import capture_log_state, restore_log_state

    state = capture_log_state()
    atlas_logger = logging.getLogger("atlas")
    saved = (list(atlas_logger.handlers), atlas_logger.level,
             atlas_logger.propagate, list(atlas_logger.filters),
             atlas_logger.disabled)
    yield
    restore_log_state(state)
    atlas_logger.handlers = saved[0]
    atlas_logger.level = saved[1]
    atlas_logger.propagate = saved[2]
    atlas_logger.filters = saved[3]
    atlas_logger.disabled = saved[4]


def test_run_service_restores_the_logging_it_installed(tmp_path) -> None:
    import logging

    from atlas.providers.errors import capture_log_state, get_error_log
    from atlas.service.run import run_service

    state_before = capture_log_state()
    factory_before = logging.getLogRecordFactory()
    error_log_before = get_error_log()
    handlers_before = list(logging.getLogger("atlas").handlers)

    def web_fn(_settings) -> None:
        raise KeyboardInterrupt  # the user stopping the cockpit

    assert run_service(_settings(tmp_path), web_fn=web_fn) == 0
    assert logging.getLogRecordFactory() is factory_before
    assert get_error_log() == error_log_before
    assert capture_log_state() == state_before
    assert list(logging.getLogger("atlas").handlers) == handlers_before


# security guard (rule 2): loopback only
# --- loopback only (rule 2) ---------------------------------------------------


def test_service_run_refuses_a_non_loopback_host(tmp_path, capsys) -> None:
    from atlas.service.run import run_service

    settings = _settings(tmp_path)
    settings.web.host = "0.0.0.0"
    calls: list = []
    code = run_service(settings, web_fn=lambda s: calls.append(s))
    assert code == 1
    assert calls == []  # nothing started
    assert "web.host" in capsys.readouterr().out


def _stopped_by_the_user(_settings) -> None:
    raise KeyboardInterrupt  # Ctrl-C: a requested shutdown, exit 0


def test_service_run_allows_ipv6_loopback(tmp_path) -> None:
    from atlas.service.run import run_service

    settings = _settings(tmp_path)
    settings.web.host = "::1"
    assert run_service(settings, web_fn=_stopped_by_the_user) == 0


def test_service_run_refuses_to_run_as_root(tmp_path, capsys) -> None:
    # security guard: the root refusal, through the injected id on every host
    from atlas.service.common import service_lock_held
    from atlas.service.run import run_service

    settings = _settings(tmp_path)
    calls: list = []
    code = run_service(settings, web_fn=lambda s: calls.append(s), euid=0)
    assert code == 1
    assert calls == []  # nothing started
    assert "root" in capsys.readouterr().out
    assert not (settings.state_dir / "service.log").exists()  # not even the log
    assert service_lock_held(settings) is False  # and no lock was taken


# security guard (rule 9): one Atlas at a time
# --- one Atlas at a time (rule 9) ---------------------------------------------


def test_service_run_holds_the_lock_while_it_runs(tmp_path) -> None:
    from atlas.service.common import service_lock_held
    from atlas.service.run import run_service

    settings = _settings(tmp_path)
    seen: list[bool] = []

    def web_fn(s) -> None:
        seen.append(service_lock_held(s))
        raise KeyboardInterrupt  # the user stops the cockpit: a clean exit

    assert run_service(settings, web_fn=web_fn) == 0
    assert seen == [True]
    assert service_lock_held(settings) is False


def test_service_run_records_its_role_while_it_runs(tmp_path) -> None:
    from atlas.service.common import lock_owner
    from atlas.service.run import run_service

    settings = _settings(tmp_path)
    seen: list = []

    def web_fn(s) -> None:
        seen.append(lock_owner(s))
        raise KeyboardInterrupt  # the user stops the cockpit: a clean exit

    assert run_service(settings, web_fn=web_fn) == 0
    assert seen == ["service"]
    assert lock_owner(settings) is None  # the record goes with the run


def test_service_run_refuses_when_the_lock_is_held(tmp_path, capsys) -> None:
    from atlas._filelock import try_exclusive_lock
    from atlas.service.common import lock_path
    from atlas.service.run import run_service

    settings = _settings(tmp_path)
    calls: list = []
    with try_exclusive_lock(lock_path(settings)):
        code = run_service(settings, web_fn=lambda s: calls.append(s))
    assert code == 1
    assert calls == []
    assert ALREADY_RUNNING in capsys.readouterr().out


@pytest.mark.parametrize("command", ["web", "schedule", "telegram"])
def test_hand_started_commands_refuse_while_the_service_runs(tmp_path, monkeypatch, command) -> None:
    from typer.testing import CliRunner

    from atlas._filelock import try_exclusive_lock
    from atlas.cli import app
    from atlas.service.common import lock_path

    started: list = []
    monkeypatch.setattr("atlas.interfaces.web.run_web", lambda *a, **k: started.append("web"))
    monkeypatch.setattr("atlas.scheduler.run_scheduler", lambda *a, **k: started.append("schedule"))
    monkeypatch.setattr("atlas.interfaces.telegram.run_telegram", lambda *a, **k: started.append("telegram"))

    from atlas.config import load_settings

    settings = load_settings()
    with try_exclusive_lock(lock_path(settings)):
        result = CliRunner().invoke(app, [command])
    assert result.exit_code != 0
    assert ALREADY_RUNNING in result.output
    assert "atlas service status" in result.output
    assert started == []  # nothing started


@pytest.mark.parametrize("command", ["web", "schedule", "telegram"])
def test_hand_started_commands_hold_the_lock_for_their_whole_run(tmp_path, monkeypatch, command) -> None:
    from typer.testing import CliRunner

    from atlas.cli import app
    from atlas.config import JobConfig, Settings
    from atlas.service.common import service_lock_held

    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state",
                        jobs=[JobConfig(name="j", cron="0 8 * * *", instruction="do it")])
    monkeypatch.setattr("atlas.cli.load_settings", lambda: settings)
    held_during: list[bool] = []

    def fake(*_a, **_k) -> None:
        held_during.append(service_lock_held(settings))

    monkeypatch.setattr("atlas.interfaces.web.run_web", fake)
    monkeypatch.setattr("atlas.scheduler.run_scheduler", fake)
    monkeypatch.setattr("atlas.interfaces.telegram.run_telegram", fake)
    monkeypatch.setattr("atlas.interfaces.telegram.validate_telegram", lambda s: None)
    result = CliRunner().invoke(app, [command])
    assert result.exit_code == 0, result.output
    assert held_during == [True]  # held for the whole run, not just checked
    assert service_lock_held(settings) is False  # released when the command ends


class _FakeManagerRunner:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, argv):
        self.calls.append([str(a) for a in argv])
        return 0, ""


def test_install_refuses_while_another_atlas_holds_the_lock(tmp_path) -> None:
    from atlas._filelock import try_exclusive_lock
    from atlas.service.common import ServiceError, lock_path
    from atlas.service.manage import install_service

    settings = _settings(tmp_path)
    runner = _FakeManagerRunner()
    home = tmp_path / "home"
    with try_exclusive_lock(lock_path(settings)):
        with pytest.raises(ServiceError, match="already running"):
            install_service(settings, runner=runner, home=home, platform_name="darwin",
                            executable="/opt/atlas/.venv/bin/python", euid=1000, uid=501,
                            which=lambda name: None)
    assert runner.calls == []  # nothing was started
    assert not (home / "Library" / "LaunchAgents").exists()


def test_web_print_login_works_while_the_service_holds_the_lock(tmp_path, monkeypatch) -> None:
    from typer.testing import CliRunner

    from atlas._filelock import try_exclusive_lock
    from atlas.cli import app
    from atlas.service.common import lock_path

    settings = _settings(tmp_path)
    monkeypatch.setattr("atlas.cli.load_settings", lambda: settings)
    seen: dict = {}
    monkeypatch.setattr("atlas.interfaces.web.run_web",
                        lambda s, **kw: seen.update(kw))
    with try_exclusive_lock(lock_path(settings)):
        result = CliRunner().invoke(app, ["web", "--print-login"])
    assert result.exit_code == 0, result.output
    assert seen.get("print_login") is True  # it only prints the link; no server starts


def test_python_m_atlas_is_the_service_entry(tmp_path) -> None:
    """The service files start Atlas as `-m atlas service run`, so that
    entry has to work (checked through a real child process)."""
    import subprocess
    import sys

    env = dict(os.environ)
    env["HOME"] = str(tmp_path)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent / "src")
    env["PYTHON_KEYRING_BACKEND"] = "keyring.backends.null.Keyring"
    result = subprocess.run([sys.executable, "-m", "atlas", "--help"],
                            capture_output=True, text=True, timeout=30, env=env)
    assert result.returncode == 0, result.stderr
    assert "service" in result.stdout


# security guard (rule 3): no token in the log
# --- no token in what the service logs (rule 3) -------------------------------


def test_service_run_never_prints_the_login_token(tmp_path, monkeypatch, capsys) -> None:
    import socket
    from types import SimpleNamespace

    import uvicorn

    from atlas.interfaces import web
    from atlas.providers.errors import register_secret
    from atlas.service.run import run_service

    secret = "tok-FAKEFAKEFAKEFAKEFAKE1234"
    register_secret(secret)
    monkeypatch.setenv("ATLAS_WEB_TOKEN", secret)
    auth = SimpleNamespace(token=secret)
    monkeypatch.setattr(web, "build_app",
                        lambda settings: SimpleNamespace(state=SimpleNamespace(auth=auth)))

    class Socket:
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            pass

        def bind(self, _address):
            pass

        def getsockname(self):
            return ("127.0.0.1", 8765)

    class Server:
        def __init__(self, _config):
            pass

        def run(self, sockets):
            raise KeyboardInterrupt  # the user stopping the cockpit

    monkeypatch.setattr(socket, "socket", lambda *_a: Socket())
    monkeypatch.setattr(uvicorn, "Server", Server)

    settings = _settings(tmp_path)
    assert run_service(settings) == 0
    out = capsys.readouterr().out
    assert secret not in out
    assert "token=" not in out
    assert "8765" in out  # the cockpit address, without the token


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes only")
def test_service_log_file_is_owner_only(tmp_path) -> None:
    from atlas.service.run import run_service

    settings = _settings(tmp_path)
    assert run_service(settings, web_fn=_stopped_by_the_user) == 0
    log = settings.state_dir / "service.log"
    assert log.exists()
    assert log.stat().st_mode & 0o777 == 0o600


# --- a dead component stops the process (rule 10) -----------------------------


def _blocking_web(_settings) -> None:
    threading.Event().wait(10)


@pytest.mark.parametrize("ending", ["return", "systemexit", "keyboardinterrupt"])
@pytest.mark.parametrize("which", ["scheduler_fn", "telegram_fn"])
def test_a_component_that_ends_without_an_error_stops_the_service(
        tmp_path, capsys, which, ending) -> None:
    from atlas.service.run import run_service

    secret = "tok-SECRETSECRETSECRET"

    def dead(_settings, _stop) -> None:
        if ending == "return":
            return
        if ending == "systemexit":
            raise SystemExit(secret)
        raise KeyboardInterrupt(secret)

    settings = _settings(tmp_path)
    code = run_service(settings, web_fn=_blocking_web, **{which: dead})
    assert code == 1
    captured = capsys.readouterr()
    assert "stopped" in captured.out
    assert secret not in captured.out
    assert secret not in captured.err  # the thread hook must not print it either


def test_the_cockpit_returning_without_a_stop_request_exits_non_zero(tmp_path, capsys) -> None:
    from atlas.service.run import run_service

    settings = _settings(tmp_path)
    assert run_service(settings, web_fn=lambda s: None) == 1
    assert "cockpit" in capsys.readouterr().out


def test_a_dead_background_scheduler_thread_ends_the_scheduler(tmp_path, monkeypatch) -> None:
    import atlas.scheduler as scheduler_mod
    from atlas.service.run import scheduler_main

    class FakeScheduler:
        running = False

        def start(self) -> None:
            self.running = True
            self.running = False  # its background thread died at once

        def shutdown(self, wait: bool = False) -> None:
            pass

    monkeypatch.setattr(scheduler_mod, "build_scheduler", lambda s, background=True: FakeScheduler())
    stop = threading.Event()
    thread = threading.Thread(target=scheduler_main, args=(_settings(tmp_path), stop))
    thread.start()
    thread.join(5)  # hang watchdog only
    assert not thread.is_alive()


# --- review fixes: every way the cockpit can end ---------------------------
# security guard: a cockpit ending with SystemExit must not leak its text


def test_the_cockpit_ending_with_systemexit_stops_the_service_without_showing_its_text(
        tmp_path, capsys) -> None:
    from atlas.service.run import run_service

    secret = "tok-SECRETSECRETSECRET"

    def web_fn(_settings) -> None:
        raise SystemExit(secret)

    settings = _settings(tmp_path)
    assert run_service(settings, web_fn=web_fn) == 1
    captured = capsys.readouterr()
    assert "cockpit" in captured.out
    assert secret not in captured.out
    assert secret not in captured.err


def test_the_cockpit_ending_with_systemexit_zero_is_still_a_failure(tmp_path) -> None:
    from atlas.service.run import run_service

    def web_fn(_settings) -> None:
        raise SystemExit(0)

    assert run_service(_settings(tmp_path), web_fn=web_fn) == 1


def test_component_threads_are_stopped_before_the_service_returns(tmp_path) -> None:
    import time

    from atlas.service.run import run_service

    exited: list[bool] = []

    def scheduler_fn(_settings, stop) -> None:
        stop.wait(5)
        time.sleep(0.2)  # finishing up after being asked to stop
        exited.append(True)

    settings = _settings(tmp_path)
    assert run_service(settings, web_fn=_stopped_by_the_user,
                       scheduler_fn=scheduler_fn) == 0
    assert exited == [True]  # no component still running behind the return


def test_telegram_set_up_but_not_ready_stops_the_service_before_anything_starts(
        tmp_path, capsys) -> None:
    from atlas.service.run import run_service

    settings = _settings(tmp_path)
    settings.telegram.enabled = True  # set up, but no token or allowed users
    started: list = []
    code = run_service(settings, web_fn=lambda s: started.append(s))
    assert code == 1
    assert started == []  # a half-running Atlas (cockpit without its bot) never starts
    assert "Telegram" in capsys.readouterr().out


def test_a_dead_scheduler_loop_ends_the_scheduler_without_showing_its_text(
        tmp_path, monkeypatch) -> None:
    import atlas.scheduler as scheduler_mod
    from apscheduler.schedulers.background import BackgroundScheduler
    from atlas.service.run import scheduler_main

    secret = "FAKE-SECRET-IN-SCHEDULER"
    scheduler = BackgroundScheduler()

    def die() -> None:
        raise RuntimeError(secret)

    scheduler._main_loop = die  # the scheduler's own thread dies at once
    monkeypatch.setattr(scheduler_mod, "build_scheduler",
                        lambda s, background=True: scheduler)
    hook_calls: list = []
    monkeypatch.setattr(threading, "excepthook", lambda args: hook_calls.append(args))
    thread = threading.Thread(target=scheduler_main,
                              args=(_settings(tmp_path), threading.Event()),
                              daemon=True)
    thread.start()
    thread.join(5)  # hang watchdog only
    assert not thread.is_alive()  # its death is a component failure, not a wait
    assert hook_calls == []  # the raw text never reaches the thread hook
    assert all(secret not in str(call) for call in hook_calls)


def test_a_dead_scheduler_loop_stops_the_service_without_showing_its_text(
        tmp_path, monkeypatch, capsys) -> None:
    import _thread

    import atlas.scheduler as scheduler_mod
    from apscheduler.schedulers.background import BackgroundScheduler
    from atlas.service.run import run_service, scheduler_main

    secret = "FAKE-SECRET-IN-SCHEDULER"
    scheduler = BackgroundScheduler()

    def die() -> None:
        raise RuntimeError(secret)

    scheduler._main_loop = die
    monkeypatch.setattr(scheduler_mod, "build_scheduler",
                        lambda s, background=True: scheduler)
    fired = threading.Event()

    def _watchdog() -> None:
        fired.set()
        _thread.interrupt_main()

    def web(_settings) -> None:
        import time

        while True:  # a server loop, woken at once by the stop interrupt
            time.sleep(0.05)

    timer = threading.Timer(8, _watchdog)
    timer.start()
    try:
        code = run_service(_settings(tmp_path), web_fn=web,
                           scheduler_fn=scheduler_main)
    finally:
        timer.cancel()
    assert not fired.is_set(), "the service did not stop when the scheduler died"
    assert code == 1
    captured = capsys.readouterr()
    assert "scheduler" in captured.out
    assert secret not in captured.out
    assert secret not in captured.err


def test_a_scheduler_that_fails_to_start_is_shut_down_if_it_is_running(
        tmp_path, monkeypatch) -> None:
    import atlas.scheduler as scheduler_mod
    from atlas.service.run import scheduler_main

    shutdown: list[bool] = []

    class FakeScheduler:
        running = False

        def start(self) -> None:
            self.running = True
            raise RuntimeError("could not start")

        def shutdown(self, wait: bool = False) -> None:
            shutdown.append(True)
            self.running = False

    monkeypatch.setattr(scheduler_mod, "build_scheduler",
                        lambda s, background=True: FakeScheduler())
    with pytest.raises(RuntimeError):
        scheduler_main(_settings(tmp_path), threading.Event())
    assert shutdown == [True]


@pytest.mark.parametrize("which", ["scheduler_fn", "telegram_fn"])
def test_a_dead_component_stops_the_service(tmp_path, capsys, which) -> None:
    from atlas.service.run import run_service

    def dead(_settings, _stop) -> None:
        raise RuntimeError("it broke")

    settings = _settings(tmp_path)
    kwargs = {"web_fn": _blocking_web, which: dead}

    # Hang watchdog only (not a speed check), portable on every host: the
    # blocking cockpit would otherwise hold the run for 10 s. The service
    # runs in the main thread, as in production, so a timer thread bounds
    # it by interrupting that thread; firing at all means it hung.
    import _thread

    fired = threading.Event()

    def _watchdog() -> None:
        fired.set()
        _thread.interrupt_main()

    timer = threading.Timer(8, _watchdog)
    timer.start()
    try:
        code = run_service(settings, **kwargs)
    finally:
        timer.cancel()
    assert not fired.is_set(), "the service did not stop when a component died"
    assert code == 1
    out = capsys.readouterr().out
    assert "stopped" in out
    assert "it broke" not in out  # a plain-English line, never the error's own text
