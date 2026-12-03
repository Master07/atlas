"""Phase 4c section 3: `atlas service install|uninstall|status` on macOS
(brief rules 1-6), plus the whole-path test. A fake runner stands in for
launchctl: the real service manager is never called.
"""
from __future__ import annotations

import json
import os
import plistlib
import threading
from pathlib import Path

import pytest

from atlas.config import Settings

LABEL = "dev.atlas.agent"


class FakeRunner:
    """Records every service-manager call; answers from scripted prefixes."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.script: list[tuple[tuple[str, ...], tuple[int, str]]] = []

    def when(self, prefix: tuple[str, ...], code: int, out: str = "") -> None:
        self.script.append((prefix, (code, out)))

    def __call__(self, argv):
        argv = [str(a) for a in argv]
        self.calls.append(argv)
        for prefix, answer in self.script:
            if tuple(argv[: len(prefix)]) == prefix:
                return answer
        return 0, ""

    def verbs(self) -> list[str]:
        return [c[1] for c in self.calls if len(c) > 1 and c[0] == "launchctl"]


def _settings(tmp_path: Path) -> Settings:
    return Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")


@pytest.fixture(autouse=True)
def _run_as_an_ordinary_user(monkeypatch):
    """`service run` refuses root, and a CI container may run the tests as
    root: unless a test passes its own ``euid``, the service sees an ordinary
    user, so these tests don't depend on who runs them."""
    import atlas.service.run as service_run

    monkeypatch.setattr(service_run, "current_euid", lambda: 1000)


@pytest.fixture(autouse=True)
def _restore_logging_state():
    """The whole-path test runs the service, which installs log redaction
    and an error-log path; restore both (and the "atlas" logger) after."""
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


def _install(settings, runner, home, **kw):
    from atlas.service.manage import install_service

    kw.setdefault("platform_name", "darwin")
    kw.setdefault("executable", "/opt/atlas/.venv/bin/python")
    kw.setdefault("euid", 1000)
    kw.setdefault("uid", 501)
    kw.setdefault("which", lambda name: "/usr/bin/plutil")
    return install_service(settings, runner=runner, home=home, **kw)


def _plist_path(home: Path) -> Path:
    return home / "Library" / "LaunchAgents" / f"{LABEL}.plist"


# security guard (rule 1): the user only, never root
# --- the user only, never root (rule 1) ---------------------------------------


def test_install_as_root_refuses_and_writes_nothing(tmp_path) -> None:
    from atlas.service.common import ServiceError
    from atlas.service.manage import install_service

    runner = FakeRunner()
    home = tmp_path / "home"
    with pytest.raises(ServiceError, match="yourself"):
        _install(_settings(tmp_path), runner, home, euid=0)
    assert runner.calls == []
    assert not (home / "Library").exists()


def test_plist_is_a_per_user_agent_without_a_user_name(tmp_path) -> None:
    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)
    data = plistlib.loads(_plist_path(home).read_bytes())
    assert data["Label"] == LABEL
    assert data["ProgramArguments"] == ["/opt/atlas/.venv/bin/python", "-m", "atlas", "service", "run"]
    assert "UserName" not in data and "GroupName" not in data
    assert data["KeepAlive"] == {"SuccessfulExit": False}
    assert data["ThrottleInterval"] == 30
    assert data["RunAtLoad"] is True
    assert set(data.get("EnvironmentVariables", {})) <= {"PATH"}
    assert data["WorkingDirectory"] == str(settings.workspace)


# security guards (rules 2, 3): loopback only, no secrets in the file
# --- loopback only, and no secrets in the file (rules 2, 3) -------------------


def test_install_refuses_a_non_loopback_host(tmp_path) -> None:
    from atlas.service.common import ServiceError

    settings = _settings(tmp_path)
    settings.web.host = "0.0.0.0"
    home = tmp_path / "home"
    with pytest.raises(ServiceError, match="web.host"):
        _install(settings, FakeRunner(), home)
    assert not _plist_path(home).exists()


def test_install_allows_ipv6_loopback(tmp_path) -> None:
    settings = _settings(tmp_path)
    settings.web.host = "::1"
    _install(settings, FakeRunner(), home=tmp_path / "home")


def test_plist_holds_no_secret_name_or_value(tmp_path, monkeypatch, _fake_keyring) -> None:
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "tok-HIDDENHIDDENHIDDEN99")
    _fake_keyring.set_password("atlas", "SOME_API_KEY", "key-HIDDENHIDDENHIDDEN")
    home = tmp_path / "home"
    _install(_settings(tmp_path), FakeRunner(), home)
    raw = _plist_path(home).read_bytes()
    assert b"tok-HIDDENHIDDENHIDDEN99" not in raw
    assert b"key-HIDDENHIDDENHIDDEN" not in raw
    assert b"ATLAS_WEB_TOKEN" not in raw
    assert b"SOME_API_KEY" not in raw


def test_external_drive_python_warns_but_installs(tmp_path) -> None:
    home = tmp_path / "home"
    lines = _install(_settings(tmp_path), FakeRunner(), home,
                     executable="/Volumes/Drive/atlas/.venv/bin/python")
    assert any("external drive" in line for line in lines)
    assert _plist_path(home).exists()


# --- install is safe to repeat (rule 5) ----------------------------------------


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes only")
def test_install_twice_leaves_one_checked_file(tmp_path) -> None:
    settings = _settings(tmp_path)
    home = tmp_path / "home"
    runner = FakeRunner()
    _install(settings, runner, home)
    _install(settings, runner, home)
    agents = list((home / "Library" / "LaunchAgents").iterdir())
    assert agents == [_plist_path(home)]
    assert _plist_path(home).stat().st_mode & 0o777 == 0o644
    assert any(c[0] == "/usr/bin/plutil" and c[1] == "-lint" for c in runner.calls)
    verbs = runner.verbs()
    assert verbs == ["bootout", "bootstrap", "bootout", "bootstrap"]


def test_repeat_install_replaces_the_running_managed_service(tmp_path) -> None:
    from atlas.service.common import ServiceError, hold_service_lock

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)
    runner = FakeRunner()
    runner.when(("launchctl", "print"), 0, "pid = 4242\nstate = running")
    with hold_service_lock(settings, role="service"):
        lines = _install(settings, runner, home)
    assert _plist_path(home).exists()
    assert any("Wrote" in line for line in lines)
    # The manager was asked first, then the old agent was replaced.
    assert runner.verbs() == ["print", "bootout", "bootstrap"]


def test_repeat_install_refuses_while_a_hand_started_atlas_runs(tmp_path) -> None:
    from atlas.service.common import ServiceError, hold_service_lock

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)
    runner = FakeRunner()
    with hold_service_lock(settings, role="hand"):
        with pytest.raises(ServiceError, match="already running"):
            _install(settings, runner, home)
    assert runner.calls == []  # a hand-started Atlas is never replaced
    assert _plist_path(home).exists()


def test_manifest_records_what_install_wrote(tmp_path) -> None:
    from atlas.service.common import manifest_path

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)
    manifest = json.loads(manifest_path(settings).read_text(encoding="utf-8"))
    assert manifest["platform"] == "darwin"
    assert manifest["files"] == [str(_plist_path(home))]


# --- status tells the truth (rule 6) --------------------------------------------


def test_status_when_nothing_is_installed(tmp_path) -> None:
    from atlas.service.manage import service_status

    runner = FakeRunner()
    runner.when(("launchctl", "print"), 113, "Could not find service")
    text = service_status(_settings(tmp_path), runner=runner, home=tmp_path / "home",
                          platform_name="darwin", uid=501)
    assert "not installed" in text
    assert "not running" in text
    assert "http://127.0.0.1:8765" in text
    assert "service.log" in text
    assert "Could not find" not in text  # never raw service-manager output


def test_status_installed_and_running(tmp_path) -> None:
    from atlas.service.manage import service_status

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)
    runner = FakeRunner()
    runner.when(("launchctl", "print"), 0, "gui/501/dev.atlas.agent = {\n pid = 4242\n state = running\n}")
    text = service_status(settings, runner=runner, home=home, platform_name="darwin", uid=501)
    assert "installed" in text
    assert "running" in text and "4242" in text
    assert "gui/501" not in text


def test_status_installed_but_not_running(tmp_path) -> None:
    from atlas.service.manage import service_status

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)
    runner = FakeRunner()
    runner.when(("launchctl", "print"), 113, "")
    text = service_status(settings, runner=runner, home=home, platform_name="darwin", uid=501)
    assert "installed" in text and "not running" in text


def test_status_loaded_but_not_running_says_it_will_be_restarted(tmp_path) -> None:
    from atlas.service.manage import service_status

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)
    runner = FakeRunner()
    runner.when(("launchctl", "print"), 0, "state = waiting\nlast exit code = 1")
    text = service_status(settings, runner=runner, home=home, platform_name="darwin", uid=501)
    assert "set to start but not running right now (it will be restarted)" in text
    assert "Background service: running" not in text
    assert "service.log" in text  # it names the log to look at


def test_status_says_when_suspended(tmp_path) -> None:
    from atlas.lifecycle.suspension import suspend
    from atlas.service.manage import service_status

    settings = _settings(tmp_path)
    suspend(settings, "a status test", by="terminal")
    text = service_status(settings, runner=FakeRunner(), home=tmp_path / "home",
                          platform_name="darwin", uid=501)
    assert "suspended" in text.lower()


# security guard (rule 4): uninstall removes only what install wrote
# --- uninstall removes everything install wrote (rule 4) ------------------------


def _uninstall(settings, runner, home, **kw):
    from atlas.service.manage import uninstall_service

    kw.setdefault("platform_name", "darwin")
    kw.setdefault("uid", 501)
    return uninstall_service(settings, runner=runner, home=home, **kw)


def test_uninstall_removes_everything_install_wrote(tmp_path) -> None:
    from atlas.service.common import manifest_path

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    agents_dir = home / "Library" / "LaunchAgents"
    agents_dir.mkdir(parents=True)
    (agents_dir / "other.plist").write_text("someone else's", encoding="utf-8")
    before = sorted(p.name for p in agents_dir.iterdir())
    runner = FakeRunner()
    _install(settings, runner, home)
    lines = _uninstall(settings, runner, home)
    assert sorted(p.name for p in agents_dir.iterdir()) == before
    assert not manifest_path(settings).exists()
    assert any(str(_plist_path(home)) in line for line in lines)
    assert "bootout" in runner.verbs()


def test_uninstall_works_when_not_loaded_or_already_gone(tmp_path) -> None:
    settings = _settings(tmp_path)
    home = tmp_path / "home"
    runner = FakeRunner()
    runner.when(("launchctl", "bootout"), 3, "No such process")
    _install(settings, runner, home)
    _plist_path(home).unlink()  # the file is already gone
    _uninstall(settings, runner, home)  # no error
    _uninstall(settings, runner, home)  # and twice is fine


def test_uninstall_refuses_a_path_outside_the_expected_folders(tmp_path) -> None:
    from atlas.service.common import manifest_path

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)
    sentinel = home / ".ssh" / "x"
    sentinel.parent.mkdir(parents=True)
    sentinel.write_text("keep me", encoding="utf-8")
    manifest = json.loads(manifest_path(settings).read_text(encoding="utf-8"))
    manifest["files"] = [str(_plist_path(home)), str(sentinel)]
    manifest_path(settings).write_text(json.dumps(manifest), encoding="utf-8")
    _uninstall(settings, FakeRunner(), home)
    assert sentinel.read_text(encoding="utf-8") == "keep me"  # nothing outside was removed
    assert not _plist_path(home).exists()  # the real file still was


def test_uninstall_keeps_another_apps_agent_named_in_a_tampered_manifest(tmp_path) -> None:
    from atlas.service.common import manifest_path

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)
    other = home / "Library" / "LaunchAgents" / "other-app.plist"
    other.write_text("someone else's agent", encoding="utf-8")
    manifest = json.loads(manifest_path(settings).read_text(encoding="utf-8"))
    manifest["files"] = [str(other)]
    manifest_path(settings).write_text(json.dumps(manifest), encoding="utf-8")
    _uninstall(settings, FakeRunner(), home)
    assert other.read_text(encoding="utf-8") == "someone else's agent"


def test_uninstall_keeps_the_task_database_named_in_a_tampered_manifest(tmp_path) -> None:
    from atlas.service.common import manifest_path

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)
    database = settings.state_dir / "tasks.db"
    database.write_text("the task database", encoding="utf-8")
    manifest = json.loads(manifest_path(settings).read_text(encoding="utf-8"))
    manifest["files"] = [str(database)]
    manifest_path(settings).write_text(json.dumps(manifest), encoding="utf-8")
    _uninstall(settings, FakeRunner(), home)
    assert database.read_text(encoding="utf-8") == "the task database"


def test_uninstall_refuses_a_symlink_at_an_install_path(tmp_path) -> None:
    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)
    target = settings.state_dir / "elsewhere.txt"
    target.write_text("not Atlas's to remove", encoding="utf-8")
    _plist_path(home).unlink()
    _plist_path(home).symlink_to(target)
    _uninstall(settings, FakeRunner(), home)
    assert _plist_path(home).is_symlink()  # the link itself is kept too
    assert target.read_text(encoding="utf-8") == "not Atlas's to remove"


def test_uninstall_refuses_a_manifest_with_a_bad_file_list(tmp_path) -> None:
    from atlas.service.common import ServiceError, manifest_path

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)
    manifest = json.loads(manifest_path(settings).read_text(encoding="utf-8"))
    manifest["files"] = "dev.atlas.agent.plist"  # not a list: a record to refuse
    manifest_path(settings).write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ServiceError):
        _uninstall(settings, FakeRunner(), home)
    assert _plist_path(home).exists()  # nothing was removed


def test_uninstall_refuses_a_manifest_that_is_not_json(tmp_path) -> None:
    from atlas.service.common import ServiceError, manifest_path

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)
    manifest_path(settings).write_text("not json {", encoding="utf-8")
    with pytest.raises(ServiceError):
        _uninstall(settings, FakeRunner(), home)
    assert _plist_path(home).exists()  # nothing was removed


def test_uninstall_says_it_kept_the_log(tmp_path) -> None:
    settings = _settings(tmp_path)
    home = tmp_path / "home"
    runner = FakeRunner()
    _install(settings, runner, home)
    lines = _uninstall(settings, runner, home)
    log = settings.state_dir / "service.log"
    assert f"Kept the log at {log}; delete it if you don't need it." in lines


# --- review fixes: records, ordering and plain English ----------------------
# security guard: an unreadable record stops nothing and removes nothing


def test_status_still_answers_when_the_service_record_is_not_readable(tmp_path) -> None:
    from atlas.service.common import manifest_path
    from atlas.service.manage import service_status

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)
    manifest_path(settings).write_text("not json {", encoding="utf-8")
    runner = FakeRunner()
    runner.when(("launchctl", "print"), 113, "")
    text = service_status(settings, runner=runner, home=home,
                          platform_name="darwin", uid=501)
    assert "installed" in text
    assert "not running" in text


def test_uninstall_checks_the_record_before_stopping_the_service(tmp_path) -> None:
    from atlas.service.common import ServiceError, manifest_path

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)
    manifest = json.loads(manifest_path(settings).read_text(encoding="utf-8"))
    manifest["files"] = "dev.atlas.agent.plist"  # not a list
    manifest_path(settings).write_text(json.dumps(manifest), encoding="utf-8")
    runner = FakeRunner()
    with pytest.raises(ServiceError):
        _uninstall(settings, runner, home)
    assert runner.calls == []  # the running service was not stopped for a bad record
    assert _plist_path(home).exists()


def test_install_refuses_a_newline_in_the_workspace_before_stopping_the_old_service(
        tmp_path) -> None:
    from atlas.config import Settings as AtlasSettings
    from atlas.service.common import ServiceError

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)
    runner = FakeRunner()
    bad = AtlasSettings(workspace=tmp_path / "bad\nworkspace",
                        state_dir=settings.state_dir)
    with pytest.raises(ServiceError):
        _install(bad, runner, home)
    assert runner.calls == []  # the old service was not stopped for a refused file
    assert _plist_path(home).exists()


def test_a_failed_check_keeps_the_old_service_running(tmp_path) -> None:
    from atlas.service.common import ServiceError

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)

    class LintFails(FakeRunner):
        def __call__(self, argv):
            argv = [str(a) for a in argv]
            self.calls.append(argv)
            if argv[0] == "/usr/bin/plutil":
                return 1, "bad plist"
            return 0, ""

    runner = LintFails()
    with pytest.raises(ServiceError):
        _install(settings, runner, home)
    assert runner.verbs() == []  # bootout never ran, so the old service still runs
    assert _plist_path(home).exists()


def test_uninstall_keeps_a_file_whose_folder_is_a_link(tmp_path) -> None:
    settings = _settings(tmp_path)
    home = tmp_path / "home"
    runner = FakeRunner()
    _install(settings, runner, home)
    agents = home / "Library" / "LaunchAgents"
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / _plist_path(home).name).write_bytes(_plist_path(home).read_bytes())
    _plist_path(home).unlink()
    agents.rmdir()
    agents.symlink_to(elsewhere, target_is_directory=True)
    _uninstall(settings, runner, home)
    assert (elsewhere / _plist_path(home).name).exists()  # never follow a link


def test_uninstall_stops_the_service_for_this_machine_not_for_a_tampered_record(
        tmp_path, monkeypatch) -> None:
    import atlas.service.manage as manage

    monkeypatch.setattr(manage, "effective_platform", lambda: "darwin")
    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home)
    from atlas.service.common import manifest_path

    manifest = json.loads(manifest_path(settings).read_text(encoding="utf-8"))
    manifest["platform"] = "win32"  # a tampered record must not redirect the stop
    manifest_path(settings).write_text(json.dumps(manifest), encoding="utf-8")
    runner = FakeRunner()
    from atlas.service.manage import uninstall_service

    uninstall_service(settings, runner=runner, home=home, uid=501)
    assert runner.verbs() == ["bootout"]
    assert not any(call[0] == "schtasks" for call in runner.calls)


def test_the_service_manager_runner_reports_a_timeout_not_a_traceback(
        tmp_path, monkeypatch) -> None:
    # security guard: a hung service manager is a refusal, not an exception
    import subprocess

    import atlas.service.common as common

    def hang(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(cmd="launchctl", timeout=60)

    monkeypatch.setattr(common.subprocess, "run", hang)
    assert common.default_runner(["launchctl", "print", "gui/501/x"]) == (1, "")


def test_status_output_keeps_a_suspension_reason_as_plain_text(
        tmp_path, monkeypatch) -> None:
    # security guard: words the user typed are shown literally, never as markup
    from typer.testing import CliRunner

    from atlas.cli import app
    from atlas.lifecycle.suspension import suspend

    settings = _settings(tmp_path)
    suspend(settings, "paused [red]for a test[/red] now", by="terminal")
    monkeypatch.setattr("atlas.cli.load_settings", lambda: settings)
    result = CliRunner().invoke(app, ["service", "status"])
    assert result.exit_code == 0, result.output
    assert "[red]for a test[/red]" in result.output


# --- the whole path (brief section: Tests that must exist) ----------------------


def test_whole_path_install_status_run_notify_uninstall(tmp_path, monkeypatch) -> None:
    from atlas.service.manage import service_status
    from atlas.service.run import run_service
    from atlas.tasks.store import TaskStore

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    runner = FakeRunner()
    runner.when(("launchctl", "print"), 0, "pid = 4242\nstate = running")
    lines = _install(settings, runner, home)
    assert _plist_path(home).exists()
    assert any(c[1] == "bootstrap" for c in runner.calls if c[0] == "launchctl")
    assert "running" in service_status(settings, runner=runner, home=home,
                                       platform_name="darwin", uid=501)

    store = TaskStore(settings)
    task = store.propose("Whole path task", "do the whole path")
    # One controlled clock: the notifier inside the service and the task
    # ending both read it, so no timestamp in this test is wall-clock.
    clock_now = [1_700_000_000.0]

    def clock() -> float:
        return clock_now[0]

    sent: list = []
    sent_event = threading.Event()
    baseline_done = threading.Event()

    from atlas.notifier import DesktopNotifier

    real_tick = DesktopNotifier.tick

    def tick(notifier) -> int:
        result = real_tick(notifier)
        baseline_done.set()  # the first tick sets the notifier's baseline
        return result

    monkeypatch.setattr(DesktopNotifier, "tick", tick)

    def web_fn(s) -> None:
        assert baseline_done.wait(5)  # hang watchdog only, never a speed check
        clock_now[0] += 60.0  # the task ends after the notifier's baseline
        store.update(task.id, state="done", ended=clock())
        assert sent_event.wait(5)
        raise KeyboardInterrupt  # the user stops the cockpit: a clean exit

    def notify(title: str, body: str) -> bool:
        sent.append((title, body))
        sent_event.set()
        return True

    assert run_service(settings, web_fn=web_fn, notify_fn=notify,
                       notifier_interval=0.05, notifier_now_fn=clock) == 0
    assert len(sent) == 1
    assert "Whole path task" in sent[0][1]

    _uninstall(settings, runner, home)
    assert not _plist_path(home).exists()
