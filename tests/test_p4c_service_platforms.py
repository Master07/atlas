"""Phase 4c section 4: the Linux systemd user unit and the Windows Task
Scheduler entry (brief rules 1-6). The generated files are checked as text
on every OS, and the service managers are always faked.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from atlas.config import Settings


class FakeRunner:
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


def _settings(tmp_path: Path) -> Settings:
    return Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")


def _install(settings, runner, home, platform_name, **kw):
    from atlas.service.manage import install_service

    kw.setdefault("executable", "/opt/atlas/.venv/bin/python")
    kw.setdefault("euid", 1000)
    kw.setdefault("uid", 501)
    return install_service(settings, runner=runner, home=home,
                           platform_name=platform_name, **kw)


def _uninstall(settings, runner, home, platform_name):
    from atlas.service.manage import uninstall_service

    return uninstall_service(settings, runner=runner, home=home,
                             platform_name=platform_name, uid=501)


# --- Linux: a systemd --user unit ------------------------------------------------


def _unit_path(home: Path) -> Path:
    return home / ".config" / "systemd" / "user" / "atlas.service"


def test_linux_unit_is_a_per_user_unit_that_restarts_on_failure(tmp_path) -> None:
    settings = _settings(tmp_path)
    home = tmp_path / "home"
    runner = FakeRunner()
    _install(settings, runner, home, "linux")
    text = _unit_path(home).read_text(encoding="utf-8")
    assert 'ExecStart="/opt/atlas/.venv/bin/python" -m atlas service run' in text
    assert "Restart=on-failure" in text
    assert "RestartSec=30" in text
    assert "WantedBy=default.target" in text
    assert "WorkingDirectory=" in text
    assert "User=" not in text and "Group=" not in text
    assert "\\" not in _unit_path(home).name  # path handling through pathlib
    verbs = [c[2] for c in runner.calls if c[0] == "systemctl"]
    assert verbs[:3] == ["disable", "daemon-reload", "enable"]
    assert "--now" in runner.calls[0] and "--now" in runner.calls[2]


def test_linux_unit_quotes_paths_with_spaces(tmp_path) -> None:
    settings = Settings(workspace=tmp_path / "my ws", state_dir=tmp_path / "my state")
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home, "linux",
             executable="/home/Alex Smith/.venv/bin/python")
    text = _unit_path(home).read_text(encoding="utf-8")
    assert 'ExecStart="/home/Alex Smith/.venv/bin/python" -m atlas service run' in text
    assert f'WorkingDirectory="{settings.workspace}"' in text
    assert 'Environment=PATH="/home/Alex Smith/.venv/bin:' in text


def test_linux_unit_escapes_percent_quotes_and_backslashes(tmp_path) -> None:
    from atlas.service.linux import build_unit

    settings = _settings(tmp_path)
    text = build_unit(settings, executable='/opt/100%/we"ird\\bin/python')
    assert "100%%" in text  # a literal percent, not a systemd specifier
    assert '\\"' in text
    assert "\\\\" in text


def test_linux_unit_refuses_a_newline_in_a_path(tmp_path) -> None:
    from atlas.service.common import ServiceError
    from atlas.service.linux import build_unit

    settings = Settings(workspace=tmp_path / "ok\nExecStart=/bin/sh -c id",
                        state_dir=tmp_path / "state")
    with pytest.raises(ServiceError):
        build_unit(settings, executable="/opt/atlas/.venv/bin/python")
    home = tmp_path / "home"
    with pytest.raises(ServiceError):
        _install(settings, FakeRunner(), home, "linux")
    assert not _unit_path(home).exists()  # nothing was written


def test_linux_install_twice_leaves_one_unit(tmp_path) -> None:
    settings = _settings(tmp_path)
    home = tmp_path / "home"
    runner = FakeRunner()
    _install(settings, runner, home, "linux")
    _install(settings, runner, home, "linux")
    assert list((home / ".config" / "systemd" / "user").iterdir()) == [_unit_path(home)]


def test_linux_second_install_stops_the_old_process_before_writing(tmp_path) -> None:
    settings = _settings(tmp_path)
    home = tmp_path / "home"
    runner = FakeRunner()
    _install(settings, runner, home, "linux")
    _install(settings, runner, home, "linux")
    verbs = [c[2] for c in runner.calls if c[0] == "systemctl"]
    assert verbs == ["disable", "daemon-reload", "enable",
                     "disable", "daemon-reload", "enable"]
    assert all("--now" in c for c in runner.calls if c[0] == "systemctl" and c[2] in ("disable", "enable"))


def test_linux_install_refuses_root_and_non_loopback(tmp_path) -> None:
    from atlas.service.common import ServiceError

    home = tmp_path / "home"
    with pytest.raises(ServiceError):
        _install(_settings(tmp_path), FakeRunner(), home, "linux", euid=0)
    settings = _settings(tmp_path)
    settings.web.host = "0.0.0.0"
    with pytest.raises(ServiceError, match="web.host"):
        _install(settings, FakeRunner(), home, "linux")
    assert not _unit_path(home).exists()


def test_linux_status_and_uninstall(tmp_path) -> None:
    from atlas.service.common import manifest_path
    from atlas.service.manage import service_status

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    runner = FakeRunner()
    _install(settings, runner, home, "linux")
    runner.when(("systemctl", "--user", "is-active"), 0, "active")
    text = service_status(settings, runner=runner, home=home, platform_name="linux", uid=501)
    assert "installed" in text and "running" in text
    runner2 = FakeRunner()
    runner2.when(("systemctl", "--user", "is-active"), 3, "inactive")
    text = service_status(settings, runner=runner2, home=home, platform_name="linux", uid=501)
    assert "not running" in text
    _uninstall(settings, runner, home, "linux")
    assert not _unit_path(home).exists()
    assert not manifest_path(settings).exists()
    flat = [arg for call in runner.calls for arg in call]
    assert "disable" in flat and flat.count("daemon-reload") >= 2


# --- Windows: a Task Scheduler entry at logon -------------------------------------


def _xml_path(settings: Settings) -> Path:
    return settings.state_dir / "atlas-service-task.xml"


def test_windows_task_names_the_user_with_limited_rights(tmp_path) -> None:
    settings = _settings(tmp_path)
    home = tmp_path / "home"
    runner = FakeRunner()
    _install(settings, runner, home, "win32", username="alex")
    text = _xml_path(settings).read_text(encoding="utf-8")
    assert "LeastPrivilege" in text
    assert "alex" in text
    assert "LogonTrigger" in text
    assert "-m atlas service run" in text
    creates = [c for c in runner.calls if c[0] == "schtasks" and "/Create" in c]
    assert creates and "/XML" in creates[0] and "/F" in creates[0]


_WINDOWS_LIST_RUNNING = (
    "HostName: PC\n"
    "TaskName: \\Atlas\n"
    "Next Run Time: N/A\n"
    "Status: Running\n"
    "Logon Mode: Interactive only\n"
    "Last Run Time: 03/12/2026 09:00:00\n"
    "Last Result: 0\n"
    "Task To Run: C:\\atlas\\python.exe -m atlas service run\n"
    "Scheduled Task State: Enabled\n"
)
_WINDOWS_LIST_READY = _WINDOWS_LIST_RUNNING.replace("Status: Running", "Status: Ready")


def test_windows_status_not_running_is_not_counted_as_running(tmp_path) -> None:
    from atlas.service.manage import service_status

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    runner = FakeRunner()
    _install(settings, runner, home, "win32", username="alex")
    runner.when(("schtasks", "/Query"), 0, _WINDOWS_LIST_READY)
    text = service_status(settings, runner=runner, home=home, platform_name="win32", uid=501)
    assert "Background service: not running" in text


def test_windows_status_asks_for_a_structured_list_and_reads_it_exactly(tmp_path) -> None:
    from atlas.service.windows import status_windows

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    runner = FakeRunner()
    _install(settings, runner, home, "win32", username="alex")
    runner.calls.clear()
    runner.when(("schtasks", "/Query"), 0, _WINDOWS_LIST_RUNNING)
    installed, text = status_windows(settings, runner=runner)
    assert (installed, text) == (True, "running")
    assert runner.calls == [["schtasks", "/Query", "/TN", "Atlas", "/FO", "LIST", "/V"]]
    runner2 = FakeRunner()
    runner2.when(("schtasks", "/Query"), 0, _WINDOWS_LIST_READY)
    assert status_windows(settings, runner=runner2) == (True, "not running")


def test_windows_status_a_missing_task_is_not_running(tmp_path) -> None:
    from atlas.service.windows import status_windows

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    runner = FakeRunner()
    _install(settings, runner, home, "win32", username="alex")
    runner.when(("schtasks", "/Query"), 1,
                "ERROR: The system cannot find the file specified.")
    assert status_windows(settings, runner=runner) == (True, "not running")
    missing = _settings(tmp_path / "other")
    assert status_windows(missing, runner=FakeRunner()) == (False, "not running")


def test_windows_second_install_ends_the_old_task_before_creating(tmp_path) -> None:
    settings = _settings(tmp_path)
    home = tmp_path / "home"
    runner = FakeRunner()
    _install(settings, runner, home, "win32", username="alex")
    _install(settings, runner, home, "win32", username="alex")
    verbs = [next(a for a in c if a.startswith("/")) for c in runner.calls if c[0] == "schtasks"]
    assert verbs == ["/End", "/Create", "/Run", "/End", "/Create", "/Run"]


def test_windows_status_and_uninstall(tmp_path) -> None:
    from atlas.service.common import manifest_path
    from atlas.service.manage import service_status

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    runner = FakeRunner()
    _install(settings, runner, home, "win32", username="alex")
    runner.when(("schtasks", "/Query"), 0, _WINDOWS_LIST_RUNNING)
    text = service_status(settings, runner=runner, home=home, platform_name="win32", uid=501)
    assert "installed" in text and "running" in text
    _uninstall(settings, runner, home, "win32")
    assert not _xml_path(settings).exists()
    assert not manifest_path(settings).exists()
    deletes = [c for c in runner.calls if c[0] == "schtasks" and "/Delete" in c]
    assert deletes and "/F" in deletes[0]


def test_linux_repeat_install_replaces_the_running_managed_service(tmp_path) -> None:
    from atlas.service.common import hold_service_lock

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home, "linux")
    runner = FakeRunner()
    runner.when(("systemctl", "--user", "is-active"), 0, "active")
    with hold_service_lock(settings, role="service"):
        _install(settings, runner, home, "linux")
    assert _unit_path(home).exists()
    verbs = [c[2] for c in runner.calls if c[0] == "systemctl"]
    assert verbs == ["is-active", "disable", "daemon-reload", "enable"]


def test_linux_repeat_install_refuses_while_a_hand_started_atlas_runs(tmp_path) -> None:
    from atlas.service.common import ServiceError, hold_service_lock

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home, "linux")
    runner = FakeRunner()
    with hold_service_lock(settings, role="hand"):
        with pytest.raises(ServiceError, match="already running"):
            _install(settings, runner, home, "linux")
    assert runner.calls == []
    assert _unit_path(home).exists()


def test_windows_repeat_install_replaces_the_running_managed_service(tmp_path) -> None:
    from atlas.service.common import hold_service_lock

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home, "win32", username="alex")
    runner = FakeRunner()
    runner.when(("schtasks", "/Query"), 0,
                "HostName: PC\nTaskName: \\Atlas\nStatus: Running\n")
    with hold_service_lock(settings, role="service"):
        _install(settings, runner, home, "win32", username="alex")
    assert _xml_path(settings).exists()
    verbs = [next(a for a in c if a.startswith("/")) for c in runner.calls
             if c[0] == "schtasks"]
    assert verbs == ["/Query", "/End", "/Create", "/Run"]


def test_windows_repeat_install_refuses_while_a_hand_started_atlas_runs(tmp_path) -> None:
    from atlas.service.common import ServiceError, hold_service_lock

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home, "win32", username="alex")
    runner = FakeRunner()
    with hold_service_lock(settings, role="hand"):
        with pytest.raises(ServiceError, match="already running"):
            _install(settings, runner, home, "win32", username="alex")
    assert runner.calls == []
    assert _xml_path(settings).exists()


def test_windows_uninstall_ends_the_running_task_before_deleting_it(tmp_path) -> None:
    from atlas.service.common import manifest_path

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    runner = FakeRunner()
    _install(settings, runner, home, "win32", username="alex")
    runner.calls.clear()
    _uninstall(settings, runner, home, "win32")
    verbs = [next(a for a in c if a.startswith("/")) for c in runner.calls
             if c[0] == "schtasks"]
    assert verbs == ["/End", "/Delete"]  # ending comes first: deleting alone leaves it running
    assert not _xml_path(settings).exists()
    assert not manifest_path(settings).exists()


def test_windows_install_has_no_posix_root_refusal(tmp_path) -> None:
    # Root is a POSIX idea: the simulated refusal follows the platform being
    # installed for, not the OS the tests happen to run on.
    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home, "win32", euid=0, username="alex")
    assert _xml_path(settings).exists()


def test_linux_a_failed_write_leaves_the_old_service_running(tmp_path, monkeypatch) -> None:
    import atlas.service.linux as linux
    from atlas.service.common import ServiceError

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home, "linux")
    before = _unit_path(home).read_bytes()
    runner = FakeRunner()

    def boom(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(linux, "atomic_write", boom)
    with pytest.raises(ServiceError):
        _install(settings, runner, home, "linux")
    assert runner.calls == []  # the old service was never stopped
    assert _unit_path(home).read_bytes() == before


def test_linux_a_failed_replace_puts_the_old_service_back(tmp_path, monkeypatch) -> None:
    import os

    from atlas.service.common import ServiceError

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home, "linux")
    before = _unit_path(home).read_bytes()
    target = _unit_path(home)
    real_replace = os.replace

    def bad_replace(src, dst):
        if Path(dst) == target:
            raise OSError("replace failed")
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", bad_replace)
    runner = FakeRunner()
    with pytest.raises(ServiceError):
        _install(settings, runner, home, "linux")
    assert _unit_path(home).read_bytes() == before
    verbs = [c[2] for c in runner.calls if c[0] == "systemctl"]
    assert verbs == ["disable", "daemon-reload", "enable"]  # old one started again


def test_linux_a_failed_start_puts_the_old_file_back_and_starts_it(tmp_path) -> None:
    from atlas.service.common import ServiceError

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home, "linux")
    before = _unit_path(home).read_bytes()

    class FailFirstEnable(FakeRunner):
        def __init__(self) -> None:
            super().__init__()
            self.enables = 0

        def __call__(self, argv):
            argv = [str(a) for a in argv]
            if argv[:3] == ["systemctl", "--user", "enable"]:
                self.calls.append(argv)
                self.enables += 1
                return (1, "") if self.enables == 1 else (0, "")
            return super().__call__(argv)

    runner = FailFirstEnable()
    with pytest.raises(ServiceError):
        _install(settings, runner, home, "linux")
    assert _unit_path(home).read_bytes() == before
    verbs = [c[2] for c in runner.calls if c[0] == "systemctl"]
    assert verbs == ["disable", "daemon-reload", "enable",
                     "daemon-reload", "enable"]  # the second enable restarts the old one


def test_windows_a_failed_write_leaves_the_old_task_running(tmp_path, monkeypatch) -> None:
    import atlas.service.windows as windows
    from atlas.service.common import ServiceError

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home, "win32", username="alex")
    before = _xml_path(settings).read_bytes()
    runner = FakeRunner()

    def boom(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(windows, "atomic_write", boom)
    with pytest.raises(ServiceError):
        _install(settings, runner, home, "win32", username="alex")
    assert runner.calls == []  # the old task was never ended
    assert _xml_path(settings).read_bytes() == before


def test_windows_a_failed_replace_puts_the_old_task_back(tmp_path, monkeypatch) -> None:
    import os

    from atlas.service.common import ServiceError

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home, "win32", username="alex")
    before = _xml_path(settings).read_bytes()
    target = _xml_path(settings)
    real_replace = os.replace

    def bad_replace(src, dst):
        if Path(dst) == target:
            raise OSError("replace failed")
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", bad_replace)
    runner = FakeRunner()
    with pytest.raises(ServiceError):
        _install(settings, runner, home, "win32", username="alex")
    assert _xml_path(settings).read_bytes() == before
    verbs = [next(a for a in c if a.startswith("/")) for c in runner.calls
             if c[0] == "schtasks"]
    assert verbs == ["/End", "/Run"]  # old task started again, never re-created


def test_windows_a_failed_start_puts_the_old_file_back_and_starts_it(tmp_path) -> None:
    from atlas.service.common import ServiceError

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home, "win32", username="alex")
    before = _xml_path(settings).read_bytes()

    class FailFirstRun(FakeRunner):
        def __init__(self) -> None:
            super().__init__()
            self.runs = 0

        def __call__(self, argv):
            argv = [str(a) for a in argv]
            if argv[:2] == ["schtasks", "/Run"]:
                self.calls.append(argv)
                self.runs += 1
                return (1, "") if self.runs == 1 else (0, "")
            return super().__call__(argv)

    runner = FailFirstRun()
    with pytest.raises(ServiceError):
        _install(settings, runner, home, "win32", username="alex")
    assert _xml_path(settings).read_bytes() == before
    verbs = [next(a for a in c if a.startswith("/")) for c in runner.calls
             if c[0] == "schtasks"]
    assert verbs == ["/End", "/Create", "/Run", "/Create", "/Run"]


# --- review fixes: build before stopping, literal quoting -------------------
# security guard: a refused file never stops the service that is running


def test_linux_install_builds_the_unit_before_stopping_the_old_process(tmp_path) -> None:
    from atlas.config import Settings as AtlasSettings
    from atlas.service.common import ServiceError

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home, "linux")
    before = _unit_path(home).read_bytes()
    runner = FakeRunner()
    bad = AtlasSettings(workspace=tmp_path / "bad\nworkspace",
                        state_dir=settings.state_dir)
    with pytest.raises(ServiceError):
        _install(bad, runner, home, "linux")
    assert runner.calls == []  # disable never ran for a refused unit
    assert _unit_path(home).read_bytes() == before


def test_linux_unit_keeps_a_dollar_sign_literal(tmp_path) -> None:
    from atlas.service.linux import build_unit

    settings = _settings(tmp_path)
    text = build_unit(settings, executable="/opt/$HOME/python")
    assert "/opt/$$HOME/python" in text  # $$ is systemd's literal dollar, not a variable


def test_windows_install_refuses_a_newline_before_ending_the_old_task(tmp_path) -> None:
    from atlas.service.common import ServiceError

    settings = _settings(tmp_path)
    home = tmp_path / "home"
    _install(settings, FakeRunner(), home, "win32", username="alex")
    runner = FakeRunner()
    with pytest.raises(ServiceError):
        _install(settings, runner, home, "win32", username="al\nex")
    assert runner.calls == []  # /End never ran for a refused task file


def test_an_unknown_system_is_refused_without_its_internal_name(tmp_path) -> None:
    # security guard: nothing the user sees carries an internal name
    from atlas.service.common import ServiceError
    from atlas.service.manage import install_service

    with pytest.raises(ServiceError) as caught:
        install_service(_settings(tmp_path), runner=FakeRunner(), home=tmp_path / "home",
                        platform_name="plan9", executable="/opt/atlas/.venv/bin/python",
                        euid=1000, uid=501)
    assert "plan9" not in str(caught.value)
    assert "this system" in str(caught.value)


def test_windows_task_refuses_a_newline_in_a_path(tmp_path) -> None:
    from atlas.config import Settings as AtlasSettings
    from atlas.service.common import ServiceError
    from atlas.service.windows import build_task_xml

    bad = AtlasSettings(workspace=tmp_path / "bad\nworkspace",
                        state_dir=tmp_path / "state")
    with pytest.raises(ServiceError):
        build_task_xml(bad, executable="/opt/atlas/.venv/bin/python", username="alex")


# security guard (rule 3): no secrets in the unit or task file
# --- no secrets on either platform (rule 3) ----------------------------------------


def test_unit_and_task_hold_no_secrets(tmp_path, monkeypatch, _fake_keyring) -> None:
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "tok-HIDDENHIDDENHIDDEN99")
    _fake_keyring.set_password("atlas", "SOME_API_KEY", "key-HIDDENHIDDENHIDDEN")
    for platform_name in ("linux", "win32"):
        settings = _settings(tmp_path / platform_name)
        home = tmp_path / platform_name / "home"
        _install(settings, FakeRunner(), home, platform_name, username="alex")
        written = _unit_path(home) if platform_name == "linux" else _xml_path(settings)
        raw = written.read_bytes()
        assert b"tok-HIDDENHIDDENHIDDEN99" not in raw
        assert b"key-HIDDENHIDDENHIDDEN" not in raw
        assert b"ATLAS_WEB_TOKEN" not in raw


@pytest.mark.parametrize("platform_name", ["linux", "win32"])
def test_a_failed_replace_on_a_first_install_doesnt_claim_an_old_service(tmp_path, monkeypatch,
                                                                         platform_name) -> None:
    import os

    from atlas.service.common import ServiceError

    settings = _settings(tmp_path)
    home = tmp_path / "home"

    target = _unit_path(home) if platform_name == "linux" else _xml_path(settings)
    real_replace = os.replace

    def bad_replace(src, dst):
        if Path(dst) == target:
            raise OSError("replace failed")
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", bad_replace)
    with pytest.raises(ServiceError) as caught:
        _install(settings, FakeRunner(), home, platform_name)
    message = str(caught.value)
    assert "old" not in message
    assert "nothing was set to start at login" in message
