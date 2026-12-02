"""The macOS tool sandbox profile may run the framework Python's inner program, and nothing more."""
import sys

from atlas.skills import runner_sandbox


def _profile(tmp_path, monkeypatch, with_app):
    prefix = tmp_path / 'Frameworks' / 'Python.framework' / 'Versions' / '3.12'
    (prefix / 'bin').mkdir(parents=True)
    exe = prefix / 'bin' / 'python3.12'
    exe.write_text('')
    host = tmp_path / 'toolhost.py'
    host.write_text('')
    app = prefix / 'Resources' / 'Python.app' / 'Contents' / 'MacOS' / 'Python'
    if with_app:
        app.parent.mkdir(parents=True)
        app.write_text('')
    monkeypatch.setattr(sys, 'platform', 'darwin')
    monkeypatch.setattr(sys, 'base_prefix', str(prefix))
    monkeypatch.setattr(sys, 'prefix', str(prefix))
    command, _, _ = runner_sandbox.sandbox_command([str(exe), '-I', '-S', str(host)], str(tmp_path))
    return command[2], str(app.resolve())


def test_framework_python_inner_program_may_start(tmp_path, monkeypatch):
    profile, app = _profile(tmp_path, monkeypatch, True)
    assert f'(allow process-exec (literal "{app}"))' in profile
    assert profile.count('process-exec') == 2  # the interpreter and that one inner program


def test_no_extra_program_when_python_has_no_inner_app(tmp_path, monkeypatch):
    profile, _ = _profile(tmp_path, monkeypatch, False)
    assert profile.count('process-exec') == 1
    assert 'allow network' not in profile and 'process-fork' not in profile


def test_start_up_allowances_are_narrow_and_names_exact(tmp_path, monkeypatch):
    profile, _ = _profile(tmp_path, monkeypatch, False)
    for need in ('(subpath "/usr/share/locale")', '(subpath "/private/var/db/timezone")', '(literal "/dev/dtracehelper")',
                 '(global-name "com.apple.system.notification_center")', '(ipc-posix-name "apple.shm.notification_center")'):
        assert need in profile
    assert '(allow mach-lookup)' not in profile and '(allow file-write*' not in profile.replace('(allow file-read* file-write* (subpath', '')
