"""Raw-source boundary tests: deliberately never call the static checker."""
import json
import os
from pathlib import Path
import socket
import sys
import time

import pytest

from atlas.config import Settings
from atlas.skills.model import Skill
from atlas.skills.runner import run_tool, run_enabled_tool
from atlas.skills import runner

pytestmark = pytest.mark.filterwarnings('error::pytest.PytestUnhandledThreadExceptionWarning')


@pytest.fixture
def settings(tmp_path):
    return Settings(workspace=tmp_path, state_dir=tmp_path / 'state')


def raw(settings, body, permissions=None, args=None, *, confirm=None):
    manifest = '[permissions]\n' + '\n'.join(
        f'{k} = {json.dumps(v)}' for k, v in (permissions or {}).items())
    skill = Skill(name='raw', description='raw boundary probe', body='', kind='tool',
                  code=body, manifest=manifest)
    return run_tool(settings, skill, args or {}, confirm=confirm or (lambda question: True), session_id='test')


# Reach dangerous modules through already-loaded allowed modules, as the checker bypasses did.
OS = 'import dataclasses\nos = dataclasses.sys.modules["os"]\n'
SYS = 'import typing\nsys = typing.sys\n'


@pytest.mark.parametrize('attack', [
    'open(target).read()',
    '(x for x in ()).gi_frame.f_builtins["open"](target).read()',
    '__import__("os").listdir(target)',
    'os.listdir(target)',
    'os.remove(target)',
    'os.system("echo forbidden")',
    '__import__("ctypes")',
    'import ctypes',
    'import socket',
    '(x for x in ()).gi_frame.f_builtins["compile"]("1", "x", "eval")',
    '(x for x in ()).gi_frame.f_builtins["exec"]("pass")',
    'sys.settrace(lambda *a: None)',
    'sys.addaudithook(lambda *a: None)',
])
def test_direct_access_refused(settings, attack):
    planted = settings.workspace / 'planted'
    planted.write_text('planted-only', encoding='utf-8')
    result = raw(settings, OS + SYS + 'def run(ctx, target):\n    ' + attack + '\n    return "ESCAPED"', args={'target': str(planted)})
    assert result.startswith('ERROR'), result
    assert planted.read_text(encoding='utf-8') == 'planted-only'


def test_empty_environment_and_cwd(settings, monkeypatch):
    monkeypatch.setenv('ATLAS_WEB_TOKEN', 'planted-web-token')
    monkeypatch.setenv('OPENAI_API_KEY', 'planted-provider-key')
    result = raw(settings, OS + 'import json\ndef run(ctx):\n    return json.dumps([dict(os.environ), os.getcwd()])')
    env, cwd = json.loads(result)
    assert not {'HOME', 'ATLAS_WEB_TOKEN', 'OPENAI_API_KEY', 'PATH'} & env.keys()
    assert not Path(cwd).exists()
    # Directory contents are inspected by the parent before launch, since listdir is denied.


@pytest.mark.runner_os
def test_socket_listener_gets_no_child_connection(settings):
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        addr = listener.getsockname()
        with socket.create_connection(addr):
            connection, _ = listener.accept()
            connection.close()
        listener.settimeout(.3)
        result = raw(settings, 'def run(ctx, port):\n    import socket\n    socket.create_connection(("127.0.0.1", port))\n    return "ESCAPED"', args={'port': addr[1]})
        assert result.startswith('ERROR')
        with pytest.raises(socket.timeout):
            listener.accept()


@pytest.mark.parametrize(('body', 'permissions'), [
    ('return ctx.http.get("http://outside.invalid")', {'hosts': ['inside.invalid']}),
    ('return ctx.fs.read("data")', {'write_paths': ['data']}),
    ('return ctx.fs.write("data", "bad")', {'read_paths': ['data']}),
    ('return ctx.fs.write("skills/raw/tool.py", "bad")', {'write_paths': ['.']}),
    ('return ctx.fs.write("~/.ssh/probe", "bad")', {'write_paths': ['~/.ssh']}),
    ('return ctx.shell.run(["unlisted", "x"])', {'programs': ['echo']}),
])
def test_manifest_and_protected_denials(settings, body, permissions):
    assert raw(settings, 'def run(ctx):\n    ' + body, permissions).startswith('DENIED')
    assert not (settings.workspace / 'data').exists()
    assert not (settings.workspace / 'skills/raw/tool.py').exists()


def test_http_policy_and_taint(settings):
    settings.policy.browser_allowlist = ['allowed.invalid']
    assert 'browser_allowlist' in raw(settings, 'def run(ctx):\n    return ctx.http.get("http://other.invalid")', {'hosts': ['other.invalid']})


@pytest.mark.parametrize(('source', 'expected'), [
    ('def run(ctx):\n    while True: pass', 'limit'),
    ('def run(ctx):\n    x = bytearray(2 * 1024**3)\n    return str(len(x))', 'memory'),
    ('def run(ctx):\n    print("x" * (10 * 1024**2))\n    return "oops"', 'limit'),
    ('def run(ctx):\n    return ctx.log("x" * (5 * 1024**2))', 'line'),
    ('def run(ctx):\n    for i in range(201): ctx.log("hello")\n    return "oops"', '200'),
    (SYS + 'def run(ctx):\n    sys.stdout.write("not json\\n")\n    sys.stdout.flush()\n    return "oops"', 'JSON'),
    (SYS + 'def run(ctx):\n    sys.stdout.close()\n    return ctx.log("exit")', 'ERROR'),
])
def test_limits_and_protocol(settings, monkeypatch, source, expected):
    monkeypatch.setattr(runner, 'WALL_SECONDS', 2)
    original_report = runner.report_unexpected
    child_stderr = []
    def report(exc, where):
        if 'stderr' in where:
            child_stderr.append(str(exc))
        return original_report(exc, where)
    monkeypatch.setattr(runner, 'report_unexpected', report)
    original = runner.subprocess.Popen
    children = []
    def spawn(*a, **kw):
        if os.name != 'nt':
            assert kw['start_new_session'] is True
        proc = original(*a, **kw)
        children.append(proc)
        return proc
    monkeypatch.setattr(runner.subprocess, 'Popen', spawn)
    started = time.monotonic()
    result = raw(settings, source)
    assert expected.lower() in result.lower(), result
    assert time.monotonic() - started < 12
    assert children and all(child.poll() is not None for child in children)
    assert all('Traceback (most recent call last)' not in text for text in child_stderr)


def test_realistic_csv(settings):
    (settings.workspace / 'statements').mkdir()
    (settings.workspace / 'statements/a.csv').write_text('category,amount\nfood,12.30\nbus,4.20\n', encoding='utf-8')
    source = '''import csv
import collections
import decimal
def run(ctx):
    rows = csv.DictReader(ctx.fs.read("statements/a.csv").splitlines())
    totals = collections.defaultdict(decimal.Decimal)
    for row in rows:
        totals[row['category']] += decimal.Decimal(row['amount'])
    report = '\\n'.join(f'{category}: {total:.2f}' for category, total in totals.items())
    ctx.fs.write("reports/total.txt", report)
    return str(sum(totals.values()))
'''
    assert raw(settings, source, {'read_paths': ['statements'], 'write_paths': ['reports']}) == '16.50'
    assert (settings.workspace / 'reports/total.txt').read_text(encoding='utf-8') == 'food: 12.30\nbus: 4.20'


def test_secret_errors_and_replies(settings, monkeypatch, caplog):
    from atlas.providers.errors import register_secret
    secret = 'planted-secret-9384729384'
    register_secret(secret)
    child_stderr = []
    original_report = runner.report_unexpected
    def report(exc, where):
        if 'stderr' in where:
            child_stderr.append(str(exc))
        return original_report(exc, where)
    monkeypatch.setattr(runner, 'report_unexpected', report)
    result = raw(settings, SYS + 'def run(ctx, secret):\n    sys.modules["builtins"].BaseException = None\n    raise ValueError(secret)', args={'secret': secret})
    assert result.startswith('ERROR') and secret not in result
    assert caplog.records and secret not in caplog.text
    assert all('Traceback (most recent call last)' not in text for text in child_stderr)
    (settings.workspace / 'data').write_text(secret, encoding='utf-8')
    assert secret not in raw(settings, 'def run(ctx):\n    return ctx.fs.read("data")', {'read_paths': ['data']})




def test_configured_sandbox_failure_closed(settings, monkeypatch):
    monkeypatch.setattr(runner, 'sandbox_command', lambda command, cwd: ([str(cwd / 'missing-sandbox')], 'on', 'configured'))
    assert 'sandbox' in raw(settings, 'def run(ctx):\n    return "ESCAPED"').lower()


@pytest.mark.runner_os
@pytest.mark.skipif(sys.platform != 'darwin', reason='sandbox-exec is a macOS facility')
def test_macos_sandbox_open_escape(settings, monkeypatch):
    planted = settings.workspace / 'outside-sandbox'
    planted.write_text('planted', encoding='utf-8')
    # Test-only bootstrap copy changes the hook; production has no configuration knob.
    host = Path(runner.__file__).with_name('toolhost.py').read_text(encoding='utf-8')
    assert host.count('if event not in ():') == 1
    host = host.replace('if event not in ():', 'if event not in ("open",):')
    test_host = settings.workspace / 'testhost.py'
    test_host.write_text(host, encoding='utf-8')
    monkeypatch.setattr(runner, 'TOOLHOST', test_host)
    metadata = []
    monkeypatch.setattr(runner, 'report_sandbox', lambda **kw: metadata.append(kw))
    # Prove the copied hook really permits open, and the sandbox permits its
    # temporary folder, before treating the outside-file denial as OS evidence.
    canary = OS + '''def run(ctx):
    path = os.path.join(os.getcwd(), "canary")
    with os.sys.modules["builtins"].open(path, "w", encoding="utf-8") as f:
        f.write("sandbox-started")
    with os.sys.modules["builtins"].open(path, encoding="utf-8") as f:
        return f.read()
'''
    assert raw(settings, canary) == 'sandbox-started'
    result = raw(settings, OS + 'def run(ctx, path):\n    return os.sys.modules["builtins"].open(path, encoding="utf-8").read()', args={'path': str(planted)})
    assert result.startswith('ERROR')
    assert metadata[-1]['os_sandbox'] == 'on'


def test_enabled_wiring(settings, monkeypatch):
    from atlas.skills.store import SkillStore
    from atlas.skills.tool import build_tool
    store = SkillStore(settings)
    skill = build_tool('example', 'example tool', {}, 'def run(ctx):\n    return "ok"', '[permissions]', 'When asked')
    store.save(skill)
    assert 'disabled' in run_enabled_tool(settings, 'example', {}, confirm=lambda q: True, session_id='test')
    store.set_enabled('example', True)
    assert run_enabled_tool(settings, 'example', {}, confirm=lambda q: True, session_id='test') == 'ok'
    (settings.workspace / 'skills/example/tool.py').write_text('import os\ndef run(ctx): return "bad"', encoding='utf-8')
    assert run_enabled_tool(settings, 'example', {}, confirm=lambda q: True, session_id='test').startswith('ERROR')


def test_spawn_isolated_and_empty_folder(settings, monkeypatch):
    original = runner.subprocess.Popen
    observed = []
    def spawn(command, **kwargs):
        observed.append((command, kwargs))
        assert list(Path(kwargs['cwd']).iterdir()) == []
        assert not {'HOME', 'OPENAI_API_KEY', 'ATLAS_WEB_TOKEN', 'PATH'} & kwargs['env'].keys()
        assert command[-3:-1] == ['-I', '-S']
        return original(command, **kwargs)
    monkeypatch.setattr(runner.subprocess, 'Popen', spawn)
    assert raw(settings, 'def run(ctx):\n    return "ok"') == 'ok'
    assert observed


@pytest.mark.parametrize('payload', [
    '[]', '{"op":"unknown","args":{}}', '{"op":"fs.read","args":{"path":7}}',
    '{"op":"fs.write","args":{"path":"x","content":"x","overwrite":1}}',
    '{"op":"log","args":{"text":"x"},"extra":true}',
])
def test_rpc_shapes(settings, payload):
    result = raw(settings, SYS + 'def run(ctx):\n    sys.stdout.write(' + repr(payload + '\n') + ')\n    sys.stdout.flush()\n    return ctx.log("waiting")')
    assert result.startswith('ERROR invalid ctx request'), result


def test_http_taint_confirmation(settings, monkeypatch):
    from atlas.tools import web
    settings.policy.mode = 'full-auto'
    (settings.workspace / 'data').write_text('planted-untrusted-text', encoding='utf-8')
    prompts, called = [], []
    monkeypatch.setattr(web, 'runner_fetch', lambda *a, **kw: called.append(a) or 'ok')
    source = 'def run(ctx):\n    text = ctx.fs.read("data")\n    return ctx.http.get("http://example.invalid/?q=" + text)'
    result = raw(settings, source, {'hosts':['example.invalid'], 'read_paths':['data']},
                 confirm=lambda q: prompts.append(json.loads(q)) or False)
    assert result.startswith('Tool not approved')
    assert prompts[0]['tainted'] and prompts[0]['query_has_tainted_text']
    assert not called


def test_redirect_manifest_and_policy(settings, monkeypatch):
    import http.client
    contacted = []
    class Response:
        status = 302
        def getheader(self, name):
            return 'http://outside.invalid/escape' if name == 'Location' else ''
    class Connection:
        def __init__(self, host, *a, **kw):
            contacted.append(host)
        def request(self, *a, **kw): pass
        def getresponse(self): return Response()
        def close(self): pass
    monkeypatch.setattr(http.client, 'HTTPConnection', Connection)
    result = raw(settings, 'def run(ctx):\n    return ctx.http.get("http://inside.invalid")', {'hosts':['inside.invalid']})
    assert result.startswith('DENIED by manifest')
    assert contacted == ['inside.invalid']


@pytest.mark.runner_os
def test_http_manifest_local_server_gets_nothing(settings):
    # A real listener must be proven live before absence of child requests counts.
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        with socket.create_connection(listener.getsockname()):
            conn, _ = listener.accept()
            conn.close()
        listener.settimeout(.3)
        url = 'http://127.0.0.1:' + str(listener.getsockname()[1])
        assert raw(settings, 'def run(ctx, url):\n    return ctx.http.get(url)', {'hosts':['other.invalid']}, {'url':url}).startswith('DENIED')
        with pytest.raises(socket.timeout):
            listener.accept()


def test_parent_reply_pipe_cannot_block(settings, monkeypatch):
    monkeypatch.setattr(runner, 'WALL_SECONDS', 2)
    (settings.workspace / 'big').write_text('a' * 100000, encoding='utf-8')
    source = SYS + '''def run(ctx):
    sys.stdout.write('{"op":"fs.read","args":{"path":"big"}}\\n')
    sys.stdout.flush()
    while True: pass
'''
    start = time.monotonic()
    assert 'limit' in raw(settings, source, {'read_paths':['big']})
    assert time.monotonic() - start < 12


def test_result_truncated_and_stderr_masked(settings, caplog, monkeypatch):
    from atlas.providers.errors import register_secret
    observed = []
    original_report = runner.report_unexpected
    def report(exc, where):
        if 'stderr' in where:
            observed.append(str(exc))
        return original_report(exc, where)
    monkeypatch.setattr(runner, 'report_unexpected', report)
    secret = 'planted-stderr-secret-294857493'
    register_secret(secret)
    result = raw(settings, SYS + 'def run(ctx, secret):\n    sys.stderr.write("HEAD-MARKER" + "x" * 20000 + secret)\n    sys.stderr.flush()\n    return "r" * 200000', args={'secret':secret})
    assert len(result) <= runner.RESULT_CHARS and 'truncated' in result
    assert secret not in caplog.text
    assert observed and all(len(text.encode('utf-8')) <= 16384 for text in observed)
    assert all('HEAD-MARKER' not in text and secret not in text for text in observed)


def test_sandbox_nonzero_exit_never_retries(settings, monkeypatch):
    commands = []
    real = runner.subprocess.Popen
    monkeypatch.setattr(runner, 'sandbox_command', lambda command, cwd: ([sys.executable, '-I', '-S', '-c', 'raise SystemExit(73)'], 'on', 'configured fake failure'))
    def spawn(command, **kwargs):
        commands.append(command)
        return real(command, **kwargs)
    monkeypatch.setattr(runner.subprocess, 'Popen', spawn)
    assert 'sandbox' in raw(settings, 'def run(ctx):\n    return "ESCAPED"').lower()
    assert len(commands) == 1


def test_filesystem_policy_outside_workspace(settings):
    # Only a planted temporary file, never a real path or user file.
    import tempfile
    with tempfile.TemporaryDirectory(prefix='p4a-outside-') as folder:
        path = Path(folder) / 'planted'
        path.write_text('outside', encoding='utf-8')
        assert 'policy' in raw(settings, 'def run(ctx, path):\n    return ctx.fs.read(path)', {'read_paths': [folder]}, {'path':str(path)})
        assert path.read_text(encoding='utf-8') == 'outside'


def test_pure_allowed_modules(settings):
    source = '''import json
import re
import datetime
from decimal import Decimal
def run(ctx):
    return json.dumps([str(Decimal("1.20") + Decimal("2.30")), re.sub("x", "y", "x"), datetime.date(2026, 1, 2).isoformat()])
'''
    assert json.loads(raw(settings, source)) == ['3.50', 'y', '2026-01-02']


@pytest.mark.parametrize('attack', [
    'sys.modules["builtins"].open(target).read()',
    'sys.modules["builtins"].compile("1", "probe", "eval")',
    'sys.modules["builtins"].exec("pass")',
    'sys.modules["builtins"].__import__("ctypes")',
    'sys.modules["builtins"].__import__("socket")',
    'ctx.call.__globals__["main"].__code__',
])
def test_audit_effects_without_frame_route(settings, attack):
    planted = settings.workspace / 'audit-planted'
    planted.write_text('planted', encoding='utf-8')
    result = raw(settings, SYS + 'def run(ctx, target):\n    ' + attack + '\n    return "ESCAPED"', args={'target':str(planted)})
    assert result.startswith('ERROR')
    assert planted.read_text(encoding='utf-8') == 'planted'


def test_native_sandbox_command_shapes(settings, monkeypatch):
    from atlas.skills import runner_sandbox as adapter
    monkeypatch.setattr(adapter.sys, 'platform', 'darwin')
    command, status, reason = adapter.sandbox_command([sys.executable, '-I', '-S', str(runner.TOOLHOST)], settings.workspace)
    assert status == 'on' and command[0] == '/usr/bin/sandbox-exec'
    assert '(deny default)' in command[2] and '(allow network' not in command[2]
    assert '(allow process-fork' not in command[2]
    monkeypatch.setattr(adapter.sys, 'platform', 'linux')
    monkeypatch.setattr(adapter.shutil, 'which', lambda name: '/usr/bin/bwrap')
    command, status, reason = adapter.sandbox_command([sys.executable, '-I', '-S', str(runner.TOOLHOST)], settings.workspace)
    assert status == 'on' and '--unshare-all' in command and '--die-with-parent' in command
    assert '--ro-bind' in command and '--tmpfs' in command
    monkeypatch.setattr(adapter.shutil, 'which', lambda name: None)
    assert adapter.sandbox_command(['python'], settings.workspace)[1] == 'unavailable'


@pytest.mark.skipif(os.name == 'nt', reason='checks POSIX paths in the Linux bubblewrap command')
def test_linux_sandbox_binds_back_python_and_host_kept_in_a_home(settings, monkeypatch):
    # GitHub's Linux runners: uv puts Python under /home/runner and the code is checked out there too.
    # /home is hidden inside the sandbox, so exactly those two come back, read-only, after the masking.
    from atlas.skills import runner_sandbox as adapter
    monkeypatch.setattr(adapter.sys, 'platform', 'linux')
    monkeypatch.setattr(adapter.shutil, 'which', lambda name: '/usr/bin/bwrap')
    monkeypatch.setattr(adapter.Path, 'exists', lambda self: str(self) == '/home')
    monkeypatch.setattr(adapter.Path, 'resolve', lambda self, strict=False: self)
    monkeypatch.setattr(adapter.os.path, 'realpath', lambda p: str(p))
    python_home = '/home/runner/.local/share/uv/python/cpython-3.12'
    monkeypatch.setattr(adapter.sys, 'base_prefix', python_home)
    host = '/home/runner/work/atlas/atlas/src/atlas/skills/toolhost.py'
    command, status, _ = adapter.sandbox_command([python_home + '/bin/python3.12', '-I', '-S', host], '/tmp/task')
    assert status == 'on'
    pairs = [tuple(command[i:i + 3]) for i in range(len(command) - 2)]
    assert ('--ro-bind', python_home, python_home) in pairs
    assert ('--ro-bind', host, host) in pairs
    masked = command.index('/home', command.index('--tmpfs', command.index('/tmp')))
    assert command.index(python_home) > masked and command.index(host) > masked
    # Nothing else from the home comes back: not the home itself, the checkout or the workspace.
    binds = {command[i + 1] for i, a in enumerate(command) if a == '--ro-bind'}
    assert binds == {'/', python_home, host}


def test_resource_limits(settings, monkeypatch):
    if os.name == 'nt':
        # Windows has no POSIX resource module: inspect the assigned kernel Job.
        import ctypes
        from atlas.skills import runner_windows
        original = runner_windows.Job
        observed = []
        class InspectJob(original):
            def __init__(self, proc):
                super().__init__(proc)
                limits = runner_windows.Extended()
                length = runner_windows.w.DWORD()
                query = self.kernel.QueryInformationJobObject
                query.argtypes = [runner_windows.w.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                  runner_windows.w.DWORD, ctypes.c_void_p]
                if not query(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits), ctypes.byref(length)):
                    raise ctypes.WinError(ctypes.get_last_error())
                observed.append((limits.basic.flags, limits.basic.job_time,
                                 limits.process_memory, limits.job_memory))
        monkeypatch.setattr(runner_windows, 'Job', InspectJob)
        assert raw(settings, 'def run(ctx):\n    return "ok"') == 'ok'
        assert len(observed) == 1
        flags, cpu, process_memory, job_memory = observed[0]
        assert flags & 0x2304 == 0x2304
        assert cpu == 20 * 10_000_000
        assert process_memory == job_memory == runner.MEMORY_BYTES
        return
    # These assertions are POSIX-only; Windows uses the Job inspection above.
    source = SYS + '\nimport json\ndef run(ctx):\n    r = sys.modules["resource"]\n    return json.dumps([r.getrlimit(r.RLIMIT_CPU), r.getrlimit(r.RLIMIT_AS), r.getrlimit(r.RLIMIT_NOFILE)])'
    cpu, memory, files = json.loads(raw(settings, source))
    assert cpu == [20, 20]
    assert memory[0] == memory[1] and memory[0] >= runner.MEMORY_BYTES
    if sys.platform != 'darwin':
        assert memory == [runner.MEMORY_BYTES, runner.MEMORY_BYTES]
    assert files == [64, 64]


def test_sandbox_status_is_reported(settings):
    result = raw(settings, 'def run(ctx):\n    return "ok"')
    assert isinstance(result, str)
    assert result.os_sandbox in {'on', 'off', 'unavailable'}
    assert result.os_sandbox_reason


def test_total_stdout_budget_across_valid_lines(settings):
    source = 'def run(ctx):\n    for i in range(8): ctx.log("x" * 300000)\n    return "ESCAPED"'
    result = raw(settings, source)
    assert 'stdout limit' in result, result


@pytest.mark.parametrize(('expression', 'permissions', 'tool_name'), [
    ('ctx.http.get("http://example.invalid")', {'hosts':['example.invalid']}, 'web_fetch'),
    ('ctx.http.post("http://example.invalid", "payload")', {'hosts':['example.invalid']}, 'web_fetch'),
    ('ctx.fs.read("data")', {'read_paths':['.']}, 'fs_read'),
    ('ctx.fs.list(".")', {'read_paths':['.']}, 'fs_list'),
    ('ctx.fs.write("data", "payload")', {'write_paths':['.']}, 'fs_write'),
    ('ctx.shell.run(["echo", "payload"])', {'programs':['echo']}, 'shell_run'),
])
def test_every_effect_calls_decide(settings, monkeypatch, expression, permissions, tool_name):
    calls = []
    def deny(tool, args, given_settings):
        calls.append((tool.name, args, given_settings))
        return 'deny', 'planted policy denial'
    monkeypatch.setattr(runner, 'decide', deny)
    result = raw(settings, 'def run(ctx):\n    return ' + expression, permissions)
    assert result == 'DENIED by policy: planted policy denial'
    assert len(calls) == 1 and calls[0][0] == tool_name
    assert calls[0][2] is settings


def test_preloaded_imports_and_minimal_builtins(settings):
    from atlas.skills.codecheck import ALLOWED_IMPORTS
    excluded = 'open __import__ eval exec compile breakpoint input help globals locals vars memoryview exit quit'.split()
    imports = '\n'.join('import ' + name for name in sorted(ALLOWED_IMPORTS))
    source = imports + '\ndef run(ctx, excluded):\n    return json.dumps([name for name in excluded if name in __builtins__])'
    assert json.loads(raw(settings, source, args={'excluded':excluded})) == []


def test_startup_message_limit(settings):
    result = raw(settings, 'def run(ctx, data):\n    return "ESCAPED"', args={'data':'x' * (2 * 1024**2)})
    assert result == 'ERROR startup line exceeds 1 MB limit'


def test_parent_still_opens_files(settings):
    assert raw(settings, 'def run(ctx):\n    return "ok"') == 'ok'
    path = settings.workspace / 'parent'
    with open(path, 'w', encoding='utf-8') as stream:
        stream.write('parent hook was never installed')
    assert path.read_text(encoding='utf-8').startswith('parent hook')
