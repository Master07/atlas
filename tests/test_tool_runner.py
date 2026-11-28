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












def test_preloaded_imports_and_minimal_builtins(settings):
    from atlas.skills.codecheck import ALLOWED_IMPORTS
    excluded = 'open __import__ eval exec compile breakpoint input help globals locals vars memoryview exit quit'.split()
    imports = '\n'.join('import ' + name for name in sorted(ALLOWED_IMPORTS))
    source = imports + '\ndef run(ctx, excluded):\n    return json.dumps([name for name in excluded if name in __builtins__])'
    assert json.loads(raw(settings, source, args={'excluded':excluded})) == []




def test_parent_still_opens_files(settings):
    assert raw(settings, 'def run(ctx):\n    return "ok"') == 'ok'
    path = settings.workspace / 'parent'
    with open(path, 'w', encoding='utf-8') as stream:
        stream.write('parent hook was never installed')
    assert path.read_text(encoding='utf-8').startswith('parent hook')
