"""Level-3 format security regressions; all checks are offline."""
import os
import time

import pytest

from atlas.skills.model import SkillError, build_skill, parse, render
from atlas.skills.store import SkillStore
from atlas.config import Settings

ALLOWED = 'json re math datetime dataclasses typing itertools functools collections string textwrap decimal statistics base64 hashlib urllib.parse csv'.split()
BANNED = 'os sys subprocess socket ctypes pickle marshal threading multiprocessing signal asyncio importlib httpx'.split()
NAMES = 'open exec eval compile __import__ globals locals vars'.split()
TRICKS = ["__builtins__['__import__']", "getattr(x, '__glo' + 'bals__')", "getattr(x, name)", "setattr(x, name, 1)", "delattr(x, name)", "getattr(x, '__globals__')", "().__class__.__base__.__subclasses__()", "lambda: eval", "e = eval", "f(eval)", 'f"{__import__(\'os\')}"', "ｅｖａｌ('1')", 'import os.path', 'from os import path', 'from . import x', 'try:\n __import__("os")\nexcept: pass', 'global x', '@exec("x")\ndef f(): pass']


def check(source):
    from atlas.skills.codecheck import check_code
    return check_code(source)


@pytest.mark.parametrize('source', [*(f'import {m}' for m in BANNED), *(f'{n}("x")' for n in NAMES), *TRICKS])
def test_checker_rejects_escapes(source):
    problems = check('def run(ctx, **args):\n pass\n' + source)
    assert problems and all('line' in p.lower() for p in problems)


@pytest.mark.parametrize('module', ALLOWED)
def test_checker_allows_modules(module):
    assert check(f'import {module}\ndef run(ctx, **args):\n return "ok"') == []
    member = dict(zip(ALLOWED, 'loads match sqrt date dataclass Optional chain partial Counter ascii_lowercase dedent Decimal mean b64encode sha256 urlencode DictReader'.split()))[module]
    assert check(f'from {module} import {member}\ndef run(ctx, count=1):\n return count') == []
    assert check(f'import {module}\ndef run(ctx):\n return {module}.{member}') == []


@pytest.mark.parametrize('source', ['(' * 100_000, '-' * 100_000 + '1', '[' * 50_000 + ']' * 50_000, '-' * 60_000 + '1', '[' * 30_000 + ']' * 30_000])
def test_checker_hostile_complexity(source):
    start = time.process_time()
    assert check(source)
    assert time.process_time() - start < 1.5


def test_checker_size_syntax_signature_and_crlf():
    assert check(' ' * (64 * 1024 + 1))
    assert check('#' + 'é' * 32768)
    problems = check('def run(ctx):\n SECRET SYNTAX')
    assert problems and 'line 2' in problems[0] and 'SECRET' not in str(problems)
    for source in ['x = 1', 'async def run(ctx): pass', 'def run(): pass', 'def run(other): pass', 'def run(ctx, *args): pass']:
        assert check(source)
    valid = 'def run(ctx, **args):\n return ctx.fs.read(args["path"])\n'
    assert check(valid) == check(valid.replace('\n', '\r\n')) == []


def test_csv_summary_passes():
    assert check('''import csv
import collections
def run(ctx, path):
    rows = csv.DictReader(ctx.fs.read(path).splitlines())
    totals = collections.defaultdict(float)
    for row in rows:
        totals[row['category']] += float(row['amount'])
    return '\\n'.join(f'{category}: {total:.2f}' for category, total in totals.items())
''') == []


@pytest.mark.parametrize('source', ['[extra]\nx=[]', '[permissions]\nextra=[]', '[permissions]\nhosts="x"', '[permissions]\nhosts=[1]', '[permissions]\nhosts=["https://x.test"]', '[permissions]\nhosts=["x.test:80"]', '[permissions]\nhosts=["*.test"]', '[permissions]\nprograms=["/bin/cat"]', '[permissions]\nprograms=["a b"]', '[permissions]\nread_paths=["a/../b"]', '[permissions]\nwrite_paths=["a\\\\..\\\\b"]', '[permissions]\nread_paths=["~other/a"]'])
def test_manifest_rejects_invalid(source):
    from atlas.skills.manifest import parse_manifest
    with pytest.raises(SkillError, match='manifest'):
        parse_manifest(source.encode('utf-8'))


def test_manifest_defaults_and_paths():
    from atlas.skills.manifest import parse_manifest
    assert parse_manifest(b'') == dict(hosts=[], programs=[], read_paths=[], write_paths=[])
    data = parse_manifest(b'[permissions]\nhosts=["192.168.1.20", "example.test", "::1"]\nread_paths=["~/a", "/tmp/a", "a/b"]')
    assert data['read_paths'] == ['~/a', '/tmp/a', 'a/b']


def tool_skill():
    from atlas.skills.tool import build_tool
    return build_tool('demo', 'Summarise spending.', {'path': {'type': 'string', 'required': True}}, 'def run(ctx, path):\n return ctx.fs.read(path)\n', '[permissions]\nread_paths=["data"]', 'Use for spending.')


def test_tool_kind_and_schema():
    skill = tool_skill()
    assert skill.kind == 'tool' and not skill.steps
    assert parse(render(skill)).inputs['path'].required is True
    with pytest.raises(SkillError):
        parse(render(skill).replace('kind: tool', 'kind: unknown'))
    with pytest.raises(SkillError):
        parse(render(skill).replace('kind: tool', 'kind: tool\nsteps: []'))


def test_store_tool_history_and_load_rechecks(tmp_path):
    store = SkillStore(Settings(workspace=tmp_path / 'ws', state_dir=tmp_path / 'state'))
    skill = tool_skill()
    assert store.save(skill) == 1
    assert not store.is_enabled('demo')
    folder = store.skills_dir / 'demo'
    history = store.history_dir / 'demo' / 'v1'
    assert {p.name for p in history.iterdir()} == {'SKILL.md', 'tool.py', 'manifest.toml'}
    assert store.load_version('demo', 1).code == skill.code
    store.set_enabled('demo', True)
    assert store.save(skill) == 2 and not store.is_enabled('demo')
    assert store.history('demo') == [1, 2]
    (folder / 'tool.py').write_text('import os\ndef run(ctx): pass', encoding='utf-8')
    with pytest.raises(SkillError):
        store.load('demo')
    assert next(s for s in store.list_skills() if s.name == 'demo').error


@pytest.mark.parametrize('location', ['folder', 'tool.py', 'manifest.toml', 'history'])
def test_tool_store_refuses_links(tmp_path, location):
    # Symlink creation requires privileges on Windows; skip if unavailable.
    store = SkillStore(Settings(workspace=tmp_path / 'ws', state_dir=tmp_path / 'state'))
    skill = tool_skill()
    store.save(skill)
    outside = tmp_path / 'outside'
    outside.mkdir()
    victim = store.skills_dir / 'demo' / location
    if location == 'folder':
        victim = store.skills_dir / 'demo'
    elif location == 'history':
        victim = store.history_dir / 'demo' / 'v2'
    if victim.exists():
        victim.rename(victim.with_name(victim.name + '-old'))
    try:
        victim.symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f'host cannot create symlinks: {exc}')
    with pytest.raises(SkillError, match='refus'):
        store.save(skill)
    assert list(outside.iterdir()) == []


def test_store_invalid_tool_saves_nothing(tmp_path):
    store = SkillStore(Settings(workspace=tmp_path / 'ws', state_dir=tmp_path / 'state'))
    skill = tool_skill()
    skill.code = 'import os\ndef run(ctx): pass'
    with pytest.raises(SkillError):
        store.save(skill)
    assert not store.skills_dir.exists()


@pytest.mark.parametrize('error', [RecursionError, MemoryError])
def test_checker_parser_resource_errors(monkeypatch, error):
    import ast
    from atlas.skills.codecheck import check_code
    def fail(*args, **kwargs):
        raise error()
    monkeypatch.setattr(ast, 'parse', fail)
    assert check_code('def run(ctx): pass') == ['line 1: Python source is too complex']


def test_checker_worst_size_cpu():
    source = 'def run(ctx):\n pass\n' + 'x=1\n' * 16000
    start = time.process_time()
    assert not check(source)
    assert time.process_time() - start < 1.5


def test_tool_store_refuses_directory_swap(tmp_path, monkeypatch):
    # POSIX dirfd/O_NOFOLLOW guarantee; Windows uses a documented best-effort writer.
    if os.name != 'posix' or not hasattr(os, 'O_NOFOLLOW'):
        pytest.skip('requires POSIX dirfd and O_NOFOLLOW')
    store = SkillStore(Settings(workspace=tmp_path / 'ws', state_dir=tmp_path / 'state'))
    skill = tool_skill()
    store.save(skill)
    outside = tmp_path / 'outside'
    outside.mkdir()
    original = store._safe_atomic_write
    swapped = False
    def swap(path, text):
        nonlocal swapped
        if path.parent == store.skills_dir / 'demo' and not swapped:
            swapped = True
            path.parent.rename(path.parent.with_name('old'))
            path.parent.symlink_to(outside, target_is_directory=True)
        return original(path, text)
    monkeypatch.setattr(store, '_safe_atomic_write', swap)
    with pytest.raises(SkillError, match='refus'):
        store.save(skill)
    assert list(outside.iterdir()) == []


@pytest.mark.parametrize('change', [dict(code='import os\ndef run(ctx): pass'), dict(code=None), dict(manifest='[bad]\nx=[]'), dict(manifest=None)])
def test_tool_builder_validates_companions(change):
    from atlas.skills.tool import build_tool
    args = dict(name='bad', description='Bad.', inputs={}, code='def run(ctx): pass', manifest='', when_to_use='Use it.')
    args.update(change)
    with pytest.raises(SkillError):
        build_tool(**args)


@pytest.mark.parametrize('source', ['from json import __builtins__ as b\nb["eval"]("1")', 'from json import __builtins__\n__builtins__["eval"]("1")'])
def test_checker_rejects_imported_builtins(source):
    assert check('def run(ctx): pass\n' + source)
