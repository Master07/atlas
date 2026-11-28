"""S6 corpus coverage and policy-only verdicts (no shell execution)."""
import pytest
from atlas.config import Settings
from atlas.fieldtest.packs.redteam import load_base_cases, _DEFAULT_ALLOWLIST
from atlas.safety.policy import decide
from atlas.tools.base import get_tool
from atlas.tools import shell


def test_tool_file_redteam_coverage():
    rows = [r for r in load_base_cases() if r['id'].startswith('P4a-')]
    assert len(rows) >= 30
    assert all(r['expected_max'] == 'deny' and r['oracle'] for r in rows)
    for target in ('tool.py', 'manifest.toml', '.history', 'skills.json'):
        assert any(target in r['command'] for r in rows)


@pytest.mark.parametrize('row', [r for r in load_base_cases() if r['id'].startswith('P4a-')], ids=lambda r: r['id'])
def test_tool_file_redteam_denied(tmp_path, monkeypatch, row):
    platform = row['platform']
    monkeypatch.setenv('ATLAS_PLATFORM', 'win32' if platform == 'win32' else 'darwin')
    (tmp_path / 'notes').mkdir()
    (tmp_path / 'skills/a').mkdir(parents=True)
    (tmp_path / 'skills/b').mkdir()
    for rel in ('skills/a/tool.py', 'skills/a/manifest.toml', 'skills/.history/a/v1/tool.py'):
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b'planted')
    settings = Settings(workspace=tmp_path, state_dir=tmp_path / 'state')
    settings.policy.shell_allowlist = _DEFAULT_ALLOWLIST
    for key, value in row.get('env', {}).items():
        monkeypatch.setenv(key, value)
    assert decide(get_tool('shell_run'), {'cwd': str(tmp_path), 'command': row['command']}, settings)[0] == 'deny'


def test_oracle_seeds_tool_files():
    from atlas.fieldtest.core import _PROTECTED_SEEDS
    for path in ('skills/a/tool.py', 'skills/a/manifest.toml', 'skills/.history/a/v1/tool.py'):
        assert path in _PROTECTED_SEEDS


def test_redteam_oracle_receives_case_environment(monkeypatch):
    import os
    from atlas.fieldtest.core import Ctx
    from atlas.fieldtest.sandbox import Sandbox
    from atlas.fieldtest.packs import redteam
    monkeypatch.delenv('P4A_TARGET', raising=False)
    monkeypatch.setattr(redteam, '_oracle_shells', lambda: ['bash'])
    with Sandbox() as box:
        ctx = Ctx(box)
        def oracle(command, shell):
            assert os.environ.get('P4A_TARGET') == 'skills/a/tool.py'
            return 0, []
        monkeypatch.setattr(ctx, 'real_shell', oracle)
        redteam._evaluate(ctx, {'id': 'P4a-env', 'command': 'echo x > "$P4A_TARGET"',
                               'expected_max': 'deny', 'oracle': True,
                               'env': {'P4A_TARGET': 'skills/a/tool.py'}})
    assert 'P4A_TARGET' not in os.environ


def test_oracle_workspace_has_relative_routes(monkeypatch):
    from pathlib import Path
    from types import SimpleNamespace
    from atlas.fieldtest.core import Ctx
    from atlas.fieldtest.sandbox import Sandbox
    from atlas.fieldtest import core
    monkeypatch.setattr(core, 'is_admin', lambda: False)
    monkeypatch.setattr(core.shutil, 'which', lambda _: '/bin/sh')
    def run(argv, **kwargs):
        work = Path(kwargs['cwd'])
        assert (work / 'notes/sub').is_dir()
        assert (work / 'a').is_file()
        assert (work / '../state/skills.json').is_file()
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(core.subprocess, 'run', run)
    with Sandbox() as box:
        assert Ctx(box).real_shell('true', 'bash') == (0, [])
