"""Save-time capability checks, independent of OS execution sandboxes."""
import json
from pathlib import Path

import pytest

from atlas.config import Settings, default_config_dir
from atlas.skills.model import Skill, SkillError
from atlas.skills.store import SkillStore


@pytest.fixture
def settings(tmp_path):
    return Settings(workspace=tmp_path / 'workspace', state_dir=tmp_path / 'state')


def skill(key, path):
    return Skill(name='probe', description='Probe.', body='Use for testing.', kind='tool',
                 code='def run(ctx):\n return "ok"',
                 manifest='[permissions]\n' + key + '=' + json.dumps([str(path)]))


@pytest.mark.parametrize('path', ['', '.', './', 'skills', 'skills/', './skills/./hue/tool.py', 'Skills/HUE/manifest.toml', 'skills/.history/hue/v1/tool.py', 'MEMORY.md', 'SOUL.md'])
def test_save_rejects_protected_write(settings, path):
    with pytest.raises(SkillError, match="This tool can't be allowed to write"):
        SkillStore(settings).save(skill('write_paths', path))
    assert not (settings.workspace / 'skills/probe').exists()


def test_save_rejects_workspace_top_folder(settings):
    with pytest.raises(SkillError, match="workspace's top folder.*Choose a subfolder such as reports/"):
        SkillStore(settings).validate_for_save(skill('write_paths', settings.workspace))


@pytest.mark.parametrize('key', ['read_paths', 'write_paths'])
@pytest.mark.parametrize('location', ['deny', 'state', 'config'])
@pytest.mark.parametrize('variant', ['exact', 'child', 'alias'])
def test_save_rejects_private_paths(settings, key, location, variant):
    roots = {'deny': Path.home() / '.ssh', 'state': settings.state_dir, 'config': default_config_dir()}
    path = roots[location]
    if variant == 'child': path = path / 'probe'
    value = str(path) if variant != 'alias' else str(path).upper() + '/./'
    with pytest.raises(SkillError, match="This tool can't be allowed to"):
        SkillStore(settings).validate_for_save(skill(key, value))


@pytest.mark.parametrize('key', ['read_paths', 'write_paths'])
def test_custom_deny_paths(settings, key):
    settings.policy.deny_paths = [settings.workspace / 'private']
    with pytest.raises(SkillError):
        SkillStore(settings).validate_for_save(skill(key, 'private/probe'))


@pytest.mark.parametrize('path', [r'skills\hue\tool.py', r'SKILLS\HUE\manifest.toml', r'SKILLS~1\hue\tool.py', r'\\?\C:\atlas\skills\hue\tool.py', r'C:\atlas\skills\hue\tool.py', r'c:\ATLAS\skills\hue\tool.py'])
def test_windows_manifest_paths(settings, monkeypatch, path):
    monkeypatch.setenv('ATLAS_PLATFORM', 'win32')
    settings.workspace = Path('C:/atlas')
    with pytest.raises(SkillError):
        SkillStore(settings).validate_for_save(skill('write_paths', path))


def test_ordinary_subfolder_and_protected_reads(settings):
    store = SkillStore(settings)
    store.validate_for_save(skill('write_paths', 'reports/./'))
    store.validate_for_save(skill('read_paths', 'skills/hue/tool.py'))


@pytest.mark.runner_os
@pytest.mark.parametrize('permission', ['.', 'skills', 'skills/hue/tool.py'])
def test_direct_manifest_still_denied_by_runner(settings, permission):
    from atlas.skills.runner import run_tool
    target = settings.workspace / 'skills/hue/tool.py'
    target.parent.mkdir(parents=True)
    target.write_bytes(b'planted tool\n')
    raw = skill('write_paths', permission)
    raw.code = 'def run(ctx):\n return ctx.fs.write("skills/hue/tool.py", "changed", overwrite=True)'
    result = run_tool(settings, raw, {}, confirm=lambda _: True, session_id='test')
    assert target.read_bytes() == b'planted tool\n'
    assert result.startswith('DENIED by policy:'), result
