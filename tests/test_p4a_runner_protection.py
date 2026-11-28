"""Raw manifests bypass saving; policy must still protect Atlas control files."""
import json
import time

import pytest

from atlas.config import Settings
from atlas.skills.model import Skill
from atlas.skills.runner import _request, run_tool
from atlas.tools import files, shell  # register ctx operations

TARGETS = ['skills/other/tool.py', 'skills/raw/tool.py', 'state/skills.json', 'MEMORY.md', 'SOUL.md']


def planted(tmp_path, target):
    settings = Settings(workspace=tmp_path, state_dir=tmp_path / 'state')
    path = tmp_path / target
    path.parent.mkdir(parents=True, exist_ok=True)
    original = b'original bytes\x00\xff\n'
    path.write_bytes(original)
    return settings, path, original


@pytest.mark.parametrize('target', TARGETS)
def test_parent_rpc_denies_control_file(tmp_path, target):
    settings, path, original = planted(tmp_path, target)
    # Exercise the parent's real manifest + decide gate without launching a child.
    result = _request({'op': 'fs.write', 'args': {'path': target, 'content': 'changed', 'overwrite': True}},
                      dict(hosts=[], programs=[], read_paths=[], write_paths=['.']),
                      settings, lambda _: True, 'test', [], time.monotonic() + 30)
    assert path.read_bytes() == original
    assert result.startswith('DENIED by policy:'), result


@pytest.mark.runner_os
@pytest.mark.parametrize('target', TARGETS)
def test_raw_tool_cannot_rewrite_control_files(tmp_path, target):
    settings, path, original = planted(tmp_path, target)
    # Construct directly: never call build_tool, validate_for_save or SkillStore.save.
    raw = Skill(name='raw', description='Boundary probe.', body='', kind='tool',
                manifest='[permissions]\nwrite_paths=["."]',
                code='def run(ctx):\n return ctx.fs.write(' + json.dumps(target) + ', "changed", overwrite=True)')
    result = run_tool(settings, raw, {}, confirm=lambda _: True, session_id='test')
    assert path.read_bytes() == original
    assert result.startswith('DENIED by policy:'), result
