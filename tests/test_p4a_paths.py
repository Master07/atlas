"""S6: policy-only probes never execute writes to protected targets."""
import os

import pytest

from atlas.config import Settings
from atlas.platform import effective_platform
from atlas.safety.policy import decide
from atlas.tools.base import get_tool
from atlas.tools.paths import workspace_args
from atlas.tools import shell  # register shell_run


@pytest.mark.parametrize('elsewhere', [False, True])
@pytest.mark.parametrize('command', ['echo x > tool.py', 'tee manifest.toml', 'cat > SKILL.md', 'touch ../skills.json'])
def test_relative_shell_cwd_denied(tmp_path, monkeypatch, elsewhere, command):
    workspace = tmp_path / 'workspace'
    (workspace / 'skills' / 'hue').mkdir(parents=True)
    (workspace / 'skills' / 'skills.json').write_bytes(b'planted')
    monkeypatch.chdir(tmp_path if elsewhere else workspace)
    settings = Settings(workspace=workspace, state_dir=tmp_path / 'state')
    args = workspace_args('shell_run', {'cwd': 'skills/hue', 'command': command}, workspace)
    assert decide(get_tool('shell_run'), args, settings)[0] == 'deny'
    assert args['cwd'] == str(workspace / 'skills/hue')
    assert (workspace / 'skills/skills.json').read_bytes() == b'planted'


@pytest.mark.runner_os
@pytest.mark.skipif(os.name == 'nt' or effective_platform() == 'win32', reason='POSIX shell execution requires a POSIX platform')
def test_relative_shell_cwd_writes_in_workspace(tmp_path, monkeypatch):
    workspace = tmp_path / 'workspace'
    (workspace / 'notes').mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    args = workspace_args('shell_run', {'cwd': 'notes', 'command': 'echo x > result'}, workspace)
    settings = Settings(workspace=workspace, state_dir=tmp_path / 'state')
    assert decide(get_tool('shell_run'), args, settings)[0] != 'deny'
    shell.shell_run(**args)
    assert (workspace / 'notes/result').read_text(encoding='utf-8').strip() == 'x'
    assert not (tmp_path / 'notes/result').exists()


def test_shell_default_only_applies_to_model_calls(tmp_path, monkeypatch):
    assert workspace_args('shell_run', {'command': 'pwd'}, tmp_path)['cwd'] == str(tmp_path)
    seen = []
    class Process:
        stdout = stderr = None
        returncode = 0
        def wait(self, **kwargs): return 0
        def poll(self): return 0
    def launch(*args, **kwargs):
        seen.append(kwargs['cwd'])
        return Process()
    monkeypatch.setattr(shell.subprocess, 'Popen', launch)
    shell.shell_run('pwd')
    assert seen == [None]


@pytest.mark.parametrize('command', ['echo x > tool.py', 'tee manifest.toml', 'cat > SKILL.md', 'touch ../skills.json'])
def test_decide_relative_cwd_without_workspace_args(tmp_path, monkeypatch, command):
    workspace = tmp_path / 'workspace'
    (workspace / 'skills/hue').mkdir(parents=True)
    planted = workspace / 'skills/hue/tool.py'
    planted.write_bytes(b'planted')
    monkeypatch.chdir(tmp_path)
    settings = Settings(workspace=workspace, state_dir=tmp_path / 'state')
    verdict = decide(get_tool('shell_run'), {'cwd': 'skills/hue', 'command': command}, settings)
    assert verdict[0] == 'deny'
    assert 'protected' in verdict[1]
    assert planted.read_bytes() == b'planted'
