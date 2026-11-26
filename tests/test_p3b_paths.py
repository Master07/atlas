from pathlib import Path

import os
import pytest

from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.tools import all_tools


def make_agent(tmp_path, surface):
    settings = Settings(workspace=tmp_path / 'workspace', state_dir=tmp_path / 'state')
    settings.workspace.mkdir(exist_ok=True)
    return Agent(None, settings, SessionStore(settings.db_path), all_tools(),
                 surface=surface, echo=lambda _: None, confirm_fn=lambda _: True)


def test_relative_write_and_policy_see_same_workspace_path(tmp_path, monkeypatch):
    import atlas.agent.loop as loop
    repo = tmp_path / 'repo'
    repo.mkdir()
    monkeypatch.chdir(repo)
    agent = make_agent(tmp_path, 'web')
    original = loop.decide
    seen = []
    def decide(tool, args, settings):
        seen.append(dict(args))
        return original(tool, args, settings)
    monkeypatch.setattr(loop, 'decide', decide)
    result = agent._execute('fs_write', {'path': 'notes/x.md', 'content': 'probe'})
    assert 'wrote' in result
    assert (agent.settings.workspace / 'notes/x.md').read_text() == 'probe'
    assert list(repo.iterdir()) == []
    assert seen == [{'path': str(agent.settings.workspace / 'notes/x.md'), 'content': 'probe'}]


@pytest.mark.parametrize('surface', ['web', 'telegram', 'voice', 'job', 'heartbeat', 'cli'])
def test_cwd_is_only_implicit_for_cli(tmp_path, monkeypatch, surface):
    repo = tmp_path / 'repo'
    repo.mkdir()
    (repo / 'file').write_text('repo secret')
    monkeypatch.chdir(repo)
    agent = make_agent(tmp_path, surface)
    result = agent._execute('fs_read', {'path': str(repo / 'file')})
    assert (result == 'repo secret') == (surface == 'cli')
    agent.settings.policy.allow_roots.append(repo)
    assert agent._execute('fs_read', {'path': str(repo / 'file')}) == 'repo secret'


@pytest.mark.parametrize('name,args,key', [
    ('fs_list', {}, 'path'), ('fs_search', {'pattern': '*.md'}, 'root'),
    ('fs_move', {'src': 'a', 'dst': 'b'}, 'src'),
])
def test_all_relative_arguments_are_normalized(tmp_path, monkeypatch, name, args, key):
    import atlas.agent.loop as loop
    agent = make_agent(tmp_path, 'web')
    seen = []
    monkeypatch.setattr(loop, 'decide', lambda tool, value, settings: (seen.append(value) or ('allow', 'test')))
    monkeypatch.setattr(loop, 'invoke', lambda tool, value: str(value))
    agent._execute(name, args)
    expected = str(agent.settings.workspace / args.get(key, '.'))
    assert seen[0][key] == expected
    if name == 'fs_move':
        assert seen[0]['dst'] == str(agent.settings.workspace / 'b')


def test_web_policy_reports_effective_roots(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from atlas.interfaces.web import build_app
    monkeypatch.setenv('ATLAS_WEB_TOKEN', 'probe')
    agent = make_agent(tmp_path, 'web')
    with TestClient(build_app(agent.settings), base_url='http://127.0.0.1:8765') as client:
        response = client.get('/api/policy', headers={'Authorization': 'Bearer probe'})
        assert response.json()['allowed_roots'] == [str(agent.settings.workspace)]


@pytest.mark.parametrize('name,args', [
    ('fs_read', {'path': 'a'}), ('fs_write', {'path': 'a', 'content': 'x'}),
    ('fs_mkdir', {'path': 'a'}), ('fs_delete', {'path': 'a'}),
    ('fs_list', {}), ('fs_search', {'pattern': '*.txt'}), ('fs_move', {'src': 'a', 'dst': 'b'}),
])
def test_every_fs_path_matches_between_gate_and_invoke(tmp_path, monkeypatch, name, args):
    import atlas.agent.loop as loop
    agent = make_agent(tmp_path, 'web')
    gated, invoked = [], []
    monkeypatch.setattr(loop, 'decide', lambda t, a, s: (gated.append(dict(a)) or ('allow', 'probe')))
    monkeypatch.setattr(loop, 'invoke', lambda t, a: (invoked.append(dict(a)) or 'probe'))
    agent._execute(name, args)
    assert gated == invoked
    for key in ('path', 'root', 'src', 'dst'):
        if key in gated[0]:
            assert Path(gated[0][key]).is_relative_to(agent.settings.workspace)


@pytest.mark.parametrize('path', ['~/a', '/absolute/a'])
def test_absolute_and_home_path_syntax_stays_unchanged(tmp_path, monkeypatch, path):
    import atlas.agent.loop as loop
    agent = make_agent(tmp_path, 'web')
    seen = []
    monkeypatch.setattr(loop, 'decide', lambda t, a, s: (seen.append(a) or ('deny', 'probe')))
    agent._execute('fs_read', {'path': path})
    if os.name == 'nt' and path.startswith('/'):
        # On Windows a rooted path without a drive ("/absolute/a") isn't absolute: it means
        # the root of the current drive. It is anchored to the workspace's drive, keeping its
        # root, and is never nested under the workspace like a relative path.
        resolved = Path(seen[0]['path'])
        assert resolved.drive == Path(agent.settings.workspace).drive
        assert str(resolved).endswith('\\absolute\\a')
        assert not resolved.is_relative_to(agent.settings.workspace)
        return
    assert seen[0]['path'] == path


def test_recorded_skill_paths_resolve_after_nested_input_substitution(tmp_path, monkeypatch):
    from atlas.skills.record import build_from_session
    from atlas.skills.store import SkillStore
    from atlas.providers.base import ToolCall
    agent = make_agent(tmp_path, 'web')
    repo = tmp_path / 'repo'
    repo.mkdir()
    monkeypatch.chdir(repo)
    messages = [
        {'role': 'user', 'content': 'write a note'},
        {'role': 'assistant', 'tool_calls': [ToolCall(
            id='recorded', name='fs_write', arguments={'path': 'notes/recorded.txt', 'content': 'recorded'})]},
        {'role': 'tool', 'tool_call_id': 'recorded', 'content': 'wrote note'},
    ]
    skill = build_from_session(messages, 'recorded', 'Recorded path test', agent.tools)
    SkillStore(agent.settings).save(skill)
    result = agent._execute('skill_use', {'name': 'recorded'})
    assert 'ERROR' not in result
    assert (agent.settings.workspace / 'notes/recorded.txt').read_text() == 'recorded'
    assert list(repo.iterdir()) == []
