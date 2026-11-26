from pathlib import Path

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
