from fastapi.testclient import TestClient
from atlas.config import Settings
from atlas.interfaces.web import build_app
from atlas.skills.model import build_skill
from atlas.skills.store import SkillStore


def test_skill_dry_run_uses_same_workspace_paths_as_execution(tmp_path, monkeypatch):
    repo = tmp_path / 'repo'
    repo.mkdir()
    monkeypatch.chdir(repo)
    monkeypatch.setenv('ATLAS_WEB_TOKEN', 'probe')
    settings = Settings(workspace=tmp_path / 'workspace', state_dir=tmp_path / 'state')
    SkillStore(settings).save(build_skill(name='paths', description='check paths', body='Check paths', steps=[
        {'tool': 'fs_write', 'args': {'path': 'notes/x.md', 'content': 'x'}},
        {'tool': 'fs_move', 'args': {'src': 'notes/x.md', 'dst': 'notes/y.md'}},
        {'tool': 'fs_search', 'args': {'pattern': '*.md'}},
    ]))
    with TestClient(build_app(settings), base_url='http://127.0.0.1:8765') as client:
        response = client.post('/api/skills/paths/test', json={'inputs': {}},
                               headers={'Authorization': 'Bearer probe'})
    assert response.status_code == 200
    steps = response.json()['steps']
    assert steps[0]['args']['path'] == str(settings.workspace / 'notes/x.md')
    assert steps[0]['verdict'] == 'ask'
    assert steps[1]['args']['src'] == str(settings.workspace / 'notes/x.md')
    assert steps[1]['args']['dst'] == str(settings.workspace / 'notes/y.md')
    assert steps[2]['args']['root'] == str(settings.workspace)
    assert list(repo.iterdir()) == []
    assert not (settings.workspace / 'notes').exists()
