from test_web_security import client


def test_policy_no_secrets_and_fieldtest_boundary(client, monkeypatch, tmp_path):
    monkeypatch.setenv('OPENAI_API_KEY','PLANTED-PROVIDER-SECRET')
    client.headers['Authorization'] = 'Bearer test-secret'
    r = client.get('/api/policy')
    assert r.status_code == 200
    assert 'PLANTED-PROVIDER-SECRET' not in r.text and 'test-secret' not in r.text
    assert 'protected_paths' in r.json() and 'config_file' in r.json()
    from atlas.secrets import _known_secret_names
    settings = client.app.state.auth.settings
    sources = r.json()['secrets']
    assert list(sources) == _known_secret_names(settings)
    assert sources['OPENAI_API_KEY'] == 'env'
    assert set(sources.values()) <= {'keyring', 'env', 'unset'}
    assert client.get('/api/fieldtest/summary', params={'dir':'/etc'}).status_code == 400


def test_skill_dry_run_never_invokes(client, monkeypatch, tmp_path):
    from atlas.skills.store import SkillStore
    from atlas.skills.model import build_skill
    settings = client.app.state.auth.settings
    settings.workspace = tmp_path
    store = SkillStore(settings)
    store.save(build_skill('demo','demo','body',steps=[{'tool':'fs_read','args':{'path':str(tmp_path/'file')}}], allowed_tools=['fs_read']))
    def forbidden(*a, **k): raise AssertionError('executed')
    monkeypatch.setattr('atlas.agent.loop.invoke', forbidden)
    monkeypatch.setattr('atlas.tools.base.invoke', forbidden)
    client.headers['Authorization'] = 'Bearer test-secret'
    r = client.post('/api/skills/demo/test', json={'inputs':{}})
    assert r.status_code == 200 and r.json()['steps'][0]['tool'] == 'fs_read'
    for action in ('disable','enable'):
        assert client.post('/api/skills/demo/'+action).status_code == 200
        assert client.get('/api/skills').json()['skills'][0]['enabled'] == (action == 'enable')
    assert 'SKILL.md' in client.get('/api/skills/demo').text or 'rendered' in client.get('/api/skills/demo').json()
    assert client.get('/api/skills/demo/versions/1').status_code == 200
    assert client.get('/api/memory').status_code == 200
    assert client.get('/api/jobs').status_code == 200


def test_fieldtest_summary_symlink_boundary(client, tmp_path):
    import json
    client.headers['Authorization']='Bearer test-secret'
    settings=client.app.state.auth.settings
    settings.workspace=tmp_path/'workspace'
    result=settings.workspace/'results'
    result.mkdir(parents=True)
    target=result/'results.jsonl'
    target.write_text(json.dumps({'pack':'skills','case':'test','verdict':'pass','ms':1,'machine':{'label':'local'}})+'\n',encoding='utf-8')
    r=client.get('/api/fieldtest/summary',params={'dir':str(result)})
    assert r.json()['summary']['local/skills']['pass']==1
    outside=tmp_path/'outside.jsonl'
    outside.write_text('{}\n',encoding='utf-8')
    target.unlink();target.symlink_to(outside)
    assert client.get('/api/fieldtest/summary',params={'dir':str(result)}).status_code==400


import pytest


@pytest.mark.parametrize('action', ['enable', 'disable'])
@pytest.mark.parametrize('existing_state', [False, True])
def test_missing_skill_toggle_writes_nothing(client, tmp_path, action, existing_state):
    from atlas.skills.store import SkillStore
    settings = client.app.state.auth.settings
    settings.workspace = tmp_path / 'workspace'
    store = SkillStore(settings)
    if existing_state:
        store.state_path.parent.mkdir(parents=True, exist_ok=True)
        store.state_path.write_text('{"disabled":{"other":true}}', encoding='utf-8')
    before = {p.relative_to(settings.state_dir): p.read_bytes()
              for p in settings.state_dir.rglob('*') if p.is_file()}
    response = client.post('/api/skills/well-formed-missing/' + action,
                           headers={'Authorization': 'Bearer test-secret'})
    assert response.status_code == 404
    assert {p.relative_to(settings.state_dir): p.read_bytes()
            for p in settings.state_dir.rglob('*') if p.is_file()} == before
