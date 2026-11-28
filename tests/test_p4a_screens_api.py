"""Read-only tool review contracts and masking, without starting a server."""
import pytest
from test_web_security import client
from atlas.skills.store import SkillStore
from atlas.skills.tool import build_tool


@pytest.mark.parametrize('historical', [False, True])
def test_tool_review_fields_and_masking(client, monkeypatch, tmp_path, historical):
    monkeypatch.setenv('OPENAI_API_KEY', 'sk-PLANTED-REVIEW-SECRET-123456789')
    store = SkillStore(client.app.state.auth.settings)
    skill = build_tool('review', 'Review sk-PLANTED-REVIEW-SECRET-123456789', {},
                       'def run(ctx):\n return "sk-PLANTED-REVIEW-SECRET-123456789"\n',
                       '[permissions]\nread_paths=["data/sk-PLANTED-REVIEW-SECRET-123456789"]', 'Review')
    store.save(skill)
    client.headers['Authorization'] = 'Bearer test-secret'
    row = client.get('/api/skills').json()['skills'][0]
    assert row['kind'] == 'tool'
    url = '/api/skills/review' + ('/versions/1' if historical else '')
    response = client.get(url)
    data = response.json()
    assert data['kind'] == 'tool' and data['version'] == 1 and data['enabled'] is False
    assert data['manifest']['programs'] == []
    assert data['manifest']['read_paths'] and data['code'].startswith('def run(ctx):')
    assert data['os_sandbox']['state'] in {'on', 'off', 'unavailable'}
    assert data['os_sandbox']['reason'] and data['date']
    assert 'sk-PLANTED-REVIEW-SECRET-123456789' not in response.text
    assert data['ever_enabled'] is False
    store.set_enabled('review', True, version=1)
    store.set_enabled('review', False)
    assert client.get(url).json()['ever_enabled'] is True


def test_steps_kind(client):
    from atlas.skills.model import build_skill
    SkillStore(client.app.state.auth.settings).save(build_skill('routine', 'Routine', 'Body'))
    client.headers['Authorization'] = 'Bearer test-secret'
    assert client.get('/api/skills').json()['skills'][0]['kind'] == 'steps'


@pytest.mark.parametrize('field', ['kind', 'version', 'enabled', 'manifest', 'code', 'os_sandbox'])
def test_each_current_review_field(client, field):
    store = SkillStore(client.app.state.auth.settings)
    store.save(build_tool('review', 'Review', {}, 'def run(ctx):\n return "ok"', '[permissions]', 'Use'))
    client.headers['Authorization'] = 'Bearer test-secret'
    data = client.get('/api/skills/review').json()
    assert field in data


def test_sandbox_reason_is_masked(client, monkeypatch):
    from atlas.providers.errors import register_secret
    secret = 'PLANTED-SANDBOX-REASON-SECRET'
    register_secret(secret)
    monkeypatch.setattr('atlas.skills.runner.sandbox_command', lambda command, cwd: (command, 'off', secret))
    SkillStore(client.app.state.auth.settings).save(
        build_tool('review', 'Review', {}, 'def run(ctx):\n return "ok"', '[permissions]', 'Use'))
    client.headers['Authorization'] = 'Bearer test-secret'
    response = client.get('/api/skills/review')
    assert 'os_sandbox' in response.json()
    assert secret not in response.text
