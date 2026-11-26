"""Exercise the cockpit HTTP contract and real agent gate without a model/server socket."""
import json
import time

from fastapi.testclient import TestClient
from atlas.config import Settings
from atlas.interfaces.web import build_app
from atlas.providers.base import LLMResponse, ToolCall


def test_login_approval_workspace_title_audit_and_logout(tmp_path, monkeypatch, caplog):
    from atlas.interfaces import web

    class Model:
        def __init__(self): self.calls = 0
        def chat(self, messages, tools):
            self.calls += 1
            if self.calls == 1:
                return LLMResponse(text=None, tool_calls=[ToolCall(
                    id='write', name='fs_write', arguments={'path': 'notes/x.md', 'content': 'probe'})])
            return LLMResponse(text='Written', tool_calls=[])

    monkeypatch.setattr(web, 'build_client', lambda *a, **kw: Model())
    monkeypatch.setenv('ATLAS_WEB_TOKEN', 'flow-secret')
    repo = tmp_path / 'repo'
    repo.mkdir()
    monkeypatch.chdir(repo)
    settings = Settings(workspace=tmp_path / 'workspace', state_dir=tmp_path / 'state')
    app = build_app(settings)
    origin = 'http://127.0.0.1:8765'
    with TestClient(app, base_url=origin, headers={'Origin': origin}) as client:
        assert client.get('/api/health').status_code == 401
        assert client.get('/', headers={'Host': 'foreign:8765'}).status_code == 421
        for bad in ('https://foreign.example', 'null'):
            assert client.post('/api/login', json={'token': 'flow-secret'}, headers={'Origin': bad}).status_code == 403
        response = client.post('/api/login', json={'token': 'flow-secret'})
        assert response.status_code == 200
        assert 'HttpOnly' in response.headers['set-cookie']
        assert 'SameSite=strict' in response.headers['set-cookie']
        for bad in ('https://foreign.example', 'null'):
            assert client.post('/api/sessions', headers={'Origin': bad}).status_code == 403
        sid = client.post('/api/sessions').json()['id']
        response = client.post(f'/api/sessions/{sid}/run', json={'text': 'Write a workspace note'})
        assert response.status_code == 202
        deadline = time.monotonic() + 5
        while True:
            pending = client.get('/api/approvals').json()['live']
            if pending: break
            assert time.monotonic() < deadline
            time.sleep(.01)
        approval = pending[0]
        assert approval['args']['path'] == str(settings.workspace / 'notes/x.md')
        row = next(s for s in client.get('/api/sessions').json()['sessions'] if s['id'] == sid)
        assert row['title'] == 'Write a workspace note'
        assert not (settings.workspace / 'notes/x.md').exists()
        assert client.post('/api/approvals/' + approval['id'], json={'decision': 'allow'}).status_code == 200
        while app.state.sessions.runners[sid]['busy']:
            assert time.monotonic() < deadline
            time.sleep(.01)
        assert (settings.workspace / 'notes/x.md').read_text() == 'probe'
        assert list(repo.iterdir()) == []
        assert client.get(f'/api/sessions/{sid}').json()['messages'][-1]['text'] == 'Written'
        audit = client.get('/api/audit').json()['records']
        assert any(r['session_id'] == sid and r['tool'] == 'fs_write' and r['ok']
                   and r['approval'] == 'allow' for r in audit)
        events = [e for e in app.state.bus.ring if e['session_id'] == sid]
        assert [e['kind'] for e in events] == [
            'run_started', 'message', 'tool_start', 'approval', 'approval_resolved', 'tool_end', 'message', 'done']
        old = client.cookies.get('atlas_session')
        assert client.post('/api/logout').status_code == 200
        response = client.get('/api/health', headers={'Cookie': 'atlas_session=' + old})
        assert response.status_code == 401
        old_cookie_status = response.status_code
        for response in (response, client.get('/missing'), client.get('/')):
            assert 'unsafe-inline' not in response.headers['content-security-policy']
            assert not any(k.startswith('access-control-') for k in response.headers)
        assert 'flow-secret' not in caplog.text
        print(json.dumps({'transport': 'TestClient', 'title_pending': row['title'],
                          'workspace_file': 'notes/x.md', 'repo_untouched': True,
                          'events': [e['kind'] for e in events], 'old_cookie': old_cookie_status}))


def test_session_read_reports_an_existing_run(tmp_path, monkeypatch):
    monkeypatch.setenv('ATLAS_WEB_TOKEN', 'probe')
    app = build_app(Settings(workspace=tmp_path / 'workspace', state_dir=tmp_path / 'state'))
    with TestClient(app, base_url='http://127.0.0.1:8765', headers={'Authorization': 'Bearer probe'}) as client:
        sid = client.post('/api/sessions').json()['id']
        app.state.sessions.runners[sid] = {'runner': None, 'busy': True, 'used': 0}
        assert client.get('/api/sessions/' + sid).json()['running'] is True
        app.state.sessions.runners[sid]['busy'] = False
        assert client.get('/api/sessions/' + sid).json()['running'] is False
