import threading
import time
from concurrent.futures import ThreadPoolExecutor
from fastapi.testclient import TestClient
from atlas.config import Settings
from atlas.interfaces.web import build_app
from atlas.providers.base import LLMResponse


def test_concurrent_sessions_and_busy(monkeypatch):
    gate = threading.Event()
    entered = threading.Barrier(3)
    class Client:
        def chat(self, messages, tools):
            entered.wait(timeout=5)
            gate.wait(timeout=5)
            return LLMResponse(text='answer', tool_calls=[])
    monkeypatch.setattr('atlas.interfaces.web.build_client', lambda *a, **k: Client())
    app = build_app(Settings())
    with TestClient(app, base_url='http://127.0.0.1:8765', headers={'Authorization':'Bearer '+app.state.auth.token}) as c:
        ids = [c.post('/api/sessions').json()['id'] for _ in range(2)]
        try:
            for sid in ids:
                assert c.post(f'/api/sessions/{sid}/run', json={'text': sid}).status_code == 202
            entered.wait(timeout=5)
            assert c.post(f'/api/sessions/{ids[0]}/run', json={'text':'again'}).status_code == 409
            assert c.delete(f'/api/sessions/{ids[0]}').status_code == 409
            assert all(app.state.sessions.runners[s]['busy'] for s in ids)
        finally:
            gate.set()
        for _ in range(100):
            if not any(app.state.sessions.runners[s]['busy'] for s in ids): break
            time.sleep(.01)
        for sid in ids:
            data = c.get(f'/api/sessions/{sid}').json()
            assert [m['text'] for m in data['messages']] == [sid, 'answer']
            assert any(e['session_id'] == sid and e['kind'] == 'done' for e in app.state.bus.ring)
            assert c.delete(f'/api/sessions/{sid}').status_code == 204
            assert c.get(f'/api/sessions/{sid}').status_code == 404
        assert c.get('/api/sessions/not-an-id').status_code == 404


def test_manager_eviction_and_metadata(tmp_path):
    from atlas.agent.sessions import SessionManager
    from atlas.agent.runner import AgentBusy
    from atlas.agent.session import SessionStore
    import pytest
    store = SessionStore(tmp_path/'db')
    ids = [store.new() for _ in range(3)]
    manager = SessionManager(store, lambda sid: object(), cap=2)
    manager.reserve(ids[0]); manager.reserve(ids[1])
    with pytest.raises(AgentBusy): manager.reserve(ids[2])
    manager.release(ids[1]); manager.reserve(ids[2])
    assert ids[0] in manager.runners and ids[1] not in manager.runners
    store.save(ids[0], [{'role':'user', 'content':'hi\x00\n'+'a'*100}])
    row = next(r for r in store.list() if r['id'] == ids[0])
    assert len(row['title']) == 80 and '\x00' not in row['title'] and row['message_count'] == 1
