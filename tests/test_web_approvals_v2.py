import threading
import time
from atlas.approvals import ApprovalBroker, Confirmation


def test_full_url_metadata():
    broker = ApprovalBroker(timeout=2)
    url = 'https://example.com:8443/a?x=' + 'z'*2048 + '&x=second'
    conf = Confirmation('web_fetch', 'allow?', {'url':url}, session_id='s', risk='confirm')
    worker = threading.Thread(target=lambda: broker.decide('web', conf))
    worker.start()
    try:
        for _ in range(100):
            if broker.list_pending(): break
            time.sleep(.01)
        a = broker.list_pending()[0]
        assert a['args']['url'] == url
        assert a['url_parts']['url'] == {'scheme':'https', 'host':'example.com', 'port':8443, 'path':'/a', 'query':[['x','z'*2048],['x','second']]}
        assert a['expires_at'] > a['created_at'] and a['session_id'] == 's'
        assert a['risk'] == 'confirm'
    finally:
        if broker.list_pending(): broker.resolve(broker.list_pending()[0]['id'], 'deny')
        worker.join()


def test_memory_tamper(client, tmp_path):
    from atlas.memory_maintenance import propose_unattended, proposal_path
    settings = client.app.state.auth.settings
    settings.workspace = tmp_path
    aid = propose_unattended(settings, '# MEMORY.md\nGood\n')
    proposal_path(settings).write_text('# MEMORY.md\nTampered\n', encoding='utf-8')
    r = client.post('/api/approvals/'+aid, json={'decision':'allow'}, headers={'Authorization':'Bearer test-secret'})
    assert r.status_code == 409
    assert not settings.memory_file.exists()

from test_web_security import client


def test_taint_only_tool_results(tmp_path):
    from atlas.agent import Agent
    from atlas.agent.session import SessionStore
    from atlas.config import Settings
    from atlas.providers.base import LLMResponse, ToolCall
    from atlas.tools.base import Tool
    captured = []
    secret = 'confidential-file-text-123456'
    class Client:
        def __init__(self): self.n = 0
        def chat(self, messages, tools):
            self.n += 1
            if self.n == 1: return LLMResponse(text='', tool_calls=[ToolCall('r', 'fs_read', {'path':str(tmp_path/'file')})])
            if self.n == 2: return LLMResponse(text='', tool_calls=[ToolCall('u', 'send', {'url':'https://example.com/?q='+secret})])
            return LLMResponse(text='done', tool_calls=[])
    settings = Settings(workspace=tmp_path, state_dir=tmp_path/'state')
    tools = [Tool('fs_read','read',{},'safe',lambda path: secret), Tool('send','send',{},'confirm',lambda url:'sent')]
    a = Agent(Client(), settings, SessionStore(settings.db_path), tools, echo=lambda x:None, confirm_detail_fn=lambda c: captured.append(c) or True)
    a.run('read the file')
    assert captured[-1].tainted and captured[-1].query_has_tainted_text
    a.client.n = 1
    a.run(secret)
    assert not captured[-1].tainted


def test_jobs_and_memory_shared_resolvers_and_events(client, monkeypatch, tmp_path):
    from atlas import job_approvals, memory_maintenance
    settings = client.app.state.auth.settings
    settings.workspace = tmp_path
    client.headers['Authorization'] = 'Bearer test-secret'
    job = job_approvals.request(settings, 'write', {}, 'test', 30)
    mem = memory_maintenance.propose_unattended(settings, '# MEMORY.md\nnew\n')
    data = client.get('/api/approvals').json()
    assert data['jobs'][0]['id'] == job and data['memory'][0]['id'] == mem
    assert len([e for e in client.app.state.bus.ring if e['kind'] == 'approval']) == 2
    original_job, original_memory = job_approvals.resolve, memory_maintenance.resolve_proposal_approval
    calls=[]
    def job_spy(*args): calls.append('job'); return original_job(*args)
    def memory_spy(*args): calls.append('memory'); return original_memory(*args)
    monkeypatch.setattr(job_approvals, 'resolve', job_spy)
    monkeypatch.setattr(memory_maintenance, 'resolve_proposal_approval', memory_spy)
    for aid in (job,mem):
        assert client.post('/api/approvals/'+aid, json={'decision':'allow'}).status_code == 200
    assert calls == ['job','memory','job']
    assert settings.memory_file.read_text(encoding='utf-8') == '# MEMORY.md\nnew\n'


def test_taint_exact_match_and_base64_miss():
    import base64
    from atlas.taint import flags
    record = 'confidential-file-text-123456'
    match = flags({'url': 'https://example.com/?q=' + record}, record)
    assert match == {'tainted': True, 'tainted_args': ['url'], 'query_has_tainted_text': True}
    encoded = base64.b64encode(record.encode()).decode()
    miss = flags({'url': 'https://example.com/?q=' + encoded}, record)
    assert miss == {'tainted': False, 'tainted_args': [], 'query_has_tainted_text': False}


def test_taint_limits_are_documented():
    from pathlib import Path
    docs = (Path(__file__).resolve().parents[1] / 'docs/web/API.md').read_text(encoding='utf-8')
    for limitation in ('advisory', 'base64', 'boilerplate', '`tainted: false`'):
        assert limitation in docs
