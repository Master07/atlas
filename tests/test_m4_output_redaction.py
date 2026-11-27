import asyncio
import json
import time
from types import SimpleNamespace
import pytest
from typer.testing import CliRunner
from atlas import cli
from atlas.agent import Agent, AgentRunner
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.providers.base import LLMResponse, ToolCall
from atlas.providers.errors import register_secret, reset_known_secrets
from atlas.interfaces.events import EventBus
from atlas.tools.base import Tool, invoke
from test_k2_sanitize_enforced import _web_app_and_client
from test_k6_cli_model_errors import _isolate

SECRET = 'sk-'+'d'*48
TOOL_SECRET = 'sk-'+'e'*48
class Client:
    def __init__(self, text=SECRET):
        self.text = text
    def chat(self, *a, **k):
        return LLMResponse(text=self.text)

@pytest.fixture(autouse=True)
def registered():
    reset_known_secrets()
    register_secret(SECRET)
    yield
    reset_known_secrets()

def absent(text, secret=SECRET):
    for i in range(len(secret)-7):
        assert secret[i:i+8] not in text

def test_runner_and_events(tmp_path):
    events = []
    agent = Agent(Client(), Settings(workspace=tmp_path/'ws', state_dir=tmp_path/'st'), SessionStore(tmp_path/'s.db'), [], on_event=lambda k,d: events.append((k,d)))
    absent(AgentRunner(agent).run('hi'))
    absent(json.dumps(events))
    assert {'message','done'} <= {k for k,d in events}

def test_api_history_and_session_events(monkeypatch):
    app, client = _web_app_and_client(monkeypatch, Client())
    response = client.post('/api/run', json={'instruction':'hi'})
    assert response.status_code == 200
    absent(response.text)
    created = client.post('/api/sessions')
    assert created.status_code == 200
    sid = created.json()['id']
    assert client.post(f'/api/sessions/{sid}/run', json={'text':'hi'}).status_code == 202
    for _ in range(200):
        if not app.state.sessions.runners.get(sid, {}).get('busy'): break
        time.sleep(.01)
    events = [e for e in app.state.bus.ring if e.get('session_id') == sid]
    assert 'done' in {e['kind'] for e in events}
    absent(json.dumps(events))
    history = client.get(f'/api/sessions/{sid}')
    assert history.status_code == 200
    absent(history.text)

def test_tool_exception_and_tool_end(tmp_path):
    def broken():
        raise RuntimeError(TOOL_SECRET)
    tool = Tool('broken', '', {'type':'object','properties':{}}, 'safe', broken)
    absent(invoke(tool, {}), TOOL_SECRET)
    events = []
    agent = Agent(Client(), Settings(workspace=tmp_path/'ws',state_dir=tmp_path/'st'), SessionStore(tmp_path/'s.db'), [tool], on_event=lambda k,d: events.append((k,d)))
    agent.new_session()
    agent._execute('broken', {}, 'test')
    absent(json.dumps(events), TOOL_SECRET)
    assert any(k == 'tool_end' for k,d in events)

@pytest.mark.parametrize('kind', ['message','done','tool_end','approval_requested','job_approval'])
def test_bus_exit(kind):
    bus = EventBus()
    bus.publish(kind, {'text': SECRET, 'nested': [{'preview': SECRET}]})
    absent(json.dumps(list(bus.ring)))

def test_cli_exit(tmp_path, monkeypatch):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(cli, 'build_client', lambda *a, **k: Client())
    result = CliRunner().invoke(cli.app, ['run','hi'], env={'COLUMNS':'400'})
    assert result.exit_code == 0
    absent(result.output)

def test_redactor_uncapped_and_length_preserving():
    from atlas.providers.errors import redact_secrets
    normal = ('A normal reply about the task-run and basic models.\n'*500)[:20000]
    assert redact_secrets(normal) == normal
    text = normal + SECRET + normal
    out = redact_secrets(text)
    assert len(out) == len(text)
    absent(out)

def test_scheduler_and_log_exits(tmp_path, monkeypatch):
    from atlas import scheduler
    settings = Settings(workspace=tmp_path/'ws',state_dir=tmp_path/'st')
    delivered = []
    monkeypatch.setattr(scheduler, 'deliver', lambda s,t: delivered.append(t))
    runner = SimpleNamespace(run=lambda *a,**k: SECRET, reset=lambda: None)
    absent(scheduler.run_job(runner, settings, 'demo', 'hi'))
    absent(scheduler.run_heartbeat(runner, settings))
    absent(json.dumps(delivered))
    for path in settings.state_dir.glob('*.log'):
        absent(path.read_text())

def test_telegram_approval_exit():
    from atlas.interfaces.telegram import send_approval
    from atlas.approvals import Confirmation
    texts = []
    class Bot:
        async def send_message(self, chat_id, text, **kwargs):
            texts.append(text)
    confirmation = Confirmation('shell', 'approve?', {'command':SECRET}, SECRET)
    asyncio.run(send_approval(Bot(), 123, confirmation, 'test'))
    absent(json.dumps(texts))

def test_normal_20kb_reply_through_api_runner_events(monkeypatch, tmp_path):
    normal = ('Ordinary prose about tasks and basic models.\n' * 500)[:20000]
    events = []
    agent = Agent(Client(normal), Settings(workspace=tmp_path/'ws', state_dir=tmp_path/'st'),
                  SessionStore(tmp_path/'s.db'), [], on_event=lambda k,d: events.append((k,d)))
    assert AgentRunner(agent).run('hi') == normal
    assert next(d['reply'] for k,d in events if k == 'done') == normal
    assert next(d['text'] for k,d in events if k == 'message' and d['role'] == 'assistant') == normal
    _, client = _web_app_and_client(monkeypatch, Client(normal))
    assert client.post('/api/run', json={'instruction':'hi'}).json()['reply'] == normal

def test_throwing_tool_through_http_history_and_session_events(monkeypatch):
    def broken():
        raise RuntimeError(TOOL_SECRET)
    tool = Tool('broken', '', {'type':'object','properties':{}}, 'safe', broken)
    monkeypatch.setattr('atlas.interfaces.web.all_tools', lambda: [tool])
    class ToolClient:
        def chat(self, messages, tools):
            if messages[-1]['role'] == 'tool':
                return LLMResponse(text=messages[-1]['content'])
            return LLMResponse(text=None, tool_calls=[ToolCall('broken', 'broken', {})])
    app, client = _web_app_and_client(monkeypatch, ToolClient())
    response = client.post('/api/run', json={'instruction':'hi'})
    assert response.status_code == 200
    absent(response.text, TOOL_SECRET)
    assert 'RuntimeError' in response.json()['reply']
    created = client.post('/api/sessions')
    assert created.status_code == 200
    sid = created.json()['id']
    assert client.post(f'/api/sessions/{sid}/run', json={'text':'hi'}).status_code == 202
    for _ in range(200):
        if not app.state.sessions.runners.get(sid, {}).get('busy'): break
        time.sleep(.01)
    events = [e for e in app.state.bus.ring if e.get('session_id') == sid]
    assert {'tool_end', 'done'} <= {e['kind'] for e in events}
    absent(json.dumps(events), TOOL_SECRET)
    history = client.get(f'/api/sessions/{sid}')
    assert history.status_code == 200
    absent(history.text, TOOL_SECRET)

def test_registered_output_variants_and_strong_formats():
    from atlas.providers.errors import redact_secrets
    import base64
    import urllib.parse
    for secret in ['plain secret/with+chars', SECRET]:
        register_secret(secret)
        for value in [secret, urllib.parse.quote_plus(secret), urllib.parse.quote(secret, safe=''),
                      ''.join(f'%{b:02x}' for b in secret.encode()),
                      base64.b64encode(secret.encode()).decode(),
                      base64.urlsafe_b64encode(secret.encode()).decode(),
                      base64.urlsafe_b64encode(secret.encode()).decode().rstrip('=')]:
            out = redact_secrets(value)
            assert len(out) == len(value)
            assert '*' in out
            absent(out, value)
    for prefix in ['sk-', 'AIza', 'xai-', 'gsk_', 'hf_', 'ghp_', 'gho_']:
        value = prefix + 'a'*48
        assert redact_secrets(value) == '*'*len(value)
    jwt = 'eyJ' + 'a'*20 + '.'+'b'*20+'.'+'c'*20
    assert redact_secrets(jwt) == '*'*len(jwt)
