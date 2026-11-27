"""Quoted wrapped credentials are masked at every tool-error exit."""
import json
import time
import pytest
from typer.testing import CliRunner
from atlas import cli
from atlas.agent import Agent, AgentRunner
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.providers.base import LLMResponse, ToolCall
from atlas.providers.errors import sanitize
from atlas.tools.base import Tool
from test_k2_sanitize_enforced import _web_app_and_client
from test_k6_cli_model_errors import _isolate

CHUNKS = ['abcd1234', 'efgh5678', 'ijkl9012']


def safe(text):
    assert '[redacted]' in text
    assert all(chunk not in text for chunk in CHUNKS)


@pytest.mark.parametrize('quote', ['"', "'"])
def test_exact_repro(quote):
    safe(sanitize('api_key=' + quote + '\n'.join(CHUNKS) + quote))


@pytest.mark.parametrize('quote', ['"', "'"])
def test_throwing_tool_all_exits(quote, tmp_path, monkeypatch):
    _isolate(monkeypatch, tmp_path)
    def broken():
        raise RuntimeError('api_key=' + quote + '\n'.join(CHUNKS) + quote)
    tool = Tool('broken', '', {'type':'object','properties':{}}, 'safe', broken)
    class Client:
        def chat(self, messages, tools):
            if messages[-1]['role'] == 'tool':
                return LLMResponse(text=messages[-1]['content'])
            return LLMResponse(text=None, tool_calls=[ToolCall('broken', 'broken', {})])
    events = []
    agent = Agent(Client(), Settings(workspace=tmp_path/'ws', state_dir=tmp_path/'st'),
                  SessionStore(tmp_path/'s.db'), [tool], on_event=lambda k,d: events.append((k,d)))
    safe(AgentRunner(agent).run('hi'))
    safe(json.dumps([d['output'] for k,d in events if k == 'tool_end']))
    assert any(k == 'done' for k,d in events)
    monkeypatch.setattr('atlas.interfaces.web.all_tools', lambda: [tool])
    app, client = _web_app_and_client(monkeypatch, Client())
    response = client.post('/api/run', json={'instruction':'hi'})
    assert response.status_code == 200
    safe(response.text)
    response = client.post('/api/sessions')
    assert response.status_code == 200
    sid = response.json()['id']
    assert client.post(f'/api/sessions/{sid}/run', json={'text':'hi'}).status_code == 202
    for _ in range(200):
        if not app.state.sessions.runners.get(sid, {}).get('busy'): break
        time.sleep(.01)
    session_events = [e for e in app.state.bus.ring if e.get('session_id') == sid]
    assert {'tool_end', 'done'} <= {e['kind'] for e in session_events}
    safe(json.dumps(session_events))
    history = client.get(f'/api/sessions/{sid}')
    assert history.status_code == 200
    safe(history.text)
    monkeypatch.setattr(cli, 'all_tools', lambda: [tool])
    monkeypatch.setattr(cli, 'build_client', lambda *a, **k: Client())
    result = CliRunner().invoke(cli.app, ['run','hi'], env={'COLUMNS':'400'})
    assert result.exit_code == 0
    safe(result.output)
