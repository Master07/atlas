from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.approvals import Approval, ApprovalBroker
from atlas.config import Settings
from atlas.tools import get_tool


def test_confirmation_and_broker_payload_keep_tool_call_id(tmp_path, monkeypatch):
    settings = Settings(workspace=tmp_path, state_dir=tmp_path / 'state')
    seen = []
    agent = Agent(None, settings, SessionStore(settings.db_path), [get_tool('fs_write')],
                  surface='web', echo=lambda _: None,
                  confirm_detail_fn=lambda c: (seen.append(c) or False))
    agent._execute('fs_write', {'path': 'x', 'content': 'body'}, call_id='call-123')
    assert seen[0].call_id == 'call-123'
    assert ApprovalBroker().payload(Approval('a', 'web', seen[0]))['call_id'] == 'call-123'
