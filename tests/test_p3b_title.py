from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.providers.base import LLMResponse, ToolCall
from atlas.tools import all_tools


def test_title_saved_while_approval_is_pending(tmp_path):
    class Client:
        def chat(self, messages, tools):
            return LLMResponse(text=None, tool_calls=[ToolCall(
                id='write', name='fs_write', arguments={'path': 'notes/x.md', 'content': 'x'})])
    settings = Settings(workspace=tmp_path, state_dir=tmp_path / 'state')
    store = SessionStore(settings.db_path)
    checked = []
    def confirm(_):
        row = store.list()[0]
        assert row['title'] == 'Write a useful summary'
        assert row['message_count'] == 1
        checked.append(True)
        return False
    agent = Agent(Client(), settings, store, all_tools(), surface='web',
                  echo=lambda _: None, confirm_fn=confirm, max_turns=1)
    agent.run('Write a useful summary')
    assert checked == [True]
