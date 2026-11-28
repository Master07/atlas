from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.skills.store import SkillStore
from atlas.skills.tool import build_tool
from atlas.tools import all_tools

ARGS = dict(name='spending', description='Summarise spending.', inputs={},
            code='def run(ctx, **args):\n return "one"\n',
            manifest='[permissions]\nread_paths=["statements"]', when_to_use='Use for spending.')

class Scripted:
    def __init__(self, callback=None):
        self.callback = callback
        self.calls = []
    def chat(self, messages, tools):
        self.calls.append((list(messages), tools))
        return self.callback(messages, tools, len(self.calls))

def make_agent(tmp_path, **kwargs):
    settings = Settings(workspace=tmp_path/'ws', state_dir=tmp_path/'state', memory_autolog=False)
    a = Agent(Scripted(), settings, SessionStore(tmp_path/'s.db'), all_tools(),
              echo=lambda _: None, **kwargs)
    a.new_session()
    return a

def save_tool(a, enabled=True, **changes):
    store = SkillStore(a.settings)
    skill = build_tool(**(ARGS | changes))
    store.save(skill)
    if enabled:
        store.set_enabled(skill.name, True)
    return store
