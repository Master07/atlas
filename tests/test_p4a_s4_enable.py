import asyncio
import pytest
from typer.testing import CliRunner
from atlas.skills.model import SkillError
from atlas.skills.store import SkillStore
from p4a_s4_helpers import make_agent, save_tool
from test_web_security import client


@pytest.mark.parametrize('answer', [False, True])
def test_cli_reviews_full_code_defaults_no(tmp_path, monkeypatch, capsys, answer):
    import atlas.cli as cli
    a = make_agent(tmp_path)
    store = save_tool(a, enabled=False)
    monkeypatch.setattr(cli, 'load_settings', lambda: a.settings)
    monkeypatch.setattr(cli.sys.stdin, 'isatty', lambda: True)
    defaults = []
    monkeypatch.setattr(cli.typer, 'confirm', lambda q, default: defaults.append(default) or answer)
    cli.skills_enable('spending')
    text = capsys.readouterr().out
    assert 'def run(ctx, **args):' in text and 'return "one"' in text
    assert 'Files it can read: statements' in text and 'You are the safety check.' in text
    assert defaults == [False]
    assert store.is_enabled('spending') == answer


def test_cli_refuses_without_terminal(tmp_path, monkeypatch):
    import atlas.cli as cli
    a = make_agent(tmp_path)
    store = save_tool(a, enabled=False)
    monkeypatch.setattr(cli, 'load_settings', lambda: a.settings)
    result = CliRunner().invoke(cli.app, ['skills','enable','spending'], input='y\n')
    assert result.exit_code != 0 and 'terminal' in result.output.lower()
    assert not store.is_enabled('spending')


@pytest.mark.parametrize('body', [None, {}, {'confirm':False,'version':1}, {'confirm':True,'version':2}, {'confirm':True,'version':True}, {'confirm':'true','version':1}, [], 'yes', {'confirm':True,'version':'1'}])
def test_api_requires_confirmation_and_current_version(client, body):
    store = SkillStore(client.app.state.auth.settings)
    from atlas.skills.tool import build_tool
    from p4a_s4_helpers import ARGS
    store.save(build_tool(**ARGS))
    client.headers['Authorization'] = 'Bearer test-secret'
    response = client.post('/api/skills/spending/enable', **({'json':body} if body is not None else {}))
    assert response.status_code == 409
    assert isinstance(response.json()['detail'], str)
    assert not store.is_enabled('spending')


def test_api_enables_and_disables_tool(client):
    store = SkillStore(client.app.state.auth.settings)
    from atlas.skills.tool import build_tool
    from p4a_s4_helpers import ARGS
    store.save(build_tool(**ARGS))
    client.headers['Authorization'] = 'Bearer test-secret'
    # The earlier guards must exist too; otherwise this test passes vacuously on the baseline.
    assert client.post('/api/skills/spending/enable').status_code == 409
    assert client.post('/api/skills/spending/enable', json={'confirm':True,'version':1}).status_code == 200
    assert store.is_enabled('spending')
    assert client.post('/api/skills/spending/disable').status_code == 200
    assert not store.is_enabled('spending')


def test_enable_rechecks_stored_code(tmp_path):
    a = make_agent(tmp_path)
    store = save_tool(a, enabled=False)
    (store.skill_path('spending').parent/'tool.py').write_text('import os\ndef run(ctx): return "bad"', encoding='utf-8')
    with pytest.raises(SkillError): store.set_enabled('spending', True)
    assert not store.is_enabled('spending')
    store.set_enabled('spending', False)  # disabling malformed code stays one step


def test_telegram_refuses_tool_enable(tmp_path, monkeypatch):
    from atlas.interfaces import telegram
    a = make_agent(tmp_path)
    store = save_tool(a, enabled=False)
    # This shared command handler is network-free and must never change tool state.
    assert hasattr(telegram, 'skills_command')
    text = telegram.skills_command(store, ['enable','spending'])
    assert text == 'Turn tools on from the computer'
    assert not store.is_enabled('spending')
    assert telegram.skills_command(store, ['disable','spending']) == 'disabled spending'


def test_enable_version_check_and_state_change_are_atomic(tmp_path, monkeypatch):
    import threading
    from atlas.skills.tool import build_tool
    from p4a_s4_helpers import ARGS
    a = make_agent(tmp_path)
    store = save_tool(a, enabled=False)
    original = SkillStore._set_enabled_state
    done = threading.Event()
    writers = []
    def publish():
        store.save(build_tool(**(ARGS | {'code':'def run(ctx, **args):\n return "two"'})))
        done.set()
    def set_state(self, name, enabled):
        if enabled:
            writer = threading.Thread(target=publish)
            writers.append(writer)
            writer.start()
            done.wait(.5)
        return original(self, name, enabled)
    monkeypatch.setattr(SkillStore, '_set_enabled_state', set_state)
    try:
        store.set_enabled('spending', True, version=1)
    finally:
        for writer in writers: writer.join(10)
    assert done.is_set() and store.load('spending').version == 2
    assert not store.is_enabled('spending')


@pytest.mark.parametrize('surface', ['api','cli','telegram'])
def test_routine_to_tool_conversion_cannot_bypass_review(client, tmp_path, monkeypatch, surface):
    from atlas.skills.model import build_skill
    from atlas.skills.tool import build_tool
    from p4a_s4_helpers import ARGS
    settings = client.app.state.auth.settings
    store = SkillStore(settings)
    store.save(build_skill('spending', 'Routine', 'Hello'))
    original = SkillStore.load
    changed = False
    def load(self, name):
        nonlocal changed
        loaded = original(self, name)
        if name == 'spending' and not changed:
            changed = True
            store.save(build_tool(**ARGS))
        return loaded
    monkeypatch.setattr(SkillStore, 'load', load)
    if surface == 'api':
        client.headers['Authorization'] = 'Bearer test-secret'
        assert client.post('/api/skills/spending/enable').status_code == 409
    elif surface == 'cli':
        import atlas.cli as cli
        monkeypatch.setattr(cli, 'load_settings', lambda: settings)
        assert CliRunner().invoke(cli.app, ['skills','enable','spending']).exit_code != 0
    else:
        from atlas.interfaces.telegram import skills_command
        assert 'changed' in skills_command(store, ['enable','spending'])
    assert changed and not store.is_enabled('spending')
