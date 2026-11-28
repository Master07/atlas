import pytest
from atlas.providers.base import LLMResponse, ToolCall
from atlas.skills.model import SkillError, build_skill
from atlas.skills.tool import build_tool
from atlas.tools import all_tools
from atlas.tools.base import tool
from p4a_s4_helpers import ARGS, make_agent, save_tool


def test_visibility_schema_and_disable(tmp_path):
    a = make_agent(tmp_path)
    store = save_tool(a, name='spending-total', inputs={'period': {'type': 'string', 'default': 'all', 'description': 'Period'}})
    t = next(t for t in a._visible_tools() if t.name == 'learned_spending_total')
    assert t.risk == 'confirm'
    assert t.description == ARGS['description'] + '\n' + ARGS['when_to_use']
    assert t.parameters['properties']['period'] == {'type':'string', 'default':'all', 'description':'Period'}
    store.set_enabled('spending-total', False)
    assert not any(t.name.startswith('learned_') for t in a._visible_tools())


def test_description_cap(tmp_path):
    a = make_agent(tmp_path)
    save_tool(a, when_to_use='x'*1000)
    assert len(a._find_tool('learned_spending').description) == 600


def test_refresh_on_every_model_call(tmp_path):
    a = make_agent(tmp_path, confirm_fn=lambda _: False)
    store = save_tool(a)
    def chat(messages, tools, n):
        assert ('learned_spending' in [t.name for t in tools]) == (n == 1)
        if n == 1:
            store.set_enabled('spending', False)
            return LLMResponse(text=None, tool_calls=[ToolCall('1','learned_spending',{})])
        assert messages[-1]['content'].startswith('ERROR')
        return LLMResponse(text='done', tool_calls=[])
    a.client.callback = chat
    assert a.run('total') == 'done'
    assert len(a.client.calls) == 2


@pytest.mark.parametrize('state', ['disabled','deleted','missing'])
def test_stale_call_runs_nothing(tmp_path, monkeypatch, state):
    a = make_agent(tmp_path, confirm_fn=lambda _: pytest.fail('asked for unavailable tool'))
    store = save_tool(a)
    assert a._find_tool('learned_spending') is not None
    if state == 'disabled': store.set_enabled('spending', False)
    if state == 'deleted': store.skill_path('spending').unlink()
    name = 'learned_missing' if state == 'missing' else 'learned_spending'
    monkeypatch.setattr('atlas.skills.runner.run_enabled_tool', lambda *a, **k: pytest.fail('ran unavailable tool'))
    assert a._execute(name, {}).startswith('ERROR')


def test_reserved_registry_and_collision(monkeypatch):
    from atlas.tools import base
    monkeypatch.setattr(base, "_REGISTRY", dict(base._REGISTRY))
    assert not any(t.name.startswith('learned_') for t in all_tools(False))
    with pytest.raises(ValueError):
        tool('learned_spending', 'bad', {})(lambda: '')
    with pytest.raises(SkillError):
        build_tool(**(ARGS | {'name':'fs-read'}))


def test_routine_requires_explicit_learned_permission(tmp_path):
    a = make_agent(tmp_path)
    store = save_tool(a)
    steps = [{'tool':'learned_spending','args':{}}]
    with pytest.raises(SkillError):
        store.save(build_skill('routine', 'Routine', '', steps=steps))
    store.save(build_skill('routine', 'Routine', '', steps=steps, allowed_tools=['learned_spending']))
    a._narrowed = frozenset({'fs_read'})
    assert a._execute('learned_spending', {}).startswith('DENIED')


def test_digit_named_learned_tool_in_routine(tmp_path):
    a = make_agent(tmp_path)
    store = save_tool(a, name='3d-total')
    assert a._find_tool('learned_3d_total') is not None
    store.save(build_skill('routine', 'Routine', '',
                          steps=[{'tool':'learned_3d_total','args':{}}],
                          allowed_tools=['learned_3d_total']))


def test_tools_are_not_routed_as_routines_in_static_prompt(tmp_path):
    from atlas.agent.prompts import build_system_prompt
    a = make_agent(tmp_path)
    save_tool(a)
    prompt = build_system_prompt(a.settings, a.tools)
    assert 'spending: Summarise spending.' not in prompt
    assert 'learned_' in prompt
