"""Shared text for CLI and Telegram must explain tool use without raw fields."""
import re
import pytest
from p4a_s4_helpers import make_agent, save_tool, ARGS


@pytest.mark.parametrize('tool', ['tool_propose', 'learned_spending'])
def test_plain_tool_question(tmp_path, tool):
    seen = []
    a = make_agent(tmp_path, confirm_detail_fn=lambda c: seen.append(c) or False)
    save_tool(a, inputs={'period': {'type': 'string', 'description': 'Month to summarise'}})
    a._execute(tool, dict(ARGS) if tool == 'tool_propose' else {'period': 'November'})
    c = seen[0]
    text = c.question.replace(c.code, '')
    assert not re.search(r'[{}]|\bnull\b|\[\]|\btrue\b|\bfalse\b|learned_|tool_propose|[a-z]_[a-z]', text)
    if tool != 'tool_propose':
        assert 'Period: November' in text
        assert 'Month to summarise' in text
        assert c.input_descriptions == {'period': 'Month to summarise'}


def test_cli_tool_progress_is_plain(tmp_path, monkeypatch):
    progress = []
    a = make_agent(tmp_path, confirm_fn=lambda _: True)
    a.echo = progress.append
    save_tool(a, inputs={'period': {'type': 'string'}})
    monkeypatch.setattr('atlas.skills.runner.run_enabled_tool', lambda *args, **kwargs: 'one')
    a._execute('learned_spending', {'period': 'November'})
    assert 'Using your spending tool' in '\n'.join(progress)
    assert not re.search(r'learned_|[{}]|[a-z]_[a-z]', '\n'.join(progress))
