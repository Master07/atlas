import pytest
from atlas.skills.runner import ToolRunResult
from atlas.providers.base import LLMResponse, ToolCall
from atlas.providers.errors import register_secret
from p4a_s4_helpers import ARGS, make_agent, save_tool


def test_mask_cap_and_live_sandbox_metadata(tmp_path, monkeypatch):
    events = []
    a = make_agent(tmp_path, confirm_fn=lambda _: True, on_event=lambda kind,data: events.append((kind,data)))
    save_tool(a)
    assert a._find_tool('learned_spending') is not None
    register_secret('planted-private-value')
    result = ToolRunResult('planted-private-value' + 'x'*80000, {'os_sandbox':'unavailable','reason':'test reason'})
    monkeypatch.setattr('atlas.skills.runner.run_enabled_tool', lambda *args,**kwargs: result)
    out = a._execute('learned_spending', {}, 'call-1')
    assert 'planted-private-value' not in out and len(out.encode('utf-8')) <= 65536
    assert 'truncated' in out
    end = [data for kind,data in events if kind == 'tool_end'][-1]
    assert end['os_sandbox'] == 'unavailable' and end['os_sandbox_reason'] == 'test reason'
    assert end['call_id'] == 'call-1' and end['truncated']
    from atlas.audit import read
    rows = read(a.settings, tool="learned_spending")
    assert len(rows) == 1 and rows[0]["verdict"] == "ask"
    assert rows[0]["approval"] == "allow" and rows[0]["ok"]
    assert any(kind == 'tool_start' for kind,_ in events)


@pytest.mark.parametrize('failure', ['wall timeout (30 seconds)', 'memory limit', 'CPU limit', 'output limit', 'OS sandbox failed to start', 'child exited before result'])
def test_runner_failures_are_plain_results(tmp_path, monkeypatch, failure):
    a = make_agent(tmp_path, confirm_fn=lambda _: True)
    save_tool(a)
    assert a._find_tool('learned_spending') is not None
    monkeypatch.setattr('atlas.skills.runner.run_enabled_tool', lambda *args, **kwargs: 'ERROR ' + failure)
    assert a._execute('learned_spending', {}) == 'ERROR ' + failure


def test_adapter_exception_has_no_traceback_or_parent_paths(tmp_path, monkeypatch):
    a = make_agent(tmp_path, confirm_fn=lambda _: True)
    save_tool(a)
    assert a._find_tool('learned_spending') is not None
    def fail(*args, **kwargs): raise OSError(str(tmp_path) + '/parent-private-file')
    monkeypatch.setattr('atlas.skills.runner.run_enabled_tool', fail)
    out = a._execute('learned_spending', {})
    assert out.startswith('ERROR') and 'Traceback' not in out and str(tmp_path) not in out


@pytest.mark.runner_os
@pytest.mark.parametrize('outside', [False,True])
def test_scripted_teach_enable_call_through_runner(tmp_path, monkeypatch, outside):
    import atlas.cli as cli
    seen, reads = [], []
    a = make_agent(tmp_path, confirm_detail_fn=lambda c: seen.append(c) or True)
    a.settings.workspace.mkdir(parents=True)
    folder = a.settings.workspace/'statements'
    folder.mkdir()
    (folder/'amounts.txt').write_text('10\n20', encoding='utf-8')
    (a.settings.workspace/'outside.txt').write_text('PLANTED-NOT-READ', encoding='utf-8')
    monkeypatch.setattr(cli, 'load_settings', lambda: a.settings)
    monkeypatch.setattr(cli.sys.stdin, 'isatty', lambda: True)
    monkeypatch.setattr(cli.typer, 'confirm', lambda *args,**kwargs: True)
    from atlas.tools import get_tool
    fs = get_tool('fs_read')
    original = fs.func
    def read(**kwargs):
        reads.append(kwargs['path'])
        return original(**kwargs)
    monkeypatch.setattr(fs, 'func', read)
    code = ('def run(ctx, **args):\n return ctx.fs.read("outside.txt")' if outside else
            'def run(ctx, **args):\n text = ctx.fs.read("statements/amounts.txt")\n return str(sum(float(n) for n in text.split()))')
    def chat(messages, tools, n):
        if n == 1:
            return LLMResponse(text=None, tool_calls=[ToolCall('propose', 'tool_propose', ARGS | {'code':code})])
        if n == 2:
            assert messages[-1]['content'] == 'saved spending v1'
            cli.skills_enable('spending')
            assert a._find_tool('learned_spending') is not None
            return LLMResponse(text=None, tool_calls=[ToolCall('run', 'learned_spending', {})])
        result = messages[-1]['content']
        if outside:
            assert 'DENIED' in result and 'manifest' in result
            assert not reads and 'PLANTED-NOT-READ' not in result
        else:
            assert result == '30.0'
            assert len(reads) == 1
        return LLMResponse(text='done', tool_calls=[])
    a.client.callback = chat
    assert a.run('Teach yourself to total my spending') == 'done'
    assert [c.tool for c in seen][:2] == ['tool_propose', 'learned_spending']
