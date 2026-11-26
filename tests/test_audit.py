import json
from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.tools.base import Tool


def test_audit_shapes_rotation(tmp_path):
    settings = Settings(workspace=tmp_path, state_dir=tmp_path/'state', log_max_bytes=1)
    a = Agent(None, settings, SessionStore(settings.db_path), [Tool('echo','echo',{},'safe',lambda text:text)], echo=lambda _:None)
    a._execute('echo', {'text':'PLANTED-TOKEN-SECRET'})
    path = settings.state_dir/'audit.jsonl'
    assert 'PLANTED-TOKEN-SECRET' not in path.read_text(encoding='utf-8')
    row = json.loads(path.read_text(encoding='utf-8'))
    assert row['verdict'] == 'allow' and row['ok'] and row['args'] == {'text':'<str:20>'}
    a._execute('echo', {'text':'again'})
    assert path.with_name('audit.jsonl.1').exists()


def test_audit_reason_no_partial_arg_values(tmp_path):
    from atlas.audit import safe_reason
    assert 'VERY-SECRET' not in safe_reason('blocked program VERY-SECRET', {'command':'VERY-SECRET --flag'})


def test_audit_filters(tmp_path):
    from atlas.audit import read
    s = Settings(state_dir=tmp_path)
    (tmp_path/'audit.jsonl').write_text('bad\n'+json.dumps({'ts':1,'tool':'a','verdict':'allow'})+'\n'+json.dumps({'ts':2,'tool':'b','verdict':'deny'})+'\n', encoding='utf-8')
    assert read(s, tool='a')[0]['ts'] == 1
    assert read(s, before=2)[0]['tool'] == 'a'
    assert read(s, verdict='deny')[0]['tool'] == 'b'


def test_audit_is_protected_even_inside_workspace(tmp_path):
    from atlas.safety import decide
    from atlas.tools import get_tool
    s=Settings(workspace=tmp_path, state_dir=tmp_path/'state')
    assert decide(get_tool('fs_write'), {'path':str(s.state_dir/'audit.jsonl'),'content':'tamper'}, s)[0] == 'deny'


def test_nested_audit_name_is_protected():
    from atlas.safety.policy import _protected_substring
    assert _protected_substring("open('audit.jsonl.1','w')", False) is not None
