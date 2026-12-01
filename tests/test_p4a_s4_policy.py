import pytest
from atlas.approvals import is_session_grantable, ApprovalBroker, Confirmation
from atlas.skills.provenance import TRUSTED_OUTPUT_TOOLS
from atlas.skills.model import build_skill
from atlas.safety.policy import decide
from atlas.skills.tool import proposal_preview
from p4a_s4_helpers import ARGS, make_agent, save_tool


def setup_call(tmp_path, monkeypatch, **kwargs):
    seen, ran = [], []
    a = make_agent(tmp_path, confirm_detail_fn=lambda c: seen.append(c) or True, **kwargs)
    store = save_tool(a)
    assert a._find_tool('learned_spending') is not None
    monkeypatch.setattr('atlas.skills.runner.run_enabled_tool', lambda *args, **kw: ran.append((args,kw)) or 'one')
    return a, store, seen, ran


@pytest.mark.parametrize('mode', ['normal','full-auto'])
@pytest.mark.parametrize('auto', ['none','auto_approve','folder'])
def test_calls_always_ask_every_time(tmp_path, monkeypatch, mode, auto):
    a, store, seen, ran = setup_call(tmp_path, monkeypatch)
    a.settings.policy.mode = mode
    if auto == 'auto_approve': a.settings.policy.auto_approve = ['learned_spending']
    if auto == 'folder': a.settings.policy.paths = {str(a.settings.workspace):'auto'}
    assert decide(a._find_tool('learned_spending'), {}, a.settings)[0] == 'ask'
    for _ in range(2): assert a._execute('learned_spending', {}) == 'one'
    assert len(seen) == len(ran) == 2
    assert ran[0][0][1] == 'spending'


def test_readonly_denies(tmp_path, monkeypatch):
    a, _, seen, ran = setup_call(tmp_path, monkeypatch)
    a.settings.policy.mode = 'readonly'
    assert a._execute('learned_spending', {}).startswith('DENIED')
    assert not seen and not ran


def test_never_session_grantable(tmp_path):
    a = make_agent(tmp_path)
    save_tool(a)
    assert a._find_tool('learned_spending') is not None
    assert not is_session_grantable('learned_spending')
    broker = ApprovalBroker(timeout=.01)
    conf = Confirmation(tool='learned_spending', question='q', session_id='s')
    for _ in range(2):
        with pytest.raises(ValueError, match='every time'):
            broker.decide('web', conf, notify=lambda p: broker.resolve(p.id, 'session'))
        assert not broker.list_pending()
        assert not broker._grants


@pytest.mark.parametrize('enabled', [False,True])
def test_jobs_denied_or_queued(tmp_path, monkeypatch, enabled):
    from atlas import scheduler, job_approvals
    a, _, seen, ran = setup_call(tmp_path, monkeypatch, interactive=False)
    a.settings.job_approvals = enabled
    monkeypatch.setattr(scheduler, 'deliver', lambda *args: None)
    monkeypatch.setattr(scheduler, 'queue_wait', lambda *args, **kw: 'deny')
    a.confirm_detail_fn = lambda c: scheduler.job_confirm(a.settings, c)
    out = a._execute('learned_spending', {})
    assert out.startswith('Tool not approved' if enabled else 'DENIED')
    pending = job_approvals.list_pending(a.settings)
    assert len(pending) == int(enabled)
    if enabled:
        assert 'Atlas wrote' in pending[0]['preview']
        assert 'Extra protection:' in pending[0]['preview']
        assert 'Files it can read: statements' in pending[0]['preview']
    assert not ran


@pytest.mark.parametrize('status', ['on','off','unavailable'])
def test_question_manifest_version_args_sandbox_and_taint(tmp_path, monkeypatch, status):
    a, store, seen, ran = setup_call(tmp_path, monkeypatch)
    monkeypatch.setattr('atlas.skills.runner.sandbox_command', lambda command,cwd: (command,status,'test reason'))
    a._tool_result_record = 'attacker supplied text'
    a._execute('learned_spending', {})
    q = seen[0].question
    assert 'your spending tool' in q and 'Atlas wrote' in q and 'version 1' in q
    for line in proposal_preview(store.load('spending'), None).splitlines():
        assert line in q
    assert ('Extra protection: on.' if status == 'on' else 'Extra protection: not available') in q
    assert 'Arguments\nNo inputs' in q
    # Inner ctx confirmations use the same detailed surface, preserving review and taint.
    ran[0][1]['confirm']('ctx request')
    assert seen[-1].tool == 'learned_spending' and 'ctx request' in seen[-1].question


@pytest.mark.parametrize('proposal', ['skill_propose','tool_propose'])
@pytest.mark.parametrize('teaching', [False,True])
def test_learned_output_provenance(tmp_path, monkeypatch, proposal, teaching):
    a, _, seen, ran = setup_call(tmp_path, monkeypatch)
    a.messages.append({'role':'user','content':'teach this' if teaching else 'calculate total'})
    assert a._execute('learned_spending', {}) == 'one'
    args = dict(ARGS) if proposal == 'tool_propose' else dict(name='new-skill', description='Routine', body='Hello')
    out = a._execute(proposal, args)
    assert out.startswith('saved' if teaching else 'DENIED')


def test_no_learned_output_trusted(tmp_path):
    a = make_agent(tmp_path)
    save_tool(a)
    assert a._find_tool('learned_spending') is not None
    assert not any(name.startswith('learned_') for name in TRUSTED_OUTPUT_TOOLS)


def test_disabled_during_approval_does_not_run(tmp_path, monkeypatch):
    a, store, seen, ran = setup_call(tmp_path, monkeypatch)
    a.confirm_detail_fn = lambda c: store.set_enabled('spending', False) or True
    assert a._execute('learned_spending', {}).startswith('ERROR')
    assert not ran


def test_conversation_taint_reaches_outer_and_ctx_approval(tmp_path, monkeypatch):
    seen, ran = [], []
    a = make_agent(tmp_path, confirm_detail_fn=lambda c: seen.append(c) or True)
    save_tool(a, inputs={'text':{'type':'string'}})
    assert a._find_tool('learned_spending') is not None
    a._tool_result_record = 'external attacker supplied value'
    monkeypatch.setattr('atlas.skills.runner.run_enabled_tool', lambda *args,**kw: ran.append(kw) or 'one')
    a._execute('learned_spending', {'text':'external attacker supplied value'})
    assert seen[0].tainted and seen[0].tainted_args == ['text']
    ran[0]['confirm']('ctx.fs request external attacker supplied value')
    assert seen[1].tainted


def test_changed_version_during_approval_does_not_run(tmp_path, monkeypatch):
    a, store, seen, ran = setup_call(tmp_path, monkeypatch)
    def approve(c):
        save_tool(a, code='def run(ctx, **args):\n return "changed"')
        return True
    a.confirm_detail_fn = approve
    assert a._execute('learned_spending', {}).startswith('ERROR')
    assert not ran


@pytest.mark.parametrize('source', ['runner', 'conversation'])
def test_ctx_approval_preserves_runner_and_query_taint(tmp_path, monkeypatch, source):
    import json
    a, _, seen, ran = setup_call(tmp_path, monkeypatch)
    text = 'untrusted outgoing query value'
    if source == 'conversation': a._tool_result_record = text
    a._execute('learned_spending', {})
    ran[0][1]['confirm'](json.dumps({
        'tool':'web_fetch', 'args':{'url':'https://device.test/?q=' + text},
        'reason':'requires confirmation', 'tainted':source == 'runner',
        'tainted_args':['url'] if source == 'runner' else [],
        'query_has_tainted_text':source == 'runner'}))
    assert seen[-1].tainted and seen[-1].query_has_tainted_text
    assert seen[-1].args['ctx_args']['url'].startswith('https://device.test/')


def test_approved_version_is_pinned_across_runner_reload(tmp_path, monkeypatch):
    import threading
    from atlas.skills.tool import build_tool
    a, store, seen, ran = setup_call(tmp_path, monkeypatch)
    done = threading.Event()
    writers = []
    def publish():
        store.save(build_tool(**(ARGS | {'code':'def run(ctx, **args):\n return "two"'})))
        done.set()
    def runner(*args, **kwargs):
        writer = threading.Thread(target=publish)
        writers.append(writer)
        writer.start()
        done.wait(.5)
        return str(store.load('spending').version)
    monkeypatch.setattr('atlas.skills.runner.run_enabled_tool', runner)
    try:
        assert a._execute('learned_spending', {}) == '1'
    finally:
        for writer in writers: writer.join(10)
    assert done.is_set() and store.load('spending').version == 2
    assert not store.is_enabled('spending')


def test_approval_shows_effective_input_defaults(tmp_path, monkeypatch):
    seen, ran = [], []
    a = make_agent(tmp_path, confirm_detail_fn=lambda c: seen.append(c) or True)
    save_tool(a, inputs={'folder':{'type':'string','default':'statements'}})
    assert a._find_tool('learned_spending') is not None
    monkeypatch.setattr('atlas.skills.runner.run_enabled_tool', lambda *args,**kwargs: ran.append(args) or 'one')
    assert a._execute('learned_spending', {}) == 'one'
    assert seen[0].args == {'folder':'statements'}
    assert "Folder: statements" in seen[0].question
    assert ran[0][2] == seen[0].args
