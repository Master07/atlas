"""Structured approvals and shared CLI/Telegram review text."""
import pytest
from atlas.approvals import Approval, ApprovalBroker
from atlas.skills.tool import build_tool, proposal_preview
from p4a_s4_helpers import make_agent, save_tool

LABEL = "Atlas's summary (written by the model, not the permissions)"


@pytest.mark.parametrize('kind', ['tool_propose', 'learned_call'])
def test_structured_confirmation_and_question_order(tmp_path, monkeypatch, kind):
    seen = []
    a = make_agent(tmp_path, confirm_detail_fn=lambda c: seen.append(c) or False)
    if kind == 'tool_propose':
        from p4a_s4_helpers import ARGS
        a._execute('tool_propose', dict(ARGS))
    else:
        save_tool(a)
        a._execute('learned_spending', {})
    c = seen[0]
    assert c.kind == kind
    assert c.manifest['read_paths'] == ["statements"]
    if kind == 'learned_call':
        assert c.reason == 'learned tools always need confirmation'
        assert c.os_sandbox['state'] in {'on', 'off', 'unavailable'}
    assert c.preview.index('Files it can read') < c.preview.index(LABEL)
    from atlas.approvals import format_confirmation
    formatted = format_confirmation(c)
    assert formatted.index('Files it can read') < formatted.index('Summarise spending.')
    assert c.question.index('Files it can read') < c.question.index('Summarise spending.')
    payload = ApprovalBroker().payload(Approval('test', 'web', c))
    assert payload['kind'] == kind and payload['manifest'] == c.manifest
    assert payload['os_sandbox'] == c.os_sandbox
    assert payload['grantable'] is False


def test_shared_review_text_puts_summary_last():
    skill = build_tool('review', 'Untrusted summary', {}, 'def run(ctx):\n return "ok"',
                       '[permissions]\nread_paths=["data"]', 'Use it')
    preview = proposal_preview(skill, None)
    assert preview.index('Files it can read') < preview.index('def run') < preview.index(LABEL)
    assert preview.endswith('Untrusted summary')


def test_scheduled_learned_card_keeps_structured_review(tmp_path, monkeypatch):
    from atlas import scheduler, job_approvals
    a = make_agent(tmp_path, interactive=False)
    a.settings.job_approvals = True
    save_tool(a)
    monkeypatch.setattr(scheduler, 'deliver', lambda *args: None)
    monkeypatch.setattr(scheduler, 'queue_wait', lambda *args: 'deny')
    a.confirm_detail_fn = lambda c: scheduler.job_confirm(a.settings, c)
    a._execute('learned_spending', {})
    pending = job_approvals.list_pending(a.settings)[0]
    assert pending['kind'] == 'learned_call'
    assert pending['manifest']['read_paths'] == ['statements']
    assert pending['description'] == 'Summarise spending.'
    assert pending['os_sandbox']['reason']


def test_confirmation_original_positional_arguments():
    from atlas.approvals import Confirmation

    args = {'path': 'notes.txt'}
    confirmation = Confirmation(
        'fs_write', 'Save notes?', args, 'needs approval', 'full preview', 'confirm',
        'conversation', True, ['path'], True, 'allow', 'call-1',
    )
    assert confirmation.args is args
    assert confirmation.reason == 'needs approval'
    assert confirmation.preview == 'full preview'
    assert confirmation.risk == 'confirm'
    assert confirmation.session_id == 'conversation'
    assert confirmation.tainted is True
    assert confirmation.tainted_args == ['path']
    assert confirmation.query_has_tainted_text is True
    assert confirmation.approval_decision == 'allow'
    assert confirmation.call_id == 'call-1'
    assert confirmation.kind == ''
    assert confirmation.manifest == {}
    assert confirmation.os_sandbox == {}
    assert confirmation.description == ''
    assert confirmation.code == ''
