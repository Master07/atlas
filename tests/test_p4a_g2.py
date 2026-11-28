"""A disallowed session decision leaves the approval pending on every surface."""
import pytest
from atlas.approvals import Approval, Confirmation
from test_web_security import client


@pytest.mark.parametrize('tool,kind', [('tool_propose', 'tool_propose'),
    ('learned_spending', 'learned_call'), ('fs_write', 'tool_operation'),
    ('shell_run', ''), ('security_scan', ''), ('skill_propose', '')])
def test_session_decision_refused_by_api_and_broker(client, tool, kind):
    broker = client.app.state.broker
    approval = Approval('review', 'web', Confirmation(tool, 'Review?', kind=kind))
    broker._pending[approval.id] = approval
    response = client.post('/api/approvals/review', json={'decision': 'session'},
                           headers={'Authorization': 'Bearer test-secret'})
    assert response.status_code == 400
    assert 'every time' in response.json()['detail']
    assert approval.decision is None and not approval.event.is_set()
    with pytest.raises(ValueError, match='every time'):
        broker.resolve('review', 'session')
    assert broker.resolve('review', 'allow')


def test_telegram_operation_buttons_cannot_offer_session():
    from atlas.interfaces.telegram import approval_keyboard
    keyboard = approval_keyboard('fs_write', 'review', kind='tool_operation')
    assert [b.text for b in keyboard.inline_keyboard[0]] == ["Don't allow", 'Allow this time']
