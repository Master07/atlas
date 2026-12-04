import ast
import asyncio
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock
import pytest
from atlas.config import Settings, TelegramConfig
from atlas.interfaces import telegram
from atlas.providers.errors import register_secret, reset_known_secrets
from test_memory_hardening import _command_callback

SECRET = 'sk-' + 'd'*48


def test_pending_redacts_reason(tmp_path, monkeypatch):
    reset_known_secrets()
    register_secret(SECRET)
    try:
        settings = Settings(workspace=tmp_path/'ws', state_dir=tmp_path/'st',
                            telegram=TelegramConfig(enabled=True, allow_users=[111]))
        monkeypatch.setattr(telegram, 'get_secret', lambda *a, **k: 'dummy')
        monkeypatch.setattr(telegram, '_build_agent', lambda settings: SimpleNamespace(new_session=lambda: None))
        monkeypatch.setattr(telegram, 'read_job_approvals', lambda settings: ([{'id':'demo','tool':'shell','reason':SECRET}], True))
        app = telegram.build_application(settings)
        message = SimpleNamespace(reply_text=AsyncMock())
        update = SimpleNamespace(message=message, effective_message=message, effective_user=SimpleNamespace(id=111))
        asyncio.run(_command_callback(app, 'pending')(update, SimpleNamespace(args=[])))
        text = message.reply_text.call_args.args[0]
        assert 'demo — shell' in text
        assert SECRET not in text
        assert '*'*8 in text
    finally:
        reset_known_secrets()


def test_no_direct_telegram_sends_outside_helper():
    source = Path(telegram.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    violations = []
    # Walk with the enclosing function, guarding edits as well as new sends.
    def walk(node, scope=None):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scope = node.name
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in {'reply_text', 'send_message', 'edit_message_text'} and scope != '_send':
                violations.append(node.lineno)
        for child in ast.iter_child_nodes(node):
            walk(child, scope)
    walk(tree)
    assert not violations, violations


@pytest.mark.parametrize('mode', ['reply', 'bot', 'edit'])
def test_helper_redacts_before_truncating(mode):
    reset_known_secrets()
    register_secret(SECRET)
    try:
        target = SimpleNamespace(reply_text=AsyncMock(), send_message=AsyncMock(), edit_message_text=AsyncMock())
        kwargs = {'chat_id':111} if mode == 'bot' else {'edit':True} if mode == 'edit' else {}
        asyncio.run(telegram._send(target, 'x'*10 + SECRET, limit=20, **kwargs))
        method = target.send_message if mode == 'bot' else target.edit_message_text if mode == 'edit' else target.reply_text
        text = method.call_args.args[-1]
        assert text == 'x'*10 + '*'*10
    finally:
        reset_known_secrets()
