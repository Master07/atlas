"""Mutation checks: escaping, empty output and empty events cannot pass a leak test."""
from types import SimpleNamespace
import pytest
import test_m2_formats as formats
import test_m4_output_redaction as exits


@pytest.mark.parametrize('kind', ['empty', 'escaped'])
def test_generated_check_rejects_non_redaction(monkeypatch, kind):
    def fake(text):
        if kind == 'empty':
            return ''
        return '[redacted]' + ''.join(f'\\u{ord(c):04x}' for c in text)
    monkeypatch.setattr(formats, 'sanitize', fake)
    with pytest.raises(AssertionError):
        formats.test_generated_formats(1)


@pytest.mark.parametrize('status,events', [(503, True), (200, False)])
def test_session_check_rejects_failed_or_empty_response(monkeypatch, status, events):
    class Client:
        def post(self, *a, **k):
            return SimpleNamespace(status_code=status, text='', json=lambda: {'id':'demo'})
        get = post
    ring = [{'session_id':'demo','kind':'done','data':{}}] if events else []
    app = SimpleNamespace(state=SimpleNamespace(sessions=SimpleNamespace(runners={}), bus=SimpleNamespace(ring=ring)))
    monkeypatch.setattr(exits, '_web_app_and_client', lambda *a, **k: (app, Client()))
    with pytest.raises(AssertionError):
        exits.test_api_history_and_session_events(monkeypatch)
