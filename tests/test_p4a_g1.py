"""Operation review must use resolved, workspace-relative targets and plain text."""
import time
from atlas.skills.runner import _request
from atlas.skills.manifest import parse_manifest
from p4a_s4_helpers import make_agent, save_tool


def test_operation_review_is_structured_and_relative(tmp_path, monkeypatch):
    seen = []
    a = make_agent(tmp_path, confirm_detail_fn=lambda c: seen.append(c) or c.kind == 'learned_call')
    save_tool(a, manifest='[permissions]\nwrite_paths=["reports"]')
    from atlas.providers.errors import register_secret
    register_secret(str(a.settings.workspace.parent))
    def run(settings, name, args, confirm, session_id):
        return _request({'op': 'fs.write', 'args': {'path': 'reports/spending.txt', 'content': 'x' * 2001}},
                        parse_manifest(b'[permissions]\nwrite_paths=["reports"]'), settings,
                        confirm, session_id, '', time.monotonic() + 30)
    monkeypatch.setattr('atlas.skills.runner.run_enabled_tool', run)
    a._execute('learned_spending', {}, call_id='call')
    c = seen[-1]
    assert c.kind == 'tool_operation'
    assert c.target == 'reports/spending.txt'
    assert c.in_workspace is True
    assert c.operation == 'write a file'
    assert c.display_name == 'spending'
    assert c.content == 'x' * 2000 and c.content_truncated
    assert c.call_id == 'call'
    assert 'File: reports/spending.txt (in your workspace)' in c.question
    assert '{' not in c.question


def test_write_review_masks_secrets_before_content_cutoff(tmp_path, monkeypatch):
    seen = []
    a = make_agent(tmp_path, confirm_detail_fn=lambda c: seen.append(c) or c.kind == 'learned_call')
    save_tool(a, manifest='[permissions]\nwrite_paths=["reports"]')
    from atlas.providers.errors import register_secret
    secret = 'MASK-ME-CONTENT-SECRET'
    register_secret(secret)
    def run(settings, name, args, confirm, session_id):
        return _request({'op': 'fs.write', 'args': {'path': 'reports/spending.txt',
                        'content': 'x' * 1995 + secret}},
                        parse_manifest(b'[permissions]\nwrite_paths=["reports"]'), settings,
                        confirm, session_id, '', time.monotonic() + 30)
    monkeypatch.setattr('atlas.skills.runner.run_enabled_tool', run)
    a._execute('learned_spending', {})
    c = seen[-1]
    assert c.kind == 'tool_operation'
    assert 'MASK-' not in c.content
    assert c.content_truncated
