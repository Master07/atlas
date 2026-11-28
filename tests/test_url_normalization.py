import pytest

from atlas.tools.paths import normalize_url, workspace_args


@pytest.mark.parametrize('value', [
    'example.com', 'www.example.com/path', 'example.com:8443/path?q=x#part',
    '127.0.0.1', '127.0.0.1:8000/a', '[::1]:8000/a', 'localhost:8000', 'localhost',
])
def test_bare_hosts_get_https(value):
    assert normalize_url(value) == 'https://' + value


@pytest.mark.parametrize('value', [
    'hello', 'some words', '/tmp/example.com', './example.com', 'notes/readme',
    'https://example.com', 'http://localhost:8000', 'file:///tmp/a',
    'javascript:alert(1)', 'data:text/plain,example.com', 'ftp://example.com',
    'mailto:user@example.com', 'example.com:99999', '999.999.999.999',
])
def test_non_hosts_and_explicit_schemes_unchanged(value):
    assert normalize_url(value) == value


def test_search_query_is_not_a_url(tmp_path):
    assert workspace_args('browser_search', {'query': 'example.com'}, tmp_path) == {'query': 'example.com'}


@pytest.mark.parametrize('name', ['browser_open', 'web_fetch'])
def test_policy_confirmation_and_invoke_share_url(tmp_path, monkeypatch, name):
    from atlas.agent import Agent
    from atlas.agent.session import SessionStore
    from atlas.config import Settings
    from atlas.tools import get_tool
    import atlas.agent.loop as loop
    settings = Settings(workspace=tmp_path, state_dir=tmp_path / 'state')
    settings.policy.browser_allowlist = ['www.example.com']
    gated, invoked, confirmed = [], [], []
    original = loop.decide
    def gate(tool, args, settings):
        gated.append(dict(args))
        return original(tool, args, settings)
    monkeypatch.setattr(loop, 'decide', gate)
    monkeypatch.setattr(loop, 'invoke', lambda tool, args: (invoked.append(dict(args)) or 'stubbed'))
    if name == 'browser_open':
        # Atlas's own browser (P4e): a granted site opens without asking.
        from atlas.browser.sites import SiteGrants
        SiteGrants(settings.state_dir).grant('www.example.com', 'read')
    agent = Agent(None, settings, SessionStore(settings.db_path), [get_tool(name)],
                  surface='web', echo=lambda _: None,
                  confirm_detail_fn=lambda c: (confirmed.append(dict(c.args)) or True))
    args = {'url': 'www.example.com'}
    assert agent._execute(name, args) == 'stubbed'
    assert gated == invoked == [{'url': 'https://www.example.com'}]
    assert confirmed == ([] if name == 'browser_open' else [{'url': 'https://www.example.com'}])
    assert args == {'url': 'www.example.com'}
    assert agent._execute(name, {'url': 'evil.example.com'}).startswith('DENIED')
    assert len(invoked) == 1


@pytest.mark.parametrize('value', ['hello', 'file:///tmp/a', 'javascript:alert(1)'])
@pytest.mark.parametrize('name', ['browser_open', 'web_fetch'])
def test_tool_url_errors_are_actionable_without_network(name, value, monkeypatch):
    from atlas.tools import get_tool
    monkeypatch.setattr('atlas.tools.browser.engine_for', lambda *a: pytest.fail('started browser'))
    monkeypatch.setattr('atlas.tools.web._http_get', lambda *a, **k: pytest.fail('network'))
    assert 'URL must start with http:// or https://' in get_tool(name).func(url=value)
