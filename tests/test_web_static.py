from html.parser import HTMLParser
from pathlib import Path
import pytest
from test_web_security import client
from atlas.interfaces import web

class BuildParser(HTMLParser):
    def __init__(self):
        super().__init__(); self.assets = []
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        assert tag != 'style'
        assert not any(k.lower().startswith('on') or k == 'style' for k in attrs)
        if tag == 'script': assert attrs.get('src')
        for key in ('src', 'href'):
            if attrs.get(key, '').startswith('/assets/'): self.assets.append(attrs[key])

def test_committed_build_and_headers(client):
    r = client.get('/')
    assert r.status_code == 200
    assert r.headers['cache-control'] == 'no-store'
    parser = BuildParser(); parser.feed(r.text)
    assert parser.assets
    for path in ['/', *parser.assets]:
        r = client.get(path)
        assert r.status_code == 200
        assert 'unsafe-inline' not in r.headers['content-security-policy']
        assert r.headers['x-content-type-options'] == 'nosniff'
        if path != '/':
            assert r.headers['cache-control'] == 'public, max-age=31536000, immutable'
            if path.endswith('.js'): assert 'javascript' in r.headers['content-type']
            if path.endswith('.css'): assert r.headers['content-type'].startswith('text/css')
        assert client.get(path, headers={'Host':'evil:8765'}).status_code == 421

@pytest.mark.parametrize('path', ['/assets/%2e%2e/web.py', '/assets/%252e%252e/web.py', '/assets/..%2findex.html', '/assets/missing.js', '/assets/%5c..%5cweb.py', '/assets/%00x.js'])
def test_static_traversal(client, path):
    assert client.get(path).status_code == 404

def test_static_symlink_and_missing_build(client, tmp_path, monkeypatch):
    root = tmp_path/'ui'; (root/'assets').mkdir(parents=True)
    secret = tmp_path/'secret.js'; secret.write_text('secret')
    (root/'assets'/'leak.js').symlink_to(secret)
    (root/'assets'/'outside').symlink_to(tmp_path, target_is_directory=True)
    (root/'assets'/'loop.js').symlink_to(root/'assets'/'loop.js')
    monkeypatch.setattr(web, 'WEB_UI', root)
    for path in ('/assets/leak.js', '/assets/outside/secret.js', '/assets/loop.js'):
        assert client.get(path).status_code == 404
    r = client.get('/')
    assert r.status_code == 503 and 'npm run build' in r.text

def test_asset_directory_cannot_redirect_outside(client, tmp_path, monkeypatch):
    root = tmp_path/'ui'; root.mkdir()
    outside = tmp_path/'outside'; outside.mkdir()
    (outside/'secret.js').write_text('secret')
    (root/'assets').symlink_to(outside, target_is_directory=True)
    monkeypatch.setattr(web, 'WEB_UI', root)
    assert client.get('/assets/secret.js').status_code == 404
