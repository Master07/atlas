from fastapi.testclient import TestClient
import pytest
from atlas.config import Settings
from atlas.interfaces.web import build_app

class Runner:
    def run(self, text, **kwargs): return "ok"
    def reset(self): pass

@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    return TestClient(build_app(Settings(), runner=Runner()), base_url="http://127.0.0.1:8765")

def test_auth_and_headers(client):
    assert client.get("/api/health").status_code == 401
    assert client.get("/api/health", headers={"Authorization":"Bearer wrong"}).status_code == 401
    r = client.get("/api/health", headers={"Authorization":"Bearer test-secret"})
    assert r.status_code == 200
    assert "test-secret" not in r.text
    for path in ("/", "/api/health"):
        r = client.get(path)
        assert r.headers["x-content-type-options"] == "nosniff"
        assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
        assert r.headers["referrer-policy"] == "no-referrer"
    assert r.headers["cache-control"] == "no-store"

def test_host_and_cors(client):
    assert client.get("/", headers={"Host":"evil.example:8765"}).status_code == 421
    for method in (client.get, client.options):
        r = method("/api/health", headers={"Origin":"https://evil.example"})
        assert not any(k.startswith("access-control-allow-") for k in r.headers)

def test_cookie_csrf_and_rotate(client):
    r = client.post("/api/login", json={"token":"test-secret"})
    assert r.status_code == 200
    assert "HttpOnly" in r.headers["set-cookie"] and "SameSite=strict" in r.headers["set-cookie"]
    assert "test-secret" not in r.headers["set-cookie"]
    assert client.get("/api/health").status_code == 200
    for headers in ({}, {"Origin":"null"}, {"Origin":"https://evil.example"}):
        assert client.post("/api/reset", headers=headers).status_code == 403
    assert client.post("/api/reset", data={"instruction":"x"}, headers={"Origin":"https://evil.example"}).status_code == 403
    assert client.get("/api/events", headers={"Origin":"https://evil.example"}).status_code == 403
    assert client.post("/api/reset", headers={"Origin":"http://127.0.0.1:8765"}).status_code == 200
    client.app.state.auth.rotate()
    assert client.get("/api/health").status_code == 401

def test_ephemeral(monkeypatch, capsys):
    import atlas.secrets
    monkeypatch.setattr(atlas.secrets, "_keyring", lambda: None)
    monkeypatch.delenv("ATLAS_WEB_TOKEN", raising=False)
    app = build_app(Settings(), runner=Runner())
    assert app.state.auth.token
    assert "ephemeral" in capsys.readouterr().out.lower()


def test_idle_expiry_and_cookie_cap(client):
    import time
    auth=client.app.state.auth
    for _ in range(20): auth.login()
    assert len(auth.sessions) == 8
    sid=auth.login()
    auth.sessions[sid]=time.monotonic()-43201
    assert not auth.cookie_valid(sid)


def test_every_api_route_has_guard(client):
    for route in client.app.routes:
        if not route.path.startswith('/api/') or route.path == '/api/login': continue
        path=route.path
        import re
        path=re.sub(r'\{[^}]+\}', 'example', path)
        for method in route.methods:
            r=client.request(method,path)
            assert r.status_code == 401, (method,path,r.status_code)
            r=client.request(method,path,headers={'Host':'evil.example:8765'})
            assert r.status_code == 421


@pytest.mark.parametrize('surface', ['response', 'console'])
def test_login_never_echoes_token(client, caplog, request, surface):
    if surface == 'console':
        probe = request.getfixturevalue('real_web_probe')
        token_lines = [line for line in probe['console'].splitlines() if probe['token'] in line]
        assert len(token_lines) == 1 and token_lines[0].startswith('Login: '), probe['console']
        return
    for payload in ({'token':'test-secret','extra':'x'}, {'token':{'value':'test-secret'}}):
        r=client.post('/api/login',json=payload)
        assert 'test-secret' not in r.text
    assert 'test-secret' not in caplog.text


@pytest.mark.parametrize("origin,status", [
    ("https://evil.example", 403), ("null", 403),
    ("http://127.0.0.1:8765", 200), (None, 200),
])
def test_login_origin(client, origin, status):
    headers = {} if origin is None else {"Origin": origin}
    response = client.post('/api/login', json={'token': 'test-secret'}, headers=headers)
    assert response.status_code == status
    if status == 403:
        assert 'set-cookie' not in response.headers
        assert not client.app.state.auth.sessions


def test_login_plain_text_foreign_origin(client):
    response = client.post('/api/login', content='{"token":"test-secret"}',
                          headers={'Origin': 'https://evil.example', 'Content-Type': 'text/plain'})
    assert response.status_code == 403
    assert 'set-cookie' not in response.headers


@pytest.fixture(scope="module")
def real_web_probe(tmp_path_factory):
    """Exercise the production startup path, not TestClient or a replacement Config."""
    import os
    import re
    import subprocess
    import sys
    import time
    import httpx

    root = tmp_path_factory.mktemp("web-process")
    env = os.environ.copy()
    for name in ("HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME",
                 "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "APPDATA", "LOCALAPPDATA"):
        directory = root / name
        directory.mkdir()
        env[name] = str(directory)
    env.pop("ATLAS_WEB_TOKEN", None)
    script = r"""
import atlas.secrets as secrets
class FakeKeyring:
    def __init__(self): self.values = {}
    def get_password(self, service, name): return self.values.get((service, name))
    def set_password(self, service, name, value): self.values[service, name] = value
fake = FakeKeyring()
secrets._keyring = lambda: fake
from atlas.config import Settings
from atlas.interfaces.web import run_web
settings = Settings()
settings.web.host = '127.0.0.1'
settings.web.port = 0
run_web(settings)
"""
    stdout, stderr = root / 'stdout', root / 'stderr'
    with stdout.open('w', encoding='utf-8') as out, stderr.open('w', encoding='utf-8') as err:
        process = subprocess.Popen([sys.executable, '-u', '-c', script], env=env, stdout=out, stderr=err)
        try:
            deadline = time.monotonic() + 15
            while True:
                match = re.search(r'Login: (http://127\.0\.0\.1:\d+)/#token=(\S+)', stdout.read_text(encoding='utf-8'))
                if match:
                    break
                if process.poll() is not None:
                    error = stderr.read_text(encoding='utf-8')
                    if 'PermissionError: [Errno 1] Operation not permitted' in error and 'sock.bind' in error:
                        pytest.skip('sandbox denies loopback socket binding')
                    pytest.fail(error)
                assert time.monotonic() < deadline, 'server did not print login URL'
                time.sleep(.02)
            origin, token = match.groups()
            with httpx.Client(base_url=origin, timeout=2) as client:
                while True:
                    try:
                        client.get('/')
                        break
                    except httpx.ConnectError:
                        assert time.monotonic() < deadline, 'server did not start'
                        time.sleep(.02)
                statuses = {}
                statuses['foreign_origin'] = client.post('/api/login', json={'token': token}, headers={'Origin': 'https://evil.example'}).status_code
                statuses['same_origin'] = client.post('/api/login', json={'token': token}, headers={'Origin': origin}).status_code
                client.cookies.clear()
                statuses['query_token'] = client.get('/api/health', params={'token': token}).status_code
                statuses['path_token'] = client.get('/api/' + token).status_code
                statuses['wrong_path_token'] = client.get('/' + token).status_code
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
    return {'token': token, 'console': stdout.read_text(encoding='utf-8') + stderr.read_text(encoding='utf-8'), 'statuses': statuses}


def test_real_server_console_redacts_token(real_web_probe):
    token, console = real_web_probe['token'], real_web_probe['console']
    lines = [line for line in console.splitlines() if token in line]
    assert len(lines) == 1 and lines[0].startswith('Login: '), console
    assert real_web_probe['statuses'] == {
        'foreign_origin': 403, 'same_origin': 200, 'query_token': 401,
        'path_token': 401, 'wrong_path_token': 404,
    }


def test_run_web_disables_access_logging(monkeypatch):
    import logging
    import socket
    from types import SimpleNamespace
    import uvicorn
    from atlas.interfaces import web

    class Socket:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def bind(self, address): assert address == ('127.0.0.1', 0)
        def getsockname(self): return ('127.0.0.1', 12345)

    configs = []
    class Server:
        def __init__(self, config): configs.append(config)
        def run(self, sockets): pass

    monkeypatch.setattr(web, 'build_app', lambda settings: SimpleNamespace(state=SimpleNamespace(auth=SimpleNamespace(token='secret'))))
    monkeypatch.setattr(socket, 'socket', lambda *args: Socket())
    monkeypatch.setattr(uvicorn, 'Server', Server)
    settings = Settings()
    settings.web.port = 0
    web.run_web(settings)
    assert len(configs) == 1 and configs[0].access_log is False
    assert not logging.getLogger('uvicorn.access').handlers
    assert logging.getLogger('uvicorn.access').propagate is False
