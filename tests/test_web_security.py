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


def test_login_never_echoes_token(client, caplog):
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
