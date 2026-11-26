from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient as BaseTestClient

class TestClient(BaseTestClient):
    __test__ = False
    def __init__(self, app):
        super().__init__(app, base_url="http://127.0.0.1:8765", headers={"Authorization": "Bearer " + app.state.auth.token})

from atlas.approvals import ApprovalBroker, Confirmation
from atlas.config import Settings
from atlas.interfaces.web import INDEX_HTML, build_app


class _FakeRunner:
    def __init__(self, reply: str = "ok") -> None:
        self.reply = reply
        self.calls: list[str] = []
        self.resets = 0

    def run(self, text: str, confirm_fn=None, confirm_detail_fn=None, block=True) -> str:
        self.calls.append(text)
        return f"{self.reply}:{text}"

    def reset(self) -> None:
        self.resets += 1


class _ConfirmRunner:
    def __init__(self, tool: str = "fs_write") -> None:
        self.tool = tool

    def run(self, text: str, confirm_fn=None, confirm_detail_fn=None, block=True) -> str:
        conf = Confirmation(
            tool=self.tool, question=f"Allow {self.tool}()?", args={}, reason="requires confirmation"
        )
        approved = bool(confirm_detail_fn and confirm_detail_fn(conf))
        return "approved" if approved else "denied"

    def reset(self) -> None:  # pragma: no cover
        pass


def _client(monkeypatch, token: str | None = None) -> TestClient:
    if token is None:
        monkeypatch.delenv("ATLAS_WEB_TOKEN", raising=False)
    else:
        monkeypatch.setenv("ATLAS_WEB_TOKEN", token)
    return TestClient(build_app(Settings(), runner=_FakeRunner(), broker=ApprovalBroker()))


def test_index_served(monkeypatch) -> None:
    response = _client(monkeypatch).get("/")
    assert response.status_code == 200
    assert "Atlas" in response.text


def test_health_reports_provider(monkeypatch) -> None:
    data = _client(monkeypatch).get("/api/health").json()
    assert data["provider"] == "ollama" and data["ok"] is True


def test_tools_endpoint(monkeypatch) -> None:
    data = _client(monkeypatch).get("/api/tools").json()
    assert any(t["name"] == "fs_read" for t in data["tools"])


def test_run_uses_runner(monkeypatch) -> None:
    response = _client(monkeypatch).post("/api/run", json={"instruction": "hi"})
    assert response.status_code == 200
    assert response.json()["reply"] == "ok:hi"


def test_reset_calls_runner(monkeypatch) -> None:
    monkeypatch.delenv("ATLAS_WEB_TOKEN", raising=False)
    runner = _FakeRunner()
    client = TestClient(build_app(Settings(), runner=runner, broker=ApprovalBroker()))
    assert client.post("/api/reset").status_code == 200
    assert runner.resets == 1


def test_token_required_when_set(monkeypatch) -> None:
    client = _client(monkeypatch, token="secret")
    assert client.get("/api/health", headers={"Authorization":""}).status_code == 401
    ok = client.get("/api/health", headers={"Authorization": "Bearer secret"})
    assert ok.status_code == 200


def test_approvals_empty_and_unknown(monkeypatch) -> None:
    monkeypatch.delenv("ATLAS_WEB_TOKEN", raising=False)
    client = TestClient(build_app(Settings(), runner=_FakeRunner(), broker=ApprovalBroker()))
    assert client.get("/api/approvals").json()["approvals"] == []
    response = client.post("/api/approvals/nope", json={"decision": "allow"})
    assert response.status_code == 404


def test_run_declines_without_approval(monkeypatch) -> None:
    monkeypatch.delenv("ATLAS_WEB_TOKEN", raising=False)
    broker = ApprovalBroker(timeout=0.05)
    client = TestClient(build_app(Settings(), runner=_ConfirmRunner(), broker=broker))
    response = client.post("/api/run", json={"instruction": "x"})
    assert response.json()["reply"] == "denied"


def test_run_security_scan_blocked_on_web(monkeypatch) -> None:
    monkeypatch.delenv("ATLAS_WEB_TOKEN", raising=False)
    broker = ApprovalBroker(timeout=5, allow_security=())  # web may not approve scans
    client = TestClient(build_app(Settings(), runner=_ConfirmRunner("security_nuclei"), broker=broker))
    response = client.post("/api/run", json={"instruction": "scan"})
    assert response.json()["reply"] == "denied"


def test_run_returns_409_when_busy(monkeypatch) -> None:
    from atlas.agent.runner import AgentRunner

    monkeypatch.delenv("ATLAS_WEB_TOKEN", raising=False)

    class _SlowAgent:
        def run(self, text: str) -> str:
            return "ok"

        def new_session(self) -> None:
            pass

    runner = AgentRunner(_SlowAgent())
    runner._lock.acquire()
    try:
        client = TestClient(build_app(Settings(), runner=runner, broker=ApprovalBroker()))
        response = client.post("/api/run", json={"instruction": "x"})
        assert response.status_code == 409
    finally:
        runner._lock.release()


def test_index_script_escapes_newlines() -> None:
    # The HTML lives in a Python string, so a bare \n would become a real newline
    # inside the JS string literal and break the whole page.
    assert "body+='\\n'" in INDEX_HTML
    assert "body+='\n" not in INDEX_HTML


def test_index_renders_markdown_safely() -> None:
    assert "function esc(" in INDEX_HTML
    assert "c.innerHTML=fmt(text)" in INDEX_HTML


def test_index_script_is_valid_javascript() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not installed")
    match = re.search(r"<script>(.*?)</script>", INDEX_HTML, re.S)
    assert match is not None
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as handle:
        handle.write(match.group(1))
        path = Path(handle.name)
    try:
        result = subprocess.run(
            [node, "--check", str(path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    finally:
        path.unlink(missing_ok=True)
    assert result.returncode == 0, result.stderr


def test_web_cli_dispatches_without_preflight(monkeypatch):
    from typer.testing import CliRunner
    from atlas.cli import app
    from atlas.interfaces import web

    calls = []
    monkeypatch.delattr(web, 'check_web', raising=False)
    monkeypatch.setattr(web, 'run_web', lambda settings, **flags: calls.append(flags))
    result = CliRunner().invoke(app, ['web', '--print-login'])
    assert result.exit_code == 0, result.output
    assert calls == [{'print_login': True, 'rotate_token': False}]


@pytest.mark.parametrize('rotate', [False, True])
@pytest.mark.parametrize('print_login', [False, True])
def test_web_startup_flag_combinations(monkeypatch, capsys, rotate, print_login):
    import socket
    from types import SimpleNamespace
    import uvicorn
    from atlas.interfaces import web

    calls = []
    auth = SimpleNamespace(token='old-token')
    def rotate_auth():
        calls.append('rotate')
        auth.token = 'new-token'
    auth.rotate = rotate_auth
    monkeypatch.setattr(web, 'build_app', lambda settings: SimpleNamespace(state=SimpleNamespace(auth=auth)))
    class Socket:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def bind(self, address): calls.append('bind')
        def getsockname(self): return ('127.0.0.1', 12345)
    class Server:
        def __init__(self, config): pass
        def run(self, sockets): calls.append('serve')
    monkeypatch.setattr(socket, 'socket', lambda *args: Socket())
    monkeypatch.setattr(uvicorn, 'Server', Server)
    settings = Settings()
    settings.web.port = 0
    web.run_web(settings, print_login=print_login, rotate_token=rotate)
    assert calls == (['rotate'] if rotate else []) + ([] if print_login else ['bind', 'serve'])
    token = 'new-token' if rotate else 'old-token'
    port = 0 if print_login else 12345
    assert capsys.readouterr().out == f'Login: http://127.0.0.1:{port}/#token={token}\n'


@pytest.mark.parametrize('rotate', [False, True])
def test_print_login_process_exits(rotate):
    import subprocess
    import sys
    script = """
from types import SimpleNamespace
import atlas.secrets as secrets
values = {}
secrets._keyring = lambda: SimpleNamespace(
    get_password=lambda service, name: values.get((service, name)),
    set_password=lambda service, name, value: values.update({(service, name): value}))
from atlas.cli import main
main()
"""
    args = [sys.executable, '-c', script, 'web', '--print-login']
    if rotate:
        args.append('--rotate-token')
    result = subprocess.run(args, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert result.stdout.count('Login: ') == 1
    assert 'Uvicorn running' not in result.stderr


def test_cli_output_survives_a_legacy_console_encoding(tmp_path):
    """Piped output on Windows uses cp1252; a non-ASCII character must not crash the CLI."""
    import io
    import os
    import subprocess
    import sys
    script = """
from types import SimpleNamespace
import atlas.secrets as secrets
values = {}
secrets._keyring = lambda: SimpleNamespace(
    get_password=lambda service, name: values.get((service, name)),
    set_password=lambda service, name, value: values.update({(service, name): value}))
import sys
from atlas.cli import main
sys.argv = ['atlas', 'web', '--print-login']
main()
"""
    home = tmp_path / 'home'
    home.mkdir()
    config = tmp_path / 'config.toml'
    config.write_text(
        f'workspace = "{(tmp_path / "ws").as_posix()}"\nstate_dir = "{(tmp_path / "st").as_posix()}"\n',
        encoding='utf-8',
    )
    env = {**os.environ, 'PYTHONIOENCODING': 'cp1252', 'HOME': str(home), 'USERPROFILE': str(home),
           'XDG_CONFIG_HOME': str(home / 'c'), 'XDG_STATE_HOME': str(home / 's'),
           'APPDATA': str(home / 'a'), 'LOCALAPPDATA': str(home / 'l'), 'ATLAS_CONFIG': str(config)}
    result = subprocess.run([sys.executable, '-c', script], capture_output=True, timeout=20, env=env)
    assert result.returncode == 0, result.stderr.decode('cp1252', 'replace')
    assert result.stdout.decode('cp1252').count('Login: ') == 1

    # The helper itself: unencodable characters become '?', the encoding is kept.
    from atlas.cli import _safe_console_streams
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding='cp1252', newline='\n')  # no \r\n on Windows
    old = sys.stdout
    try:
        sys.stdout = stream
        _safe_console_streams()
        print('arrow → check ✓')
        stream.flush()
    finally:
        sys.stdout = old
    assert raw.getvalue() == b'arrow ? check ?\n'
