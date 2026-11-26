"""K6: every CLI command that calls a model catches ModelError the same way.

``teach``, ``skills test``, ``maintain-memory`` and ``triage`` used to catch
only ``httpx.HTTPError`` — but the providers raise ``ModelError`` — so a
mocked 401 propagated as an uncaught exception instead of a plain message.
Also covers: a 200 with an empty/non-JSON body (both providers) becomes a
sanitized ``provider_error``, and memory maintenance/triage use the
configured temperature instead of a hard-coded 0.2.
"""
from __future__ import annotations

import datetime
import http.server
import threading
from pathlib import Path

import pytest
from typer.testing import CliRunner

from atlas import cli
from atlas.config import load_settings
from atlas.providers.anthropic import AnthropicClient
from atlas.providers.errors import ModelError
from atlas.providers.openai_compat import OpenAICompatClient


def _isolate(monkeypatch, tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / ".local" / "state"))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / ".local" / "share"))
    ws, st = tmp_path / "ws", tmp_path / "st"
    config = tmp_path / "config.toml"
    config.write_text(
        f'workspace = "{ws.as_posix()}"\nstate_dir = "{st.as_posix()}"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("ATLAS_CONFIG", str(config))


class _Unauthorized:
    """Stands in for build_client(): every call raises a mocked 401."""

    def chat(self, messages, tools):
        raise ModelError("auth", "The model provider rejected the request: the API key is missing or invalid.")


# ---------------------------------------------------------------------------
# Each CLI command, mocked with a 401: plain message, not a crash.
# ---------------------------------------------------------------------------


def test_teach_catches_modelerror(tmp_path: Path, monkeypatch) -> None:
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(cli, "build_client", lambda *a, **k: _Unauthorized())
    result = CliRunner().invoke(cli.app, ["teach"], input="A test skill\n", env={"COLUMNS": "400"})
    assert result.exit_code == 1
    assert "Traceback" not in result.output
    assert "API key is missing or invalid" in result.output


def test_skills_test_catches_modelerror(tmp_path: Path, monkeypatch) -> None:
    from atlas.skills.model import build_skill
    from atlas.skills.store import SkillStore

    _isolate(monkeypatch, tmp_path)
    SkillStore(load_settings()).save(build_skill("demo", "A demo.", "Body."))
    monkeypatch.setattr(cli, "build_client", lambda *a, **k: _Unauthorized())
    result = CliRunner().invoke(cli.app, ["skills", "test", "demo"], env={"COLUMNS": "400"})
    assert result.exit_code == 1
    assert "Traceback" not in result.output
    assert "API key is missing or invalid" in result.output


def test_maintain_memory_catches_modelerror(tmp_path: Path, monkeypatch) -> None:
    _isolate(monkeypatch, tmp_path)
    settings = load_settings()
    settings.memory_dir.mkdir(parents=True, exist_ok=True)
    today = datetime.date.today().isoformat()
    (settings.memory_dir / f"{today}.md").write_text("did stuff", encoding="utf-8")
    monkeypatch.setattr(cli, "build_client", lambda *a, **k: _Unauthorized())
    result = CliRunner().invoke(cli.app, ["maintain-memory"], env={"COLUMNS": "400"})
    assert result.exit_code == 1
    assert "Traceback" not in result.output
    assert "API key is missing or invalid" in result.output


def test_triage_catches_modelerror(tmp_path: Path, monkeypatch) -> None:
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(cli, "build_client", lambda *a, **k: _Unauthorized())
    result = CliRunner().invoke(cli.app, ["triage", "some report text"], env={"COLUMNS": "400"})
    assert result.exit_code == 1
    assert "Traceback" not in result.output
    assert "API key is missing or invalid" in result.output


# ---------------------------------------------------------------------------
# maintain-memory / triage use the configured temperature, not a hard-coded 0.2.
# ---------------------------------------------------------------------------


def test_maintain_memory_uses_configured_temperature(tmp_path: Path, monkeypatch) -> None:
    _isolate(monkeypatch, tmp_path)
    settings = load_settings()
    settings.memory_dir.mkdir(parents=True, exist_ok=True)
    today = datetime.date.today().isoformat()
    (settings.memory_dir / f"{today}.md").write_text("did stuff", encoding="utf-8")
    seen = {}

    def fake_build(provider, model, temperature=None):
        seen["temperature"] = temperature
        return _Unauthorized()

    monkeypatch.setattr(cli, "build_client", fake_build)
    CliRunner().invoke(cli.app, ["maintain-memory"], env={"COLUMNS": "400"})
    assert seen["temperature"] is None  # unset by default — never hard-coded 0.2


def test_triage_uses_configured_temperature(tmp_path: Path, monkeypatch) -> None:
    _isolate(monkeypatch, tmp_path)
    seen = {}

    def fake_build(provider, model, temperature=None):
        seen["temperature"] = temperature
        return _Unauthorized()

    monkeypatch.setattr(cli, "build_client", fake_build)
    CliRunner().invoke(cli.app, ["triage", "a report"], env={"COLUMNS": "400"})
    assert seen["temperature"] is None  # unset by default — never hard-coded 0.2


# ---------------------------------------------------------------------------
# A 200 with an empty or non-JSON body: a sanitized provider_error, not a
# raw JSONDecodeError.
# ---------------------------------------------------------------------------


class _EmptyBodyServer:
    def __init__(self, body: bytes = b"") -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", 0))
                self.rfile.read(length)
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a) -> None:
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self) -> str:
        host, port = self.server.server_address
        return f"http://{host}:{port}/v1"

    def stop(self) -> None:
        self.server.shutdown()
        self.thread.join(5)


@pytest.fixture
def empty_body_server():
    server = _EmptyBodyServer()
    try:
        yield server
    finally:
        server.stop()


def test_openai_empty_200_body_becomes_sanitized_provider_error(empty_body_server) -> None:
    client = OpenAICompatClient(model="gpt-test", base_url=empty_body_server.base_url, api_key="k")
    with pytest.raises(ModelError) as info:
        client.chat([{"role": "user", "content": "hi"}], [])
    assert info.value.category == "provider_error"
    assert info.value.status == 200


def test_anthropic_empty_200_body_becomes_sanitized_provider_error(empty_body_server) -> None:
    client = AnthropicClient(model="claude-test", api_key="k", base_url=empty_body_server.base_url)
    with pytest.raises(ModelError) as info:
        client.chat([{"role": "user", "content": "hi"}], [])
    assert info.value.category == "provider_error"
    assert info.value.status == 200


def test_openai_non_json_200_body_becomes_sanitized_provider_error() -> None:
    server = _EmptyBodyServer(b"not json at all")
    try:
        client = OpenAICompatClient(model="gpt-test", base_url=server.base_url, api_key="k")
        with pytest.raises(ModelError) as info:
            client.chat([{"role": "user", "content": "hi"}], [])
        assert info.value.category == "provider_error"
    finally:
        server.stop()
