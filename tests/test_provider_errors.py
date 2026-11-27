"""F1: failed model calls get a plain-language, categorized, sanitized error.

Every test here runs against a real local HTTP server (``http.server`` on
127.0.0.1, port 0) so the behavior under test is the actual wire response
handling, not a mocked transport.
"""
from __future__ import annotations

import http.server
import json
import threading
import time
from pathlib import Path

import pytest

from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.providers.anthropic import AnthropicClient
from atlas.providers.errors import ModelError, sanitize
from atlas.providers.openai_compat import OpenAICompatClient


class _FakeServer:
    """A background HTTP server whose single response can be reconfigured."""

    def __init__(self) -> None:
        outer = self
        payload = {"status": 200, "body": b"{}", "delay": 0.0}
        self._payload = payload

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - stdlib handler name
                length = int(self.headers.get("Content-Length", 0))
                self.rfile.read(length)
                if payload["delay"]:
                    time.sleep(payload["delay"])
                body = payload["body"]
                self.send_response(payload["status"])
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a) -> None:  # silence test output
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self) -> str:
        host, port = self.server.server_address
        return f"http://{host}:{port}/v1"

    def respond(self, status: int, body: dict | str, delay: float = 0.0) -> None:
        raw = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self._payload.update(status=status, body=raw, delay=delay)

    def stop(self) -> None:
        self.server.shutdown()
        self.thread.join(5)


@pytest.fixture
def fake_server():
    server = _FakeServer()
    try:
        yield server
    finally:
        server.stop()


def openai_client(base_url: str, **kw) -> OpenAICompatClient:
    return OpenAICompatClient(model="gpt-test", base_url=base_url, api_key="k", **kw)


def anthropic_client(base_url: str, **kw) -> AnthropicClient:
    return AnthropicClient(model="claude-test", api_key="k", base_url=base_url, **kw)


CLIENT_FACTORIES = [openai_client, anthropic_client]


@pytest.mark.parametrize("factory", CLIENT_FACTORIES)
def test_auth_category_on_401(fake_server, factory) -> None:
    fake_server.respond(401, {"error": {"message": "Incorrect API key provided: sk-abcdefghijklmnopqrstuvwxyz."}})
    client = factory(fake_server.base_url, key_hint="OPENAI_API_KEY")
    with pytest.raises(ModelError) as info:
        client.chat([{"role": "user", "content": "hi"}], [])
    exc = info.value
    assert exc.category == "auth"
    assert "sk-abcdefghijklmnopqrstuvwxyz" not in exc.message
    assert "atlas secrets set OPENAI_API_KEY" in exc.message


@pytest.mark.parametrize("factory", CLIENT_FACTORIES)
def test_auth_category_on_403(fake_server, factory) -> None:
    fake_server.respond(403, {"error": {"message": "Forbidden"}})
    client = factory(fake_server.base_url)
    with pytest.raises(ModelError) as info:
        client.chat([{"role": "user", "content": "hi"}], [])
    assert info.value.category == "auth"


@pytest.mark.parametrize("factory", CLIENT_FACTORIES)
def test_not_found_category_on_404(fake_server, factory) -> None:
    fake_server.respond(404, {"error": {"message": "The model `gpt-99` does not exist"}})
    client = factory(fake_server.base_url)
    with pytest.raises(ModelError) as info:
        client.chat([{"role": "user", "content": "hi"}], [])
    exc = info.value
    assert exc.category == "not_found"
    assert "Settings" in exc.message


@pytest.mark.parametrize("factory", CLIENT_FACTORIES)
def test_invalid_request_category_on_400_includes_providers_own_text(fake_server, factory) -> None:
    fake_server.respond(400, {"error": {"message": "Unsupported value: 'top_p' must be between 0 and 1"}})
    client = factory(fake_server.base_url)
    with pytest.raises(ModelError) as info:
        client.chat([{"role": "user", "content": "hi"}], [])
    exc = info.value
    assert exc.category == "invalid_request"
    assert "Unsupported value: 'top_p'" in exc.message


@pytest.mark.parametrize("factory", CLIENT_FACTORIES)
def test_rate_limit_category_on_429(fake_server, factory) -> None:
    fake_server.respond(429, {"error": {"message": "Rate limit reached"}})
    client = factory(fake_server.base_url)
    with pytest.raises(ModelError) as info:
        client.chat([{"role": "user", "content": "hi"}], [])
    assert info.value.category == "rate_limit"


@pytest.mark.parametrize("factory", CLIENT_FACTORIES)
def test_provider_error_category_on_500(fake_server, factory) -> None:
    fake_server.respond(500, {"error": {"message": "internal server error"}})
    client = factory(fake_server.base_url)
    with pytest.raises(ModelError) as info:
        client.chat([{"role": "user", "content": "hi"}], [])
    assert info.value.category == "provider_error"


@pytest.mark.parametrize("factory", CLIENT_FACTORIES)
def test_unreachable_category_on_connection_refused(factory) -> None:
    # Bind then release a port: nothing listens there afterwards.
    import socket

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    client = factory(f"http://127.0.0.1:{port}/v1", timeout=2.0)
    with pytest.raises(ModelError) as info:
        client.chat([{"role": "user", "content": "hi"}], [])
    assert info.value.category == "unreachable"


@pytest.mark.parametrize("factory", CLIENT_FACTORIES)
def test_unreachable_category_on_timeout(fake_server, factory) -> None:
    fake_server.respond(200, {}, delay=1.0)
    client = factory(fake_server.base_url, timeout=0.1)
    with pytest.raises(ModelError) as info:
        client.chat([{"role": "user", "content": "hi"}], [])
    assert info.value.category == "unreachable"


@pytest.mark.parametrize("factory", CLIENT_FACTORIES)
def test_fake_key_in_error_body_never_reaches_message_or_detail(fake_server, factory) -> None:
    planted = "sk-" + "a" * 48
    fake_server.respond(400, {"error": {"message": f"Invalid key: {planted}"}})
    client = factory(fake_server.base_url)
    with pytest.raises(ModelError) as info:
        client.chat([{"role": "user", "content": "hi"}], [])
    exc = info.value
    assert planted not in exc.message
    assert planted not in exc.detail
    assert "[redacted]" in exc.message


def test_sanitize_caps_at_300_characters() -> None:
    text = "word " * 200  # plain prose, nothing key-shaped, well over the cap
    out = sanitize(text)
    assert len(out) == 300
    assert out.endswith("\u2026")


def test_sanitize_redacts_bearer_and_base64_look_alikes() -> None:
    assert "[redacted]" in sanitize("token: Bearer abcdefghijklmnop")
    # K1: the generic catch-all now requires both letters and digits, so it
    # doesn't flag long hyphenated, human-readable text (e.g. a model name)
    # as key-like — see tests/test_k1_sanitize.py for the full behavior.
    assert "[redacted]" in sanitize("blob: " + "AbCd1234" * 5)
    assert "[redacted]" not in sanitize("blob: " + "A" * 40)
    assert sanitize("") == ""
    assert sanitize(None) == ""


class _ScriptedModelError:
    """A fake LLMClient that always fails the way a real provider would."""

    def __init__(self, exc: Exception) -> None:
        self.exc = exc

    def chat(self, messages, tools):
        raise self.exc


def test_loop_emits_plain_message_and_category_never_the_exception_type(tmp_path: Path) -> None:
    # K2 repro: a scripted client raising ModelError directly with a raw,
    # unsanitized key embedded in the message — as a provider library might
    # — must still never let the key reach the SSE event. ModelError itself
    # sanitizes in its constructor, so this is safe even though the caller
    # here never called build_message()/sanitize() at all.
    planted = "sk-" + "b" * 48
    exc = ModelError("auth", f"The model provider rejected the request. [redacted] not {planted}")
    assert planted not in exc.message  # ModelError sanitized it on construction (K2)
    client = _ScriptedModelError(exc)
    settings = Settings(workspace=tmp_path, state_dir=tmp_path / "state")
    store = SessionStore(tmp_path / "s.db")
    events: list[tuple[str, dict]] = []
    agent = Agent(
        client, settings, store, [], echo=lambda _s: None, confirm_fn=lambda _q: True,
        on_event=lambda kind, data: events.append((kind, data)),
    )
    with pytest.raises(ModelError):
        agent.run("hi")
    error_events = [data for kind, data in events if kind == "error"]
    assert len(error_events) == 1
    assert error_events[0]["category"] == "auth"
    assert error_events[0]["error"] == exc.message
    assert "ModelError" not in error_events[0]["error"]
    assert planted not in error_events[0]["error"]
    assert "[redacted]" in error_events[0]["error"]


def test_fake_key_never_reaches_audit_log_or_console(tmp_path: Path, capsys) -> None:
    planted = "sk-" + "c" * 48
    exc = ModelError("auth", "The model provider rejected the request: the API key is missing or invalid.")
    assert planted not in exc.message  # sanity: our fixture never embeds it in the message
    client = _ScriptedModelError(exc)
    settings = Settings(workspace=tmp_path, state_dir=tmp_path / "state")
    settings.state_dir.mkdir(parents=True, exist_ok=True)
    store = SessionStore(tmp_path / "s.db")
    agent = Agent(client, settings, store, [], echo=lambda _s: None, confirm_fn=lambda _q: True)
    with pytest.raises(ModelError):
        agent.run("hi, my key is " + planted)
    captured = capsys.readouterr()
    assert planted not in captured.out
    assert planted not in captured.err
    audit_file = settings.state_dir / "audit.jsonl"
    if audit_file.exists():
        assert planted not in audit_file.read_text(encoding="utf-8")
