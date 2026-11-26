"""K3: the provider's own text is shown only for an actual HTTP 400.

A 500, a 422, or anything else that isn't exactly 400, must get fixed advice
only — never the provider's body — while the real status is kept on
``ModelError.status`` and the category stays correctly classified.
"""
from __future__ import annotations

import http.server
import json
import threading

import pytest

from atlas.providers.anthropic import AnthropicClient
from atlas.providers.errors import ModelError
from atlas.providers.openai_compat import OpenAICompatClient


class _FakeServer:
    def __init__(self) -> None:
        payload = {"status": 200, "body": b"{}"}
        self._payload = payload

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", 0))
                self.rfile.read(length)
                body = payload["body"]
                self.send_response(payload["status"])
                self.send_header("Content-Type", "application/json")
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

    def respond(self, status: int, body: dict) -> None:
        self._payload.update(status=status, body=json.dumps(body).encode())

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


def openai_client(base_url: str) -> OpenAICompatClient:
    return OpenAICompatClient(model="gpt-test", base_url=base_url, api_key="k")


def anthropic_client(base_url: str) -> AnthropicClient:
    return AnthropicClient(model="claude-test", api_key="k", base_url=base_url)


CLIENT_FACTORIES = [openai_client, anthropic_client]

PRIVATE_TEXT = "PRIVATE PROVIDER TEXT"


@pytest.mark.parametrize("factory", CLIENT_FACTORIES)
def test_500_never_shows_the_providers_text(fake_server, factory) -> None:
    fake_server.respond(500, {"error": {"message": PRIVATE_TEXT}})
    client = factory(fake_server.base_url)
    with pytest.raises(ModelError) as info:
        client.chat([{"role": "user", "content": "hi"}], [])
    exc = info.value
    assert exc.status == 500
    assert exc.category == "provider_error"  # the real status is kept
    assert PRIVATE_TEXT not in exc.message
    assert "Try again in a moment" in exc.message


@pytest.mark.parametrize("factory", CLIENT_FACTORIES)
def test_422_never_shows_the_providers_text(fake_server, factory) -> None:
    fake_server.respond(422, {"error": {"message": PRIVATE_TEXT}})
    client = factory(fake_server.base_url)
    with pytest.raises(ModelError) as info:
        client.chat([{"role": "user", "content": "hi"}], [])
    exc = info.value
    assert exc.status == 422
    assert PRIVATE_TEXT not in exc.message
    assert "Check the model name, parameters and request" in exc.message


@pytest.mark.parametrize("factory", CLIENT_FACTORIES)
def test_400_still_shows_the_providers_sanitized_text(fake_server, factory) -> None:
    fake_server.respond(400, {"error": {"message": "Unsupported value: 'top_p' must be between 0 and 1"}})
    client = factory(fake_server.base_url)
    with pytest.raises(ModelError) as info:
        client.chat([{"role": "user", "content": "hi"}], [])
    exc = info.value
    assert exc.status == 400
    assert "Unsupported value: 'top_p'" in exc.message
