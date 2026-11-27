"""F2: temperature is optional, unsent by default, and retried once if rejected.

Runs against a real local OpenAI-compatible fake server (``http.server`` on
127.0.0.1, port 0); the test patches the client's ``base_url`` at it. A
second fake server stands in for Anthropic's wire shape in the same way.
"""
from __future__ import annotations

import http.server
import json
import threading

import pytest

from atlas.config import Settings
from atlas.providers import errors as errors_mod
from atlas.providers.anthropic import AnthropicClient
from atlas.providers.errors import ModelError
from atlas.providers.openai_compat import OpenAICompatClient


@pytest.fixture(autouse=True)
def _clean_temperature_memory():
    errors_mod.reset_temperature_memory()
    yield
    errors_mod.reset_temperature_memory()


class _SequencedServer:
    """Replays one response per request (the last one repeats) and records bodies."""

    def __init__(self, responses: list[tuple[int, dict]]) -> None:
        self.requests: list[dict] = []
        self._responses = list(responses)
        lock = threading.Lock()
        requests = self.requests
        responses_ref = self._responses

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - stdlib handler name
                length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(length)
                try:
                    body = json.loads(raw) if raw else {}
                except ValueError:
                    body = {}
                with lock:
                    requests.append(body)
                    status, payload = responses_ref[min(len(requests), len(responses_ref)) - 1]
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_a) -> None:  # silence test output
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


OK_OPENAI = {"choices": [{"message": {"content": "ok"}}]}
OK_ANTHROPIC = {"content": [{"type": "text", "text": "ok"}]}
TEMP_REJECTED_OPENAI = {
    "error": {"message": "Unsupported value: 'temperature' is not supported with this model."}
}
TEMP_REJECTED_ANTHROPIC = {
    "error": {"type": "invalid_request_error", "message": "temperature: Unsupported value, only the default is supported"}
}
OTHER_400_OPENAI = {"error": {"message": "Invalid value for 'top_p': must be between 0 and 1"}}


def openai_client(base_url: str, **kw) -> OpenAICompatClient:
    return OpenAICompatClient(model="gpt-test", base_url=base_url, api_key="k", **kw)


def anthropic_client(base_url: str, **kw) -> AnthropicClient:
    return AnthropicClient(model="claude-test", api_key="k", base_url=base_url, **kw)


CASES = [
    (openai_client, OK_OPENAI, TEMP_REJECTED_OPENAI, OTHER_400_OPENAI),
    (anthropic_client, OK_ANTHROPIC, TEMP_REJECTED_ANTHROPIC, OTHER_400_OPENAI),
]


@pytest.mark.parametrize("factory,ok_body,temp_rejected,other_400", CASES)
def test_default_config_sends_no_temperature(factory, ok_body, temp_rejected, other_400) -> None:
    server = _SequencedServer([(200, ok_body)])
    try:
        client = factory(server.base_url)  # temperature defaults to None
        response = client.chat([{"role": "user", "content": "hi"}], [])
        assert response.text == "ok"
        assert len(server.requests) == 1
        assert "temperature" not in server.requests[0]
    finally:
        server.stop()


@pytest.mark.parametrize("factory,ok_body,temp_rejected,other_400", CASES)
def test_a_set_value_is_sent(factory, ok_body, temp_rejected, other_400) -> None:
    server = _SequencedServer([(200, ok_body)])
    try:
        client = factory(server.base_url, temperature=0.5)
        client.chat([{"role": "user", "content": "hi"}], [])
        assert server.requests[0]["temperature"] == 0.5
    finally:
        server.stop()


@pytest.mark.parametrize("factory,ok_body,temp_rejected,other_400", CASES)
def test_rejected_temperature_retries_once_without_it_and_succeeds(
    factory, ok_body, temp_rejected, other_400, capsys
) -> None:
    server = _SequencedServer([(400, temp_rejected), (200, ok_body)])
    try:
        client = factory(server.base_url, temperature=0.7)
        response = client.chat([{"role": "user", "content": "hi"}], [])
        assert response.text == "ok"
        assert len(server.requests) == 2
        assert server.requests[0]["temperature"] == 0.7
        assert "temperature" not in server.requests[1]
        # One plain line, logged (not a traceback, not raised).
        err = capsys.readouterr().err
        assert err.count("rejected the temperature setting") == 1

        # Remembered for the rest of the process (not just this client
        # instance): a brand new client for the same base_url/model sends no
        # temperature from the start, and needs no retry (one request).
        other = factory(server.base_url, temperature=0.7)
        other.chat([{"role": "user", "content": "again"}], [])
        assert len(server.requests) == 3
        assert "temperature" not in server.requests[2]
    finally:
        server.stop()


@pytest.mark.parametrize("factory,ok_body,temp_rejected,other_400", CASES)
def test_rejected_for_another_reason_gets_f1_error_with_no_retry_loop(
    factory, ok_body, temp_rejected, other_400
) -> None:
    server = _SequencedServer([(400, other_400)])
    try:
        client = factory(server.base_url, temperature=0.3)
        with pytest.raises(ModelError) as info:
            client.chat([{"role": "user", "content": "hi"}], [])
        assert info.value.category == "invalid_request"
        assert "top_p" in info.value.message
        # No retry: exactly one request, and temperature was still in it.
        assert len(server.requests) == 1
        assert server.requests[0]["temperature"] == 0.3
    finally:
        server.stop()


# ---------------------------------------------------------------------------
# K4: the retry is precise — HTTP 400 whose diagnostic *specifically* says
# temperature is unsupported, using structured fields over display text.
# ---------------------------------------------------------------------------

TEMP_422_OPENAI = {
    "error": {"message": "Unsupported value: 'temperature' is not supported with this model."}
}
TOP_P_MENTIONS_TEMPERATURE_OPENAI = {
    "error": {"message": "Invalid top_p; temperature is 0.7", "param": "top_p"}
}
TEMP_REJECTED_WITH_PARAM_OPENAI = {
    "error": {"message": "Please adjust the request.", "param": "temperature", "code": "unsupported_value"}
}


@pytest.mark.parametrize("factory,ok_body,temp_rejected,other_400", CASES)
def test_k4_422_never_retries_even_with_the_same_wording(
    factory, ok_body, temp_rejected, other_400
) -> None:
    # The exact 400 wording that *does* retry, but returned as a 422: must
    # not retry — the status, not just the text, decides.
    server = _SequencedServer([(422, TEMP_422_OPENAI)])
    try:
        client = factory(server.base_url, temperature=0.7)
        with pytest.raises(ModelError) as info:
            client.chat([{"role": "user", "content": "hi"}], [])
        assert info.value.status == 422
        assert len(server.requests) == 1
        assert server.requests[0]["temperature"] == 0.7
    finally:
        server.stop()


def test_k4_400_mentioning_temperature_for_an_unrelated_reason_never_retries(capsys) -> None:
    # "Invalid top_p; temperature is 0.7": temperature is merely mentioned,
    # not the thing rejected — and OpenAI's own structured param says top_p.
    server = _SequencedServer([(400, TOP_P_MENTIONS_TEMPERATURE_OPENAI)])
    try:
        client = openai_client(server.base_url, temperature=0.7)
        with pytest.raises(ModelError) as info:
            client.chat([{"role": "user", "content": "hi"}], [])
        assert info.value.status == 400
        assert not info.value.retry_without_temperature
        assert len(server.requests) == 1
        assert server.requests[0]["temperature"] == 0.7
        assert "rejected the temperature setting" not in capsys.readouterr().err
    finally:
        server.stop()


def test_k4_real_400_with_structured_param_retries_exactly_once() -> None:
    """Positive control that passes on old code; M5 negative tests establish the fix."""
    # OpenAI's own structured error.param == "temperature" — decided from
    # that field, never from the (possibly truncated) display text.
    server = _SequencedServer([(400, TEMP_REJECTED_WITH_PARAM_OPENAI), (200, OK_OPENAI)])
    try:
        client = openai_client(server.base_url, temperature=0.7)
        response = client.chat([{"role": "user", "content": "hi"}], [])
        assert response.text == "ok"
        assert len(server.requests) == 2
        assert server.requests[0]["temperature"] == 0.7
        assert "temperature" not in server.requests[1]
    finally:
        server.stop()


# ---------------------------------------------------------------------------
# K7: concurrent failures must not double the retry's warning. Two threads
# hitting the same endpoint+model at once each still retry (four requests,
# since each needs its own successful response) but the "rejected the
# temperature setting" line prints exactly once, not twice.
# ---------------------------------------------------------------------------


class _TemperatureGatedServer:
    """Rejects any request carrying "temperature"; accepts ones without it.

    Deterministic regardless of how the two threads' initial/retry requests
    interleave (unlike a fixed response sequence, which depends on arrival
    order matching a specific pattern).
    """

    def __init__(self) -> None:
        self.requests: list[dict] = []
        lock = threading.Lock()
        requests = self.requests
        self.first_arrived = [threading.Event(), threading.Event()]
        self.release_first = [threading.Event(), threading.Event()]
        arrived, release = self.first_arrived, self.release_first

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(length)
                body = json.loads(raw) if raw else {}
                with lock:
                    requests.append(body)
                    index = sum("temperature" in r for r in requests) - 1
                if "temperature" in body:
                    arrived[index].set()
                    if not release[index].wait(5):
                        raise AssertionError("first requests were not released")
                    status, payload = 400, TEMP_REJECTED_OPENAI
                else:
                    status, payload = 200, OK_OPENAI
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_a) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self) -> str:
        host, port = self.server.server_address
        return f"http://{host}:{port}/v1"

    def stop(self) -> None:
        for event in self.release_first:
            event.set()
        self.server.shutdown()
        self.thread.join(5)


def test_k7_two_concurrent_sessions_warn_exactly_once(capsys) -> None:
    server = _TemperatureGatedServer()
    try:
        results: list[str] = []
        errors: list[BaseException] = []

        def worker() -> None:
            client = openai_client(server.base_url, temperature=0.7)
            try:
                response = client.chat([{"role": "user", "content": "hi"}], [])
                results.append(response.text or "")
            except BaseException as exc:  # noqa: BLE001 - surfaced in the assertion below
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads:
            t.start()
        assert all(event.wait(5) for event in server.first_arrived)
        # Neither rejection can reach a client (and flip the cache) yet.
        assert len(server.requests) == 2
        for event in server.release_first:
            event.set()
        for t in threads:
            t.join(10)

        assert not errors, errors
        assert results == ["ok", "ok"]
        # Each session needed its own successful response, so four requests
        # total (two rejected-with-temperature, two accepted-without).
        assert len(server.requests) == 4
        with_temperature = [r for r in server.requests if "temperature" in r]
        without_temperature = [r for r in server.requests if "temperature" not in r]
        assert len(with_temperature) == 2
        assert len(without_temperature) == 2
        # The warning is a process-wide "first one to learn it" fact, not a
        # per-request one: exactly one line, not two.
        err = capsys.readouterr().err
        assert err.count("rejected the temperature setting") == 1
    finally:
        server.stop()


def test_config_default_temperature_is_none(tmp_path) -> None:
    settings = Settings(workspace=tmp_path, state_dir=tmp_path / "state")
    assert settings.temperature is None


def test_config_accepts_a_set_temperature(tmp_path) -> None:
    settings = Settings(workspace=tmp_path, state_dir=tmp_path / "state", temperature=0.9)
    assert settings.temperature == 0.9


def _doctor_output(monkeypatch) -> str:
    import httpx
    from typer.testing import CliRunner

    import atlas.cli as cli

    def no_ollama(*_a, **_k):
        raise httpx.ConnectError("offline in tests")

    monkeypatch.setattr(cli.httpx, "get", no_ollama)
    result = CliRunner().invoke(cli.app, ["doctor"], env={"COLUMNS": "400"})
    assert result.exit_code == 0, result.output
    return " ".join(result.output.split())


def test_doctor_shows_default_for_unset_temperature(monkeypatch) -> None:
    assert "temperature : default" in _doctor_output(monkeypatch)


def test_doctor_shows_a_configured_temperature(tmp_path, monkeypatch) -> None:
    cfg = tmp_path / "atlas.toml"
    cfg.write_text("temperature = 0.6\n", encoding="utf-8")
    monkeypatch.setenv("ATLAS_CONFIG", str(cfg))
    assert "temperature : 0.6" in _doctor_output(monkeypatch)
