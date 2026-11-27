"""K2: sanitizing is enforced everywhere text leaves Atlas.

Repros from the brief:
  - a scripted client raises ``ModelError("auth", "sk-" + "b"*48)`` — the
    whole key must never reach the SSE event or the runner's reply;
  - a scripted client raises ``RuntimeError("sk-" + "c"*48)`` — this must
    give a redacted SSE event *and* a safe (non-leaking, non-traceback)
    reply from the runner, ``/api/run``, ``/api/sessions/{id}/run`` and the
    CLI — never the raw exception text.
"""
from __future__ import annotations

import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from atlas import cli
from atlas.agent import Agent, AgentRunner
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.interfaces.web import build_app
from atlas.providers.errors import ModelError


import re as _re

_GENERIC = _re.compile(r"Something failed in Atlas \(error id [0-9a-f]{8}\)\. The details are in the log\.")


def _is_generic(text) -> bool:
    """The plain unexpected-error message, with its error id (and nothing else)."""
    return bool(_GENERIC.fullmatch(str(text)))


def _is_generic_in(text) -> bool:
    return bool(_GENERIC.search(str(text)))


PLANTED_MODEL_ERROR_KEY = "sk-" + "b" * 48
PLANTED_RUNTIME_KEY = "sk-" + "c" * 48


class _RaisingClient:
    def __init__(self, exc: Exception) -> None:
        self.exc = exc

    def chat(self, messages, tools):
        raise self.exc


def _agent(tmp_path: Path, exc: Exception, **kwargs) -> Agent:
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    store = SessionStore(tmp_path / "s.db")
    return Agent(
        _RaisingClient(exc), settings, store, [],
        echo=lambda _s: None, confirm_fn=lambda _q: True, **kwargs,
    )


# ---------------------------------------------------------------------------
# AgentRunner: the synchronous reply (used by /api/run and the sync CLI path).
# ---------------------------------------------------------------------------


def test_runner_sanitizes_a_raw_modelerror_reply(tmp_path: Path) -> None:
    exc = ModelError("auth", f"rejected: {PLANTED_MODEL_ERROR_KEY}")
    reply = AgentRunner(_agent(tmp_path, exc)).run("hi")
    assert PLANTED_MODEL_ERROR_KEY not in reply
    assert reply == exc.message  # already sanitized by ModelError itself


def test_runner_never_leaks_an_unexpected_exceptions_text(tmp_path: Path) -> None:
    exc = RuntimeError(f"boom {PLANTED_RUNTIME_KEY}")
    reply = AgentRunner(_agent(tmp_path, exc)).run("hi")
    assert PLANTED_RUNTIME_KEY not in reply
    assert "RuntimeError" not in reply
    assert _is_generic(reply)


# ---------------------------------------------------------------------------
# The SSE `error` event (Agent.run's on_event, independent of AgentRunner).
# ---------------------------------------------------------------------------


def test_sse_event_never_leaks_an_unexpected_exceptions_text(tmp_path: Path) -> None:
    events: list[dict] = []
    agent = _agent(
        tmp_path, RuntimeError(f"boom {PLANTED_RUNTIME_KEY}"),
        on_event=lambda kind, data: events.append(data) if kind == "error" else None,
    )
    with pytest.raises(RuntimeError):
        agent.run("hi")
    assert len(events) == 1
    assert PLANTED_RUNTIME_KEY not in events[0]["error"]
    assert _is_generic(events[0]["error"])


# ---------------------------------------------------------------------------
# /api/run and /api/sessions/{id}/run (the real FastAPI app).
# ---------------------------------------------------------------------------


def _web_app_and_client(monkeypatch, raising_client):
    monkeypatch.setattr("atlas.interfaces.web.build_client", lambda *a, **k: raising_client)
    monkeypatch.delenv("ATLAS_WEB_TOKEN", raising=False)
    app = build_app(Settings())
    client = TestClient(
        app, base_url="http://127.0.0.1:8765",
        headers={"Authorization": "Bearer " + app.state.auth.token},
    )
    return app, client


def test_api_run_never_leaks_a_runtimeerrors_text(monkeypatch) -> None:
    exc = RuntimeError(f"boom {PLANTED_RUNTIME_KEY}")
    _, client = _web_app_and_client(monkeypatch, _RaisingClient(exc))
    response = client.post("/api/run", json={"instruction": "hi"})
    assert response.status_code == 200
    reply = response.json()["reply"]
    assert PLANTED_RUNTIME_KEY not in reply
    assert "RuntimeError" not in reply
    assert _is_generic(reply)


def test_api_run_never_leaks_a_modelerrors_raw_key(monkeypatch) -> None:
    exc = ModelError("auth", f"rejected: {PLANTED_MODEL_ERROR_KEY}")
    _, client = _web_app_and_client(monkeypatch, _RaisingClient(exc))
    response = client.post("/api/run", json={"instruction": "hi"})
    assert response.status_code == 200
    reply = response.json()["reply"]
    assert PLANTED_MODEL_ERROR_KEY not in reply


def test_sessions_run_sse_never_leaks_a_runtimeerrors_text(monkeypatch) -> None:
    exc = RuntimeError(f"boom {PLANTED_RUNTIME_KEY}")
    app, client = _web_app_and_client(monkeypatch, _RaisingClient(exc))
    sid = client.post("/api/sessions").json()["id"]
    assert client.post(f"/api/sessions/{sid}/run", json={"text": "hi"}).status_code == 202
    for _ in range(200):
        if not app.state.sessions.runners.get(sid, {}).get("busy"):
            break
        time.sleep(0.01)
    error_events = [
        e for e in app.state.bus.ring if e["session_id"] == sid and e["kind"] == "error"
    ]
    assert len(error_events) == 1
    history = client.get(f"/api/sessions/{sid}")
    assert history.status_code == 200
    assert PLANTED_RUNTIME_KEY not in history.text
    assert PLANTED_RUNTIME_KEY not in error_events[0]["data"]["error"]
    assert _is_generic(error_events[0]["data"]["error"])


# ---------------------------------------------------------------------------
# The synchronous CLI (`atlas run`).
# ---------------------------------------------------------------------------


def _run_cli(tmp_path: Path, monkeypatch, exc: Exception):
    config = tmp_path / "atlas.toml"
    config.write_text(
        f'workspace = "{(tmp_path / "ws").as_posix()}"\n'
        f'state_dir = "{(tmp_path / "st").as_posix()}"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("ATLAS_CONFIG", str(config))
    monkeypatch.setattr(cli, "build_client", lambda *a, **k: _RaisingClient(exc))
    return CliRunner().invoke(cli.app, ["run", "hi"], env={"COLUMNS": "400"})


def test_cli_run_never_leaks_a_runtimeerrors_text(tmp_path: Path, monkeypatch) -> None:
    # The agent loop's own debug line (stderr, "the details are in the
    # log") may name the exception *type* — never its text, which is where
    # the planted key (and the rest of the exception's message) lives.
    exc = RuntimeError(f"boom {PLANTED_RUNTIME_KEY}")
    result = _run_cli(tmp_path, monkeypatch, exc)
    assert result.exit_code == 1
    assert "Traceback" not in result.output
    assert PLANTED_RUNTIME_KEY not in result.output
    assert "boom" not in result.output
    assert _is_generic_in(" ".join(result.output.split()))


def test_cli_run_never_leaks_a_modelerrors_raw_key(tmp_path: Path, monkeypatch) -> None:
    exc = ModelError("auth", f"rejected: {PLANTED_MODEL_ERROR_KEY}")
    result = _run_cli(tmp_path, monkeypatch, exc)
    assert result.exit_code == 1
    assert "Traceback" not in result.output
    assert PLANTED_MODEL_ERROR_KEY not in result.output
