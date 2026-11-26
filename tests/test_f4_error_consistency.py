"""F4: `atlas run "hi"` and the cockpit show the identical plain error.

Both paths ultimately surface the same `ModelError.message` — this pins that
down for a real failure, end to end on the CLI side (through `atlas run`,
not just the agent loop directly).
"""
from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from atlas import cli
from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.providers.errors import ModelError


class _FailingClient:
    def __init__(self, exc: Exception) -> None:
        self.exc = exc

    def chat(self, messages, tools):
        raise self.exc


def test_cli_run_and_the_cockpit_show_the_same_plain_error(tmp_path: Path, monkeypatch) -> None:
    exc = ModelError(
        "auth",
        "The model provider rejected the request: the API key is missing or invalid. "
        "Check your API key with `atlas secrets set OPENAI_API_KEY`.",
    )

    # The CLI path: `atlas run "hi"`.
    config = tmp_path / "atlas.toml"
    config.write_text(
        f'workspace = "{(tmp_path / "ws").as_posix()}"\n'
        f'state_dir = "{(tmp_path / "st").as_posix()}"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("ATLAS_CONFIG", str(config))
    monkeypatch.setattr(cli, "build_client", lambda *a, **k: _FailingClient(exc))
    result = CliRunner().invoke(cli.app, ["run", "hi"], env={"COLUMNS": "400"})
    assert result.exit_code == 1
    assert "Traceback" not in result.output
    unwrapped = " ".join(result.output.split())  # undo rich's line wrapping
    assert exc.message in unwrapped

    # The cockpit path: the same exception through the agent loop's SSE `error` event.
    settings = Settings(workspace=tmp_path / "ws2", state_dir=tmp_path / "st2")
    store = SessionStore(tmp_path / "s.db")
    events: list[dict] = []
    agent = Agent(
        _FailingClient(exc), settings, store, [],
        echo=lambda _s: None, confirm_fn=lambda _q: True,
        on_event=lambda kind, data: events.append(data) if kind == "error" else None,
    )
    try:
        agent.run("hi")
    except ModelError:
        pass

    assert events and events[0]["error"] == exc.message
    assert exc.message in unwrapped  # the same text the CLI printed above
