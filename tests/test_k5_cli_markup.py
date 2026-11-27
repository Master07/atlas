"""K5: provider text is never rendered as Rich markup on the CLI.

A 400 whose message is ``bad [/red]`` used to crash `atlas run`/`atlas chat`
with a ``rich.errors.MarkupError`` (an unmatched closing tag). Printing with
``markup=False`` (and a style) fixes it without losing the "errors are red"
behavior.
"""
from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from atlas import cli
from atlas.providers.errors import ModelError

EXACT_REPRO_MESSAGE = "bad [/red]"


class _FailingClient:
    def __init__(self, exc: Exception) -> None:
        self.exc = exc

    def chat(self, messages, tools):
        raise self.exc


def _config(tmp_path: Path) -> Path:
    config = tmp_path / "atlas.toml"
    config.write_text(
        f'workspace = "{(tmp_path / "ws").as_posix()}"\n'
        f'state_dir = "{(tmp_path / "st").as_posix()}"\n',
        encoding="utf-8",
    )
    return config


def test_cli_run_does_not_crash_on_markup_like_provider_text(tmp_path: Path, monkeypatch) -> None:
    exc = ModelError("invalid_request", EXACT_REPRO_MESSAGE)
    monkeypatch.setenv("ATLAS_CONFIG", str(_config(tmp_path)))
    monkeypatch.setattr(cli, "build_client", lambda *a, **k: _FailingClient(exc))
    result = CliRunner().invoke(cli.app, ["run", "hi"], env={"COLUMNS": "400"})
    # A plain typer.Exit(1) (SystemExit), never a MarkupError or anything else.
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert result.exit_code == 1
    assert "Traceback" not in result.output
    assert "MarkupError" not in result.output
    assert EXACT_REPRO_MESSAGE in " ".join(result.output.split())


def test_cli_chat_does_not_crash_on_markup_like_provider_text(tmp_path: Path, monkeypatch) -> None:
    exc = ModelError("invalid_request", EXACT_REPRO_MESSAGE)
    monkeypatch.setenv("ATLAS_CONFIG", str(_config(tmp_path)))
    monkeypatch.setattr(cli, "build_client", lambda *a, **k: _FailingClient(exc))
    result = CliRunner().invoke(cli.app, ["chat"], input="hi\nexit\n", env={"COLUMNS": "400"})
    assert result.exception is None
    assert result.exit_code == 0
    assert "Traceback" not in result.output
    assert EXACT_REPRO_MESSAGE in " ".join(result.output.split())
