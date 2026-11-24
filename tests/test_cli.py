from __future__ import annotations

import io

from rich.console import Console

from atlas import cli


def test_confirm_declines_without_a_tty(monkeypatch) -> None:
    # A piped/non-interactive stdin must not hang or abort — it declines instead.
    monkeypatch.setattr("sys.stdin", io.StringIO("y\n"))
    assert cli._confirm("allow this?") is False


def _capture(monkeypatch) -> io.StringIO:
    buf = io.StringIO()
    monkeypatch.setattr(cli, "console", Console(file=buf, width=200, force_terminal=False))
    return buf


def test_tools_hides_unavailable_by_default(monkeypatch) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    buf = _capture(monkeypatch)
    cli.tools(include_all=False)
    out = buf.getvalue()
    assert "imessage_chats" not in out
    assert "screen_capture" in out


def test_tools_all_lists_hidden_with_reason(monkeypatch) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    buf = _capture(monkeypatch)
    cli.tools(include_all=True)
    out = buf.getvalue()
    assert "imessage_chats" in out
    assert "unavailable" in out
    assert "macOS" in out


def test_secrets_list_shows_names_only(monkeypatch, _fake_keyring) -> None:
    _fake_keyring.set_password("atlas", "OPENAI_API_KEY", "sk-secret-value")
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    buf = _capture(monkeypatch)
    cli.secrets_list()
    out = buf.getvalue()
    assert "OPENAI_API_KEY" in out
    assert "keyring" in out
    assert "sk-secret-value" not in out


def test_secrets_set_stores(monkeypatch) -> None:
    monkeypatch.setattr("builtins.input", lambda *_a, **_k: "v")
    cli.secrets_set("SOME_KEY", "provided")
    import atlas.secrets as secrets

    assert secrets.get_secret("SOME_KEY") == "provided"
