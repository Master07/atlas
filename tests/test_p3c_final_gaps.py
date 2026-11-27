"""The last five gaps from the fourth review (lead-agent fixes).

1. A TTY approval prompt must not print a registered secret.
2. Rich markup or Markdown that splits a secret must not let Rich rejoin it on screen.
3. A crash inside a Telegram handler must not log the raw exception text.
4. Typer's own usage errors must not echo a registered secret.
5. A newline after a key must not swallow the next ordinary word.
"""
from __future__ import annotations

import asyncio
import io
import logging

import pytest
from rich.markdown import Markdown
from typer.testing import CliRunner

from atlas import cli
from atlas.providers.errors import register_secret, reset_known_secrets, sanitize

SECRET = "sk-" + "d" * 48


@pytest.fixture(autouse=True)
def registered():
    reset_known_secrets()
    register_secret(SECRET)
    yield
    reset_known_secrets()


def _no_window(text: str) -> None:
    for i in range(len(SECRET) - 7):
        assert SECRET[i:i + 8] not in text, "an 8-character window of the secret leaked"


def test_tty_confirm_redacts_the_question(monkeypatch):
    seen = []
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.typer, "confirm", lambda question, **kw: seen.append(question) or False)
    assert cli._confirm(f"Run shell_run with {SECRET}?") is False
    assert seen and "shell_run" in seen[0]
    _no_window(seen[0])


@pytest.mark.parametrize("value", [
    SECRET[:10] + "[bold]" + SECRET[10:] + "[/bold]",
    Markdown(SECRET[:10] + "**" + SECRET[10:] + "**"),
    Markdown("`" + SECRET[:20] + "`" + SECRET[20:]),
])
def test_rich_cannot_rejoin_a_split_secret(value):
    out = io.StringIO()
    cli.SecretSafeConsole(file=out, width=200).print(value)
    _no_window(out.getvalue())


def test_plain_styled_output_is_unchanged():
    out = io.StringIO()
    console = cli.SecretSafeConsole(file=out, width=200, color_system=None)
    console.print("[bold]model[/bold] : gpt-5-mini")
    console.print("bad [/red]", markup=False)
    assert out.getvalue() == "model : gpt-5-mini\nbad [/red]\n"


def test_log_records_are_redacted_including_tracebacks():
    cli.install_log_redaction()
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    logger = logging.getLogger("atlas.test.redaction")
    logger.addHandler(handler)
    try:
        logger.error("request to %s failed", "https://api.telegram.org/bot" + SECRET + "/getUpdates")
        try:
            raise RuntimeError(SECRET)
        except RuntimeError:
            logger.exception("handler crashed")
    finally:
        logger.removeHandler(handler)
    text = stream.getvalue()
    assert "handler crashed" in text and "RuntimeError" in text
    _no_window(text)


def test_telegram_registers_a_categorical_error_handler():
    from atlas.interfaces import telegram

    sent = []

    class Message:
        async def reply_text(self, text, **kw):
            sent.append(text)

    class Update:
        effective_message = Message()

    class Context:
        error = RuntimeError(SECRET)

    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    logging.getLogger().addHandler(handler)
    try:
        asyncio.run(telegram.on_error(Update(), Context()))
    finally:
        logging.getLogger().removeHandler(handler)
    assert sent and "Something failed" in sent[0]
    _no_window(" ".join(sent) + stream.getvalue())


def test_typer_usage_error_does_not_echo_a_secret():
    result = CliRunner().invoke(cli.app, ["skills", "rollback", "demo", SECRET], color=False)
    assert result.exit_code != 0
    assert "valid" in result.output.lower() or "invalid" in result.output.lower()
    _no_window(result.output)


@pytest.mark.parametrize("prose", ["The request failed.", "Please retry tomorrow.", "Use the backup.",
                                   "the request failed."])
def test_newline_after_key_keeps_the_next_word(prose):
    out = sanitize("sk-" + "a" * 16 + "\n" + prose)
    assert "[redacted]" in out
    assert out.endswith(prose)


@pytest.mark.parametrize("text, chunks", [
    ("sk-abc\ndef\nghi\njkl\nmno\npqr\nstu\nvwx\nyz012345", ["def", "ghi", "yz012345"]),
    ("sk-abcdefgh\n12345678\nijklmnop\n90123456", ["12345678", "ijklmnop", "90123456"]),
    ("Invalid credential api_key=abcd1234\nefgh5678\nijkl9012 for this project", ["efgh5678", "ijkl9012"]),
    ("Invalid credential sk-abcdefgh\n12345678\nijklmnop\n90123456 for this project",
     ["12345678", "ijklmnop", "90123456"]),
])
def test_newline_wrapped_keys_are_still_redacted(text, chunks):
    out = sanitize(text)
    for chunk in chunks:
        assert chunk not in out


def test_log_redaction_keeps_args_for_clean_records():
    cli.install_log_redaction()
    record = logging.getLogger("atlas.test.args").makeRecord(
        "atlas.test.args", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:1", "GET", "/api/health", "1.1", 200), None)
    assert record.args == ("127.0.0.1:1", "GET", "/api/health", "1.1", 200)


# --- Fifth review: layout, wrapped registered keys, logging robustness ------------------

def test_narrow_panel_cannot_rejoin_a_split_secret():
    from rich.panel import Panel
    out = io.StringIO()
    cli.SecretSafeConsole(file=out, width=200).print(
        Panel(SECRET[:10] + "[bold]" + SECRET[10:] + "[/bold]", width=20))
    _no_window(out.getvalue().replace("\n", "").replace("│", "").replace(" ", ""))


def test_masked_output_keeps_the_layout():
    from rich.panel import Panel
    plain, masked = io.StringIO(), io.StringIO()
    Console = cli.Console
    Console(file=plain, width=80, color_system=None).print(Panel("x" * 51))
    cli.SecretSafeConsole(file=masked, width=80, color_system=None).print(Panel(SECRET))
    assert masked.getvalue().count("\n") == plain.getvalue().count("\n")
    _no_window(masked.getvalue())


def test_typer_error_with_a_long_argument_does_not_echo_a_secret():
    result = CliRunner().invoke(cli.app, ["skills", "rollback", "demo", "x" * 3960 + SECRET], color=False)
    assert result.exit_code == 2
    _no_window(result.output.replace("\n", "").replace("│", "").replace(" ", ""))


def test_console_log_is_guarded():
    out = io.StringIO()
    cli.SecretSafeConsole(file=out, width=200).log(SECRET)
    _no_window(out.getvalue())


def test_registered_key_wrapped_with_an_alphabetic_tail():
    key = "sk-" + "a" * 16 + "b" * 16
    register_secret(key)
    out = sanitize(key[:19] + "\n" + key[19:] + " for this project")
    assert "bbbbbbbb" not in out
    assert out.endswith("for this project")
    from atlas.providers.errors import redact_secrets
    assert "bbbbbbbb" not in redact_secrets(key[:19] + "\n" + key[19:])


def test_unregistered_long_alphabetic_tail_is_redacted():
    out = sanitize("sk-" + "a" * 16 + "\n" + "b" * 16 + " for this project")
    assert "bbbbbbbb" not in out and out.endswith("for this project")


def test_failed_log_message_still_redacts_the_traceback():
    cli.install_log_redaction()

    class Bad:
        def __str__(self):
            raise ValueError("bad message")

    out = io.StringIO()
    logger = logging.getLogger("atlas.test.badmsg")
    logger.handlers = [logging.StreamHandler(out)]
    logger.propagate = False
    try:
        raise RuntimeError(SECRET)
    except RuntimeError:
        logger.error(Bad(), exc_info=True)
    _no_window(out.getvalue())


def test_redacted_record_keeps_its_args_shape():
    cli.install_log_redaction()
    from uvicorn.logging import AccessFormatter
    record = logging.getLogger("atlas.test.access").makeRecord(
        "atlas.test.access", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d',
        ("client", "GET", "/?token=" + SECRET, "1.1", 200), None)
    text = AccessFormatter("%(message)s", use_colors=False).format(record)
    assert "GET" in text and "200" in text
    _no_window(text)


# --- Sixth review: hyperlinks, Rich's output machinery, log metadata -------------------

def test_hyperlink_destination_is_masked():
    out = io.StringIO()
    # legacy_windows=False: Rich drops hyperlinks on a legacy Windows console, which it assumes on win32.
    console = cli.SecretSafeConsole(file=out, force_terminal=True, color_system="standard", legacy_windows=False)
    console.print(Markdown("[click](https://example.invalid/?token=sk-" + "&#100;" * 48 + ")"))
    _no_window(out.getvalue())
    assert "click" in out.getvalue() and "\x1b]8;" in out.getvalue()


def test_capture_and_recording_still_work():
    out = io.StringIO()
    console = cli.SecretSafeConsole(file=out, record=True, width=80)
    with console.capture() as captured:
        console.print("hello")
    assert captured.get() == "hello\n"
    assert out.getvalue() == ""
    console.print("world " + SECRET)
    assert "world" in console.export_text()
    _no_window(console.export_text() + out.getvalue())


def test_capture_keeps_earlier_output_in_the_same_capture():
    console = cli.SecretSafeConsole(file=io.StringIO(), width=80)
    with console.capture() as captured:
        console.print("first")
        console.print("second " + SECRET)
    text = captured.get()
    assert text.startswith("first\nsecond ")
    _no_window(text)


def test_broken_pipe_is_handled_like_rich():
    class ClosedPipe:
        def write(self, text):
            if text:
                raise BrokenPipeError("closed pipe")

        def flush(self):
            pass

    with pytest.raises(SystemExit):  # Rich's on_broken_pipe() exits quietly
        cli.SecretSafeConsole(file=ClosedPipe()).print("hello")


def test_log_keeps_timestamp_and_caller():
    import datetime
    out = io.StringIO()
    console = cli.SecretSafeConsole(file=out, width=120,
                                    get_datetime=lambda: datetime.datetime(2026, 1, 2, 3, 4, 5))
    console.log("hello")
    text = out.getvalue()
    assert "[03:04:05]" in text
    assert "test_p3c_final_gaps.py" in text


# --- Seventh review: buffer-level masking, web JSON boundary ----------------------------

def test_markdown_wrapped_unregistered_key_is_masked():
    reset_known_secrets()
    key = "sk-" + "d" * 48
    out = io.StringIO()
    cli.SecretSafeConsole(file=out, width=12, color_system=None).print(Markdown(key[:11] + "**" + key[11:] + "**"))
    flat = "".join(out.getvalue().split())
    assert "dddddddd" not in flat


def test_registered_value_with_spaces_wrapped_by_markdown():
    value = "abcd efgh ijkl mnop qrst uvwx"
    register_secret(value)
    out = io.StringIO()
    cli.SecretSafeConsole(file=out, width=10, color_system=None).print(Markdown("abcd **efgh ijkl mnop qrst uvwx**"))
    for word in value.split():
        assert word not in out.getvalue()


def test_ascii_stream_gets_ascii_borders_like_rich():
    from rich.console import Console
    from rich.panel import Panel

    class ASCII(io.StringIO):
        @property
        def encoding(self):
            return "ascii"

        def write(self, text):
            text.encode("ascii")
            return super().write(text)

    a, b = ASCII(), ASCII()
    Console(file=a, width=20).print(Panel("hello"))
    cli.SecretSafeConsole(file=b, width=20).print(Panel("hello"))
    assert a.getvalue() == b.getvalue()


@pytest.mark.parametrize("kwargs", [dict(style="red"), dict(no_color=True), dict()])
def test_console_settings_match_plain_rich(kwargs):
    from rich.console import Console
    from rich.panel import Panel
    a, b = io.StringIO(), io.StringIO()
    opts = dict(width=40, force_terminal=True, color_system="standard", **kwargs)
    Console(file=a, **opts).print("[bold]x[/bold] y", Panel("z"))
    cli.SecretSafeConsole(file=b, **opts).print("[bold]x[/bold] y", Panel("z"))
    assert a.getvalue() == b.getvalue()


def test_recording_exports_are_clean_and_masked():
    console = cli.SecretSafeConsole(file=io.StringIO(), record=True, force_terminal=True, color_system="standard")
    console.print("[red]hello[/red] " + SECRET)
    text = console.export_text(clear=False)
    html = console.export_html(clear=False)
    assert "\x1b" not in text and "\x1b" not in html and "hello" in text
    _no_window(text + html)


def test_repeated_log_timestamps_are_suppressed_like_rich():
    import datetime
    from rich.console import Console
    fixed = lambda: datetime.datetime(2026, 1, 2, 3, 4, 5)  # noqa: E731
    a, b = io.StringIO(), io.StringIO()
    plain, safe = Console(file=a, width=100, get_datetime=fixed), cli.SecretSafeConsole(file=b, width=100, get_datetime=fixed)
    for _ in range(2):
        plain.log("x", _stack_offset=1)
        safe.log("x", _stack_offset=1)
    assert a.getvalue().count("[03:04:05]") == b.getvalue().count("[03:04:05]") == 1


def test_web_json_responses_are_redacted(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from atlas.approvals import ApprovalBroker
    from atlas.config import JobConfig, Settings
    from atlas.interfaces.web import build_app

    monkeypatch.setenv("ATLAS_WEB_TOKEN", "local-test-token-0123456789")
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state",
                        jobs=[JobConfig(name="daily", cron="0 8 * * *", instruction="Use " + SECRET)])
    (tmp_path / "ws").mkdir()
    app = build_app(settings, runner=None, broker=ApprovalBroker())
    client = TestClient(app, base_url="http://127.0.0.1:8765",
                        headers={"Authorization": "Bearer " + app.state.auth.token})
    for path in ("/api/jobs", "/api/health", "/api/skills/" + SECRET):
        response = client.get(path)
        assert response.status_code in (200, 404), (path, response.status_code)
        assert response.headers["content-type"].startswith("application/json")
        _no_window(response.text)
    assert "daily" in client.get("/api/jobs").text


def test_web_redaction_never_masks_json_keys():
    # Values shorter than 8 characters are never registered, so a schema key such as
    # "secrets" can't collide with one; a registered value is masked only where it appears.
    from atlas.providers.errors import redact_values
    register_secret("secret")  # too short: refused
    register_secret("Zq9pLm3Nx7Rt")
    assert redact_values({"secrets": {"OPENAI_API_KEY": "env"}, "note": "a secret Zq9pLm3Nx7Rt here"}) == {
        "secrets": {"OPENAI_API_KEY": "env"}, "note": "a secret ************ here"}


# --- Eighth review: ASCII borders, encoded keys, fewer false positives ---------------

class _AsciiStream(io.StringIO):
    @property
    def encoding(self):
        return "ascii"


@pytest.mark.parametrize("registered_key", [True, False])
def test_ascii_panel_cannot_split_a_key(registered_key):
    from rich.panel import Panel
    reset_known_secrets()
    if registered_key:
        register_secret(SECRET)
    out = _AsciiStream()
    cli.SecretSafeConsole(file=out, width=12, color_system=None).print(Panel(SECRET))
    assert "+--" in out.getvalue()  # still ASCII borders
    flat = "".join(out.getvalue().split()).replace("|", "")
    assert "dddddddd" not in flat


def test_ascii_table_cell_cannot_split_a_key():
    from rich.table import Table
    table = Table()
    table.add_column("a")
    table.add_column("b")
    table.add_row(SECRET, "x")
    out = _AsciiStream()
    cli.SecretSafeConsole(file=out, width=20, color_system=None).print(table)
    assert "dddddddd" not in "".join(out.getvalue().split()).replace("|", "")


def test_percent_encoded_registered_key_is_masked_on_the_console():
    encoded = SECRET.replace("dddd", "%64ddd")
    out = io.StringIO()
    cli.SecretSafeConsole(file=out, width=200).print(encoded, markup=False, highlight=False)
    assert encoded not in out.getvalue()
    import urllib.parse
    _no_window(urllib.parse.unquote(out.getvalue()))


def test_fragment_rule_leaves_ordinary_words():
    register_secret("token-instructions-abc123")
    out = io.StringIO()
    cli.SecretSafeConsole(file=out, width=200).print("Follow instructions carefully.")
    assert out.getvalue() == "Follow instructions carefully.\n"


def test_console_keeps_the_sentence_after_a_wrapped_key():
    reset_known_secrets()
    out = io.StringIO()
    cli.SecretSafeConsole(file=out, width=200).print("sk-" + "a" * 16 + "\nThe request failed.")
    assert "The request failed." in out.getvalue() and "aaaaaaaa" not in out.getvalue()


def test_truncated_title_still_masked_by_the_fragment_rule():
    from rich.panel import Panel
    out = io.StringIO()
    cli.SecretSafeConsole(file=out, width=80).print(Panel("x", title=SECRET, width=20))
    assert "dddddddd" not in out.getvalue()
