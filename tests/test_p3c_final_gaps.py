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
    console = cli.SecretSafeConsole(file=out, force_terminal=True, color_system="standard")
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
