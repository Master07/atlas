"""The whole-range review's eight findings (lead agent; failing tests first).

1. Model context and storage: tool results, user text, memory notes and resumed history
   never carry a registered secret to the model or to disk; shell commands don't inherit
   Atlas's own secrets.
2. One layout-aware matcher for every output (ASCII-table splits); short JWT payloads.
3. Streamed shell output can't spell out a key across separate lines.
4. fieldtest output and exports go through the same protection.
5. Dictionary keys and numbers: dynamic keys are redacted, short values are never
   registered (so schema names survive), numeric secrets are masked.
6. JSON-escaped secrets in logs, audit.jsonl and approvals.log.
7. False positives: request ids, prose in quoted values, words on their own lines.
8. Unexpected errors carry an error id, and the log line holds the id and sanitized details.
"""
from __future__ import annotations

import io
import json
import logging
import os
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from atlas import cli
from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.providers.base import LLMResponse, ToolCall
from atlas.providers.errors import (
    register_secret, redact_payload, redact_secrets, redact_values, sanitize,
)
from atlas.tools.base import Tool

KEY = "sk-abc123DEF456ghi789JKL012mno345PQR678stu901"


@pytest.fixture(autouse=True)
def registered():
    register_secret(KEY)


def _no_window(text: str, secret: str = KEY) -> None:
    for i in range(len(secret) - 7):
        assert secret[i:i + 8] not in text, f"leaked window {secret[i:i + 8]!r}"


class _Scripted:
    """Asks for one tool, then answers; records exactly what the model was sent."""

    def __init__(self, tool="p3c_echo", args=None, reply="done"):
        self.sent: list[str] = []
        self.tool, self.args, self.reply = tool, args or {}, reply

    def chat(self, messages, tools):
        self.sent.append(json.dumps(messages, default=repr))
        if not any(m.get("role") == "tool" for m in messages):
            return LLMResponse(text=None, tool_calls=[ToolCall(id="c1", name=self.tool, arguments=self.args)])
        return LLMResponse(text=self.reply)


def _agent(tmp_path, client, tools, **kw):
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    settings.workspace.mkdir(parents=True, exist_ok=True)
    store = SessionStore(tmp_path / "s.db")
    return Agent(client, settings, store, tools, echo=lambda _s: None, confirm_fn=lambda _q: True, **kw), store


# --- 1. Model context and storage ------------------------------------------------------

def test_tool_result_reaches_the_model_and_storage_redacted(tmp_path):
    tool = Tool("p3c_echo", "Echo a value", {"type": "object", "properties": {}}, "safe",
                lambda: f"config line: token={KEY}")
    client = _Scripted()
    agent, store = _agent(tmp_path, client, [tool])
    agent.run("show it")
    assert len(client.sent) == 2
    _no_window(client.sent[1])
    _no_window(json.dumps(store.load(agent.session_id), default=repr))


def test_user_text_reaches_the_model_and_memory_redacted(tmp_path):
    client = _Scripted(reply="ok")
    client.chat = lambda messages, tools: (client.sent.append(json.dumps(messages, default=repr)), LLMResponse(text="ok"))[1]
    agent, store = _agent(tmp_path, client, [])
    agent.settings.memory_autolog = True
    agent.run(f"my key is {KEY}")
    _no_window(client.sent[0])
    _no_window(json.dumps(store.load(agent.session_id), default=repr))
    for note in (agent.settings.workspace / "memory").glob("*.md"):
        _no_window(note.read_text())


def test_resumed_raw_history_is_redacted_before_it_reaches_the_model(tmp_path):
    client = _Scripted()
    client.chat = lambda messages, tools: (client.sent.append(json.dumps(messages, default=repr)), LLMResponse(text="ok"))[1]
    agent, store = _agent(tmp_path, client, [])
    store.save("old", [{"role": "system", "content": "s"}, {"role": "user", "content": f"old {KEY}"},
                       {"role": "assistant", "content": "noted"}])
    agent.resume("old")
    agent.run("continue")
    _no_window(client.sent[-1])


def test_shell_commands_do_not_inherit_atlas_secrets(monkeypatch, tmp_path):
    from atlas.tools.shell import shell_run
    monkeypatch.setenv("OPENAI_API_KEY", "sk-proj-" + "q" * 40)
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "atlas-web-" + "w" * 30)
    monkeypatch.setenv("SOME_PATH_SETTING", "/opt/ordinary")
    monkeypatch.setenv("CARRIES_A_REGISTERED_KEY", KEY)
    from atlas.tools.shell import _child_env
    env = _child_env()  # what every platform's shell is started with
    assert env.get("SOME_PATH_SETTING") == "/opt/ordinary"
    assert not {"OPENAI_API_KEY", "ATLAS_WEB_TOKEN", "CARRIES_A_REGISTERED_KEY"} & set(env)
    from atlas.platform.base import effective_platform
    if effective_platform() == "win32" and os.name != "nt":
        return  # win32 emulation on a POSIX host has no Windows shell to run `env` in
    out = shell_run("env", cwd=str(tmp_path))
    assert "SOME_PATH_SETTING=/opt/ordinary" in out
    assert "OPENAI_API_KEY" not in out and "ATLAS_WEB_TOKEN" not in out
    assert "CARRIES_A_REGISTERED_KEY" not in out
    assert "q" * 16 not in out and "w" * 16 not in out


# --- 2. One matcher for every output -----------------------------------------------------

def test_ascii_table_split_is_masked_by_the_output_redactor():
    text = "| sk-abc123D |\n| EF456ghi789JKL012mno345PQR678stu901 |"
    _no_window(redact_secrets(text).replace("|", "").replace("\n", "").replace(" ", ""))


def test_event_bus_and_telegram_use_the_same_matcher():
    import asyncio
    from atlas.interfaces import telegram
    from atlas.interfaces.events import EventBus
    text = "| sk-abc123D |\n| EF456ghi789JKL012mno345PQR678stu901 |"
    bus = EventBus()
    seen = []
    bus.publish("message", {"text": text}, session_id="s")
    for event in list(bus.ring):
        seen.append(json.dumps(event))
    sent = []

    class Target:
        async def reply_text(self, value, **kw):
            sent.append(value)

    asyncio.run(telegram._send(Target(), text))
    flat = "".join(seen + sent).replace("|", "").replace("\\n", "").replace("\n", "").replace(" ", "")
    _no_window(flat)


def test_short_jwt_payload_is_recognised():
    jwt = "eyJhbGciOiJIUzI1NiJ9.e30.ZW8sP7m1Q2xS9vN4kT6rY3uW5aB0cD"
    assert "e30.ZW8s" not in redact_secrets(f"token {jwt} expired")
    assert "e30.ZW8s" not in sanitize(f"token {jwt} expired")


# --- 3. Streamed shell output -------------------------------------------------------------

def test_streamed_lines_cannot_spell_out_a_key():
    out = io.StringIO()
    console = cli.SecretSafeConsole(file=out, width=120)
    sink = cli.StreamRedactor(lambda line: console.print(line, markup=False, highlight=False))
    for i in range(0, len(KEY), 8):
        sink(KEY[i:i + 8])
    sink("ordinary line after")
    sink.flush()
    text = out.getvalue()
    assert "ordinary line after" in text
    _no_window(text.replace("\n", ""))


def test_streamed_ordinary_lines_are_not_held_back():
    shown = []
    sink = cli.StreamRedactor(shown.append)
    sink("line one")
    sink("line two")
    assert shown == ["line one", "line two"]


# --- 4. fieldtest ---------------------------------------------------------------------------

def test_fieldtest_list_does_not_echo_a_registered_secret():
    result = CliRunner().invoke(cli.app, ["fieldtest", "list", "--pack", KEY], color=False)
    _no_window(result.output)


def test_fieldtest_redact_text_removes_registered_secrets():
    from atlas.fieldtest.results import redact_text
    _no_window(redact_text(f"output with {KEY} inside"))


# --- 5. Keys and numbers ---------------------------------------------------------------------

def test_dynamic_dict_keys_are_redacted_but_schema_keys_survive():
    payload = {"by_label": {f"pack-{KEY}": 3}, "role": "assistant", "text": "hi"}
    assert redact_values(payload)["role"] == "assistant"
    _no_window(json.dumps(redact_values(payload)))
    _no_window(json.dumps(redact_payload(payload)))


def test_short_values_are_never_registered():
    register_secret("text")
    assert redact_payload({"role": "assistant", "text": "hello"}) == {"role": "assistant", "text": "hello"}


def test_numeric_secret_is_masked():
    register_secret("90817263")
    assert "90817263" not in json.dumps(redact_values({"pin": 90817263, "count": 3}))
    assert redact_values({"count": 3}) == {"count": 3}


# --- 6. JSON-escaped secrets in logs ----------------------------------------------------------

def test_json_escaped_secret_is_redacted_in_logs(tmp_path):
    secret = 'private-"quoted"-password'
    register_secret(secret)
    cli.install_log_redaction()
    stream = io.StringIO()
    logger = logging.getLogger("atlas.test.jsonlog")
    logger.handlers = [logging.StreamHandler(stream)]
    logger.propagate = False
    logger.setLevel(logging.INFO)
    logger.info(json.dumps({"password": secret}))
    assert secret not in json.loads(stream.getvalue().strip())["password"]


def test_audit_and_approvals_log_redact_before_serialising(tmp_path):
    from atlas import audit
    from atlas.approvals import ApprovalBroker, Confirmation
    secret = 'private-"quoted"-password'
    register_secret(secret)
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    settings.state_dir.mkdir(parents=True)
    audit.write(settings, {"ts": 1.0, "tool": "fs_write", "verdict": "allow", "reason": "ok"}, {secret: "v"})
    broker = ApprovalBroker(log_path=tmp_path / "approvals.log")
    broker._log("cli", Confirmation(tool="fs_write", question="q", args={secret: "v"}, reason="r"), "allow")
    for path in (settings.state_dir / "audit.jsonl", tmp_path / "approvals.log"):
        assert secret not in json.dumps([json.loads(line) for line in path.read_text().splitlines()])
        assert secret not in path.read_text().replace('\\"', '"')


# --- 7. False positives --------------------------------------------------------------------------

def test_request_ids_survive():
    assert "550e8400-e29b-41d4-a716-446655440000" in sanitize("request id 550e8400-e29b-41d4-a716-446655440000")
    assert "550e8400-e29b-41d4-a716-446655440000" in sanitize("x-request-id: 550e8400-e29b-41d4-a716-446655440000")


def test_prose_in_a_quoted_sensitive_value_survives():
    assert "missing field: model" in sanitize('api_key="missing field: model"')
    assert "abcd1234" not in sanitize('api_key="abcd1234efgh5678"')


def test_words_on_their_own_lines_after_a_key_survive():
    out = sanitize("sk-" + "a" * 16 + "\nPlease\nretry")
    assert "Please" in out and "retry" in out and "aaaaaaaa" not in out


# --- 8. Error ids ------------------------------------------------------------------------------------

def test_unexpected_error_has_an_id_that_matches_the_log(tmp_path):
    from atlas.agent import AgentRunner

    class Raising:
        def chat(self, messages, tools):
            raise RuntimeError(f"boom {KEY}")

    cli.install_log_redaction()
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    logging.getLogger().addHandler(handler)
    logging.getLogger().setLevel(logging.ERROR)
    try:
        agent, _ = _agent(tmp_path, Raising(), [])
        reply = AgentRunner(agent).run("hi")
    finally:
        logging.getLogger().removeHandler(handler)
    import re
    match = re.search(r"error id ([0-9a-f]{8})", reply)
    assert match, reply
    log = stream.getvalue()
    assert match.group(1) in log and "RuntimeError" in log and "boom" in log
    _no_window(reply + log)


# --- Final review: titles, other tools' tokens, error-log permissions, cache size --------

def test_session_title_never_stores_a_registered_secret(tmp_path):
    store = SessionStore(tmp_path / "s.db")
    sid = store.new()
    store.save(sid, [{"role": "system", "content": "s"}, {"role": "user", "content": f"use {KEY} please"}])
    titles = [row["title"] for row in store.list()]
    assert titles and "use " in titles[0]
    _no_window(" ".join(titles))


def test_shell_keeps_other_tools_tokens(monkeypatch, tmp_path):
    from atlas.tools.shell import _child_env
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "a1" * 18)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-proj-" + "q" * 40)
    env = _child_env()
    assert env.get("GITHUB_TOKEN") == "ghp_" + "a1" * 18
    assert "OPENAI_API_KEY" not in env


def test_error_log_is_private(tmp_path):
    from atlas.providers.errors import report_unexpected, set_error_log
    path = tmp_path / "state" / "errors.log"
    set_error_log(path)
    try:
        report_unexpected(RuntimeError("x"), "test")
    finally:
        set_error_log(None)
    assert path.exists()
    if sys.platform != "win32":  # POSIX mode bits; Windows uses ACLs
        assert (path.stat().st_mode & 0o077) == 0


def test_large_texts_are_not_cached():
    from atlas.providers import errors
    errors._redact_cached.cache_clear()
    redact_secrets("x" * 200_000)
    assert errors._redact_cached.cache_info().currsize == 0
    redact_secrets("short text")
    assert errors._redact_cached.cache_info().currsize == 1


def test_markdown_markers_inside_a_registered_secret_in_raw_text():
    # The web API returns the model's raw Markdown; the browser renders it.
    raw = f"Here: {KEY[:11]}**{KEY[11:]}** and `{KEY[:15]}`{KEY[15:]} and ~~{KEY[:20]}~~{KEY[20:]}"
    out = redact_secrets(raw)
    _no_window(out.replace("*", "").replace("`", "").replace("~", ""))
    assert out.startswith("Here: ")
    assert redact_secrets("a **bold** and `code` and ~~gone~~") == "a **bold** and `code` and ~~gone~~"


def test_every_atlas_secret_is_registered_at_startup(monkeypatch):
    # The CLI never loads the web token itself, but must still mask it.
    from atlas.secrets import register_known_secrets
    token = "atlas-web-QxW3rT9pLmNb7vXcZ2yKjHgF"
    monkeypatch.setenv("ATLAS_WEB_TOKEN", token)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "123456789:AAH" + "x" * 30)
    register_known_secrets(Settings())
    assert token not in redact_secrets(f"Here: {token[:11]}**{token[11:]}**")
    assert "x" * 16 not in redact_secrets("bot 123456789:AAH" + "x" * 30)


def test_fixed_width_wrapped_key_with_letter_only_tail():
    out = sanitize("Invalid credential sk-QxWrTpLm\nNbvXcZyK\nJhgFdsAq\nPoiUytRe for this project")
    for chunk in ("QxWrTpLm", "NbvXcZyK", "JhgFdsAq", "PoiUytRe"):
        assert chunk not in out
    assert out.endswith("for this project")
    out = sanitize("api_key=QxWrTpLm\nNbvXcZyK\nPoiUytRe for this project")
    assert "PoiUytRe" not in out and out.endswith("for this project")
    # Prose after a key is still kept when it doesn't match the chunk width.
    assert "Please retry" in sanitize("sk-QxWrTpLmNbvXcZyKJh\nPlease retry")
