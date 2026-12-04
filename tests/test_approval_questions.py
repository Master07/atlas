"""Section 3 (rules 6 and 14): every tool that can ask has a plain question."""
from __future__ import annotations

import json

import pytest

from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.providers.errors import redact_payload, redact_secrets
from atlas.tools import all_tools


def _string_args(tool) -> dict:
    props = (tool.parameters or {}).get("properties") or {}
    args = {}
    for key, spec in props.items():
        if isinstance(spec, dict) and spec.get("type") == "string":
            args[key] = "sample"
    return args


def test_every_tool_that_can_ask_has_a_plain_question():
    from atlas.approval_questions import question_for

    confirm = [t for t in all_tools(available_only=False) if t.risk == "confirm"]
    assert confirm, "the registry walk saw no tool that can ask"
    for tool in confirm:
        question = question_for(tool.name, _string_args(tool))
        assert tool.name not in question, tool.name
        assert "(" not in question, question
        assert "requires confirmation" not in question.lower(), question
        assert "_" not in question, question


def test_a_value_with_underscore_quotes_and_newline_survives():
    from atlas.approval_questions import question_for, verbatim_values

    value = 'my_file.txt\n"quoted"'
    args = {"path": value, "app": "Notes"}
    question = question_for("screen_capture", args)
    assert value in question
    shown = dict(verbatim_values(args))
    assert shown["path"] == value
    assert shown["app"] == "Notes"
    assert len(shown) == len(args)


def test_a_secret_shaped_value_stays_masked():
    from atlas.approval_questions import question_for

    secret = "sk-" + ("a" * 24)
    args = {"path": secret}
    question = redact_secrets(question_for("screen_capture", args))
    payload = redact_payload({"question": question, "args": args})
    blob = json.dumps(payload)
    assert secret not in blob
    assert secret not in question


def test_the_loop_asks_in_plain_english_and_keeps_the_value(tmp_path):
    from atlas.tools import get_tool

    seen = []
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    agent = Agent(
        object(), settings, SessionStore(tmp_path / "s.db"), all_tools(),
        echo=lambda _s: None, confirm_fn=lambda _q: False,
        confirm_detail_fn=lambda c: seen.append(c) or False,
    )
    agent.new_session()
    value = 'echo my_file.txt\n"quoted"'
    assert get_tool("shell_run") is not None
    agent._execute("shell_run", {"command": value})
    assert len(seen) == 1
    card = seen[0]
    assert "shell_run" not in card.question
    assert "(" not in card.question
    assert "requires confirmation" not in card.question.lower()
    assert value in card.question
    assert card.args["command"] == value
