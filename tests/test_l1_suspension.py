"""L1 section 1: the suspension record."""
from __future__ import annotations

import json

import pytest

from atlas.config import Settings
from atlas.lifecycle import suspension as sus


@pytest.fixture
def settings(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    return Settings(workspace=ws, state_dir=tmp_path / "state")


def test_suspend_and_resume_with_reasons_and_history(settings):
    assert not sus.is_suspended(settings)
    s = sus.suspend(settings, "  going on holiday  ", by="cockpit")
    assert s.suspended and s.reason == "going on holiday" and s.by == "cockpit"
    assert sus.is_suspended(settings) and "going on holiday" in sus.message(settings)
    again = sus.suspend(settings, "second", by="telegram")
    assert again.reason == "going on holiday"  # the first reason stays
    r = sus.resume(settings, "back now", by="terminal")
    assert not r.suspended and [h["action"] for h in r.history] == ["suspend", "resume"]
    with pytest.raises(sus.SuspensionError, match="isn't suspended"):
        sus.resume(settings, "again", by="cockpit")


@pytest.mark.parametrize("by", ["telegram", "agent", "trigger", "voice", ""])
def test_only_a_person_at_this_computer_can_resume(settings, by):
    sus.suspend(settings, "stop", by="telegram")
    with pytest.raises(sus.SuspensionError, match="at this computer"):
        sus.resume(settings, "ok", by=by)
    assert sus.is_suspended(settings)


@pytest.mark.parametrize("reason", ["", "   ", None, "x" * 501])
def test_a_reason_is_required_both_ways(settings, reason):
    with pytest.raises(sus.SuspensionError):
        sus.suspend(settings, reason, by="cockpit")
    sus.suspend(settings, "stop", by="cockpit")
    with pytest.raises(sus.SuspensionError):
        sus.resume(settings, reason, by="cockpit")


def test_a_damaged_record_counts_as_suspended(settings):
    sus.path(settings).parent.mkdir(parents=True, exist_ok=True)
    sus.path(settings).write_text("{not json", encoding="utf-8")
    assert sus.is_suspended(settings) and "couldn't be read" in sus.message(settings)


def test_suspend_and_resume_are_in_the_audit_log(settings):
    sus.suspend(settings, "private reason text", by="trigger", trigger="budget")
    sus.resume(settings, "fine", by="cockpit")
    rows = [json.loads(l) for l in (settings.state_dir / "audit.jsonl").read_text().splitlines()]
    assert [r["verdict"] for r in rows] == ["suspended", "resumed"]
    assert rows[0]["reason"] == "policy: lifecycle suspended" and rows[0]["surface"] == "trigger"
    assert rows[0]["trigger"] == "budget" and rows[0]["lifecycle_reason"] == "private reason text"
    assert rows[1]["lifecycle_reason"] == "fine" and rows[1]["trigger"] is None


def test_listeners_hear_suspend_and_resume(settings):
    heard = []
    sus.on_change(lambda s: heard.append(s.suspended))
    try:
        sus.suspend(settings, "stop", by="cockpit")
        sus.resume(settings, "go", by="cockpit")
    finally:
        sus._listeners.clear()
    assert heard == [True, False]


def test_no_tool_can_write_the_record(settings):
    from atlas.safety.policy import decide
    from atlas.tools import get_tool

    target = str(sus.path(settings))
    assert decide(get_tool("fs_write"), {"path": target, "content": "{}"}, settings)[0] == "deny"
    assert decide(get_tool("fs_delete"), {"path": target}, settings)[0] == "deny"
