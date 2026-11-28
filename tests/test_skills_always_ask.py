"""F1: skill_propose/skill_forget must always ask, never auto-approve or session-grant."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.approvals import (
    ApprovalBroker,
    Confirmation,
    is_session_grantable,
)
from atlas.config import Settings
from atlas.interfaces.telegram import approval_keyboard
from atlas.safety.policy import decide
from atlas.tools import get_tool


def _settings(**kwargs) -> Settings:
    kwargs.setdefault("workspace", Path("/tmp/atlas-test-workspace"))
    return Settings(**kwargs)


@pytest.mark.parametrize("tool_name", ["skill_propose", "skill_forget"])
@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_decide_skill_tools_always_ask(tool_name: str, mode: str) -> None:
    settings = _settings()
    settings.policy.mode = mode
    decision, reason = decide(get_tool(tool_name), {"name": "demo"}, settings)
    assert decision == "ask", (tool_name, mode, reason)


@pytest.mark.parametrize("tool_name", ["skill_propose", "skill_forget"])
def test_decide_skill_tools_ignore_auto_approve(tool_name: str) -> None:
    settings = _settings()
    settings.policy.auto_approve = ["skill_propose", "skill_forget", "fs_write"]
    decision, reason = decide(get_tool(tool_name), {"name": "demo"}, settings)
    assert decision == "ask", (tool_name, reason)


@pytest.mark.parametrize("tool_name", ["skill_propose", "skill_forget"])
def test_decide_skill_tools_deny_in_readonly(tool_name: str) -> None:
    settings = _settings()
    settings.policy.mode = "readonly"
    decision, reason = decide(get_tool(tool_name), {"name": "demo"}, settings)
    assert decision == "deny", (tool_name, reason)
    assert "read-only" in reason


def test_decide_skill_use_is_unaffected() -> None:
    decision, _ = decide(get_tool("skill_use"), {"name": "demo"}, _settings())
    assert decision == "allow"


def test_skill_tools_are_not_session_grantable() -> None:
    assert is_session_grantable("skill_propose") is False
    assert is_session_grantable("skill_forget") is False
    assert is_session_grantable("fs_write") is True


def _wait_pending(broker: ApprovalBroker) -> list[dict]:
    for _ in range(300):
        pending = broker.list_pending()
        if pending:
            return pending
        time.sleep(0.01)
    return []


@pytest.mark.parametrize("tool_name", ["skill_propose", "skill_forget"])
def test_session_grant_is_refused_for_skill_tools(tool_name: str) -> None:
    broker = ApprovalBroker(timeout=5)
    conf = Confirmation(tool=tool_name, question="q", args={"name": "demo"}, reason="r")
    first: dict = {}
    thread = threading.Thread(
        target=lambda: first.update(ok=broker.decide("web", conf))
    )
    thread.start()
    pending = _wait_pending(broker)
    assert pending
    with pytest.raises(ValueError, match="every time"):
        broker.resolve(pending[0]["id"], "session")
    assert broker.list_pending() and not conf.approval_decision
    broker.resolve(pending[0]["id"], "allow")
    thread.join(timeout=5)
    assert first["ok"] is True  # the explicit one-time approval is honoured

    # ... but nothing is granted: the next identical call prompts again.
    second: dict = {}
    thread2 = threading.Thread(
        target=lambda: second.update(ok=broker.decide("web", conf))
    )
    thread2.start()
    pending2 = _wait_pending(broker)
    assert pending2
    broker.resolve(pending2[0]["id"], "deny")
    thread2.join(timeout=5)
    assert second["ok"] is False


@pytest.mark.parametrize("tool_name", ["skill_propose", "skill_forget"])
def test_telegram_keyboard_hides_session_button(tool_name: str) -> None:
    markup = approval_keyboard(tool_name)
    labels = [b.text for row in markup.inline_keyboard for b in row]
    assert labels == ["✅ Allow", "❌ Deny"]


def test_telegram_keyboard_keeps_session_button_for_normal_tools() -> None:
    markup = approval_keyboard("fs_write")
    labels = [b.text for row in markup.inline_keyboard for b in row]
    assert labels == ["✅ Allow", "♾ Allow session", "❌ Deny"]


def test_web_pending_marks_skill_tools_not_grantable() -> None:
    broker = ApprovalBroker(timeout=5)
    conf = Confirmation(
        tool="skill_propose", question="q", args={"name": "demo"}, reason="r"
    )
    result: dict = {}
    thread = threading.Thread(target=lambda: result.update(ok=broker.decide("web", conf)))
    thread.start()
    pending = _wait_pending(broker)
    assert pending
    assert pending[0]["tool"] == "skill_propose"
    assert pending[0]["grantable"] is False
    broker.resolve(pending[0]["id"], "deny")
    thread.join(timeout=5)


# UI grant visibility is exercised behaviorally in web/src/security.test.tsx.
