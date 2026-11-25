"""Approval previews reach every surface untruncated."""

from __future__ import annotations

from pathlib import Path

import atlas.tools  # noqa: F401  (registers tools)
from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.approvals import ApprovalBroker, Confirmation, format_confirmation
from atlas.config import Settings
from atlas.job_approvals import get as get_record
from atlas.job_approvals import request as queue_request
from atlas.providers.base import LLMResponse, ToolCall
from atlas.skills.model import build_skill
from atlas.skills.store import SkillStore
from atlas.tools import all_tools

BIG_BODY = "x" * 5000


class ScriptedClient:
    def __init__(self, script: list[LLMResponse]) -> None:
        self.script = script
        self.index = 0

    def chat(self, messages, tools):
        response = self.script[self.index]
        self.index += 1
        return response


def _settings(tmp_path: Path) -> Settings:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    return Settings(workspace=ws, state_dir=tmp_path / "st")


def _propose_args() -> dict:
    return {"name": "big", "description": "A big skill.", "body": BIG_BODY}


def test_cli_confirm_question_carries_full_preview(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    seen: list[str] = []
    client = ScriptedClient(
        [
            LLMResponse(
                text=None,
                tool_calls=[
                    ToolCall(id="1", name="skill_propose", arguments=_propose_args())
                ],
            ),
            LLMResponse(text="done", tool_calls=[]),
        ]
    )
    agent = Agent(
        client,
        settings,
        SessionStore(tmp_path / "s.db"),
        all_tools(),
        echo=lambda _s: None,
        confirm_fn=lambda q: seen.append(q) or True,
    )
    agent.run("teach me a big skill")
    assert len(seen) == 1
    assert BIG_BODY in seen[0]
    assert len(seen[0]) > 5000


def test_confirm_detail_receives_full_preview(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    seen: list[Confirmation] = []
    agent = Agent(
        ScriptedClient([LLMResponse(text="x", tool_calls=[])]),
        settings,
        SessionStore(tmp_path / "s.db"),
        all_tools(),
        echo=lambda _s: None,
        confirm_fn=lambda _q: True,
        confirm_detail_fn=lambda conf: seen.append(conf) or True,
    )
    agent.new_session()
    out = agent._execute("skill_propose", _propose_args())
    assert out == "saved big v1"
    assert len(seen) == 1
    assert BIG_BODY in seen[0].preview
    assert len(seen[0].preview) > 5000


def test_format_confirmation_keeps_preview_untruncated() -> None:
    text = format_confirmation(
        Confirmation(
            tool="skill_propose",
            question="Allow?",
            args={"body": BIG_BODY},
            reason="requires confirmation",
            preview="---\n" + BIG_BODY,
        )
    )
    assert BIG_BODY in text  # the preview, in full...
    assert (BIG_BODY[:300] + "…") in text  # ...while the arg stays truncated


def test_job_approval_record_keeps_preview_untruncated(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    preview = "---\n" + BIG_BODY
    approval_id = queue_request(
        settings, "skill_propose", {"name": "big"}, "requires confirmation", 60.0, preview
    )
    record = get_record(settings, approval_id)
    assert record is not None
    assert record["preview"] == preview
    assert len(record["preview"]) > 5000


def test_broker_pending_list_exposes_preview() -> None:
    broker = ApprovalBroker(timeout=0.01)
    confirmation = Confirmation(
        tool="skill_propose", question="q", args={}, preview="full-preview-text"
    )
    assert broker.decide("web", confirmation) is False  # nobody resolves: timeout
    # Resolve path instead: pending entries carry the preview while they wait.
    import threading
    import time

    broker2 = ApprovalBroker(timeout=5.0)
    decided: list = []

    def waiter() -> None:
        decided.append(broker2.decide("web", confirmation))

    thread = threading.Thread(target=waiter, daemon=True)
    thread.start()
    pending = []
    for _ in range(200):
        pending = broker2.list_pending()
        if pending:
            break
        time.sleep(0.01)
    assert pending and pending[0]["preview"] == "full-preview-text"
    assert broker2.resolve(pending[0]["id"], "deny")
    thread.join(timeout=10)
    assert decided == [False]


def test_update_preview_is_a_unified_diff(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    SkillStore(settings).save(build_skill("big", "A big skill.", "line one"))
    seen: list[Confirmation] = []
    agent = Agent(
        ScriptedClient([LLMResponse(text="x", tool_calls=[])]),
        settings,
        SessionStore(tmp_path / "s.db"),
        all_tools(),
        echo=lambda _s: None,
        confirm_fn=lambda _q: True,
        confirm_detail_fn=lambda conf: seen.append(conf) or True,
    )
    agent.new_session()
    out = agent._execute(
        "skill_propose",
        {"name": "big", "description": "A big skill.", "body": "line two"},
    )
    assert out == "saved big v2"
    preview = seen[0].preview
    assert "--- big (current)" in preview
    assert "+++ big v2" in preview
    assert "-line one" in preview
    assert "+line two" in preview
