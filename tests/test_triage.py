from __future__ import annotations

from atlas.providers.base import LLMResponse
from atlas.triage import build_triage_prompt, triage


class _FakeClient:
    def __init__(self, text: str = "## Verdict — RED") -> None:
        self.text = text
        self.calls: list[tuple[list[dict], list]] = []

    def chat(self, messages: list[dict], tools: list) -> LLMResponse:
        self.calls.append((messages, tools))
        return LLMResponse(text=self.text, tool_calls=[])


def test_prompt_includes_gates_and_verdicts() -> None:
    messages = build_triage_prompt("IDOR on /api/users/1")
    joined = "\n".join(m["content"] for m in messages)
    assert "GREEN" in joined and "YELLOW" in joined and "RED" in joined
    assert "Never claim a test ran" in joined
    assert "Do NOT submit" in joined
    assert "IDOR on /api/users/1" in joined


def test_prompt_includes_target_when_given() -> None:
    messages = build_triage_prompt("finding", target="staging.example.com")
    assert messages[1]["content"].startswith("Target: staging.example.com")


def test_triage_uses_no_tools() -> None:
    client = _FakeClient("## Verdict — GREEN")
    output = triage(client, "report")
    assert output == "## Verdict — GREEN"
    assert client.calls[0][1] == []
