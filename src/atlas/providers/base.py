from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class LLMResponse:
    text: str | None
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw: Any = None


class LLMClient(Protocol):
    def chat(self, messages: list[dict], tools: list[ToolSpec]) -> LLMResponse:
        """Send a normalized conversation and return a normalized response.

        Normalized message shapes:
          {"role": "system"|"user"|"assistant", "content": str}
          {"role": "assistant", "content": str, "tool_calls": [ToolCall, ...]}
          {"role": "tool", "tool_call_id": str, "name": str, "content": str}
        """
        ...
