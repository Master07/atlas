from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


class SystemPromptChanged(Exception):
    """An employee's signed system text would not go out unchanged (E7); `sent_before`: a request of the
    same call already went to the provider (a retry was being built), so the call isn't free to undo."""

    def __init__(self, sent_before: bool = False) -> None:
        super().__init__("The signed role pack's system text would change on the way out; nothing more was sent")
        self.sent_before = sent_before


def require_system_prompt(required: str | None, system_texts: list[str]) -> None:
    """Refuse to send when an employee's signed system text didn't survive the secret filter unchanged."""
    if required is not None and system_texts != [required]:
        raise SystemPromptChanged()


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


@dataclass(frozen=True)
class Usage:
    """Token counts the provider reported for one call.

    ``input_tokens`` excludes cached input. ``reasoning_tokens`` is the hidden
    thinking part of ``output_tokens`` (already included in it, and billed as output).
    """
    input_tokens: int
    cached_input_tokens: int
    output_tokens: int
    reasoning_tokens: int = 0
    cache_write_tokens: int = 0


def _count(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def openai_usage(data: Any) -> Usage | None:
    """``usage`` from an OpenAI-style response, or None when absent or malformed."""
    raw = data.get("usage") if isinstance(data, dict) else None
    if not isinstance(raw, dict):
        return None
    prompt, completion = _count(raw.get("prompt_tokens")), _count(raw.get("completion_tokens"))
    if prompt is None or completion is None:
        return None
    details = raw.get("prompt_tokens_details")
    cached = 0
    if isinstance(details, dict) and details.get("cached_tokens") is not None:
        parsed_cached = _count(details.get("cached_tokens"))
        if parsed_cached is None:
            return None
        cached = min(parsed_cached, prompt)
    out_details = raw.get("completion_tokens_details")
    reasoning = 0
    if isinstance(out_details, dict) and out_details.get("reasoning_tokens") is not None:
        parsed_reasoning = _count(out_details.get("reasoning_tokens"))
        if parsed_reasoning is None:
            return None
        reasoning = min(parsed_reasoning, completion)
    return Usage(prompt - cached, cached, completion, reasoning)


def anthropic_usage(data: Any) -> Usage | None:
    """``usage`` from an Anthropic response. Cache writes are reported separately without double-counting."""
    raw = data.get("usage") if isinstance(data, dict) else None
    if not isinstance(raw, dict):
        return None
    fresh, output = _count(raw.get("input_tokens")), _count(raw.get("output_tokens"))
    if fresh is None or output is None:
        return None
    written = 0
    if raw.get("cache_creation_input_tokens") is not None:
        parsed_written = _count(raw.get("cache_creation_input_tokens"))
        if parsed_written is None:
            return None
        written = parsed_written
    read = 0
    if raw.get("cache_read_input_tokens") is not None:
        parsed_read = _count(raw.get("cache_read_input_tokens"))
        if parsed_read is None:
            return None
        read = parsed_read
    return Usage(fresh, read, output, cache_write_tokens=written)


@dataclass
class LLMResponse:
    text: str | None
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw: Any = None
    usage: Usage | None = None


class LLMClient(Protocol):
    def chat(
        self,
        messages: list[dict],
        tools: list[ToolSpec],
        *,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        """Send a normalized conversation and return a normalized response.

        Normalized message shapes:
          {"role": "system"|"user"|"assistant", "content": str}
          {"role": "assistant", "content": str, "tool_calls": [ToolCall, ...]}
          {"role": "tool", "tool_call_id": str, "name": str, "content": str}
        """
        ...
