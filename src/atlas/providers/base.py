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
    cached = _count(details.get("cached_tokens")) if isinstance(details, dict) else None
    cached = min(cached or 0, prompt)
    out_details = raw.get("completion_tokens_details")
    reasoning = _count(out_details.get("reasoning_tokens")) if isinstance(out_details, dict) else None
    return Usage(prompt - cached, cached, completion, min(reasoning or 0, completion))


def anthropic_usage(data: Any) -> Usage | None:
    """``usage`` from an Anthropic response. Cache writes count as (uncached) input."""
    raw = data.get("usage") if isinstance(data, dict) else None
    if not isinstance(raw, dict):
        return None
    fresh, output = _count(raw.get("input_tokens")), _count(raw.get("output_tokens"))
    if fresh is None or output is None:
        return None
    written = _count(raw.get("cache_creation_input_tokens")) or 0
    read = _count(raw.get("cache_read_input_tokens")) or 0
    # Cache writes are reported separately (priced at 1.25x input by default); not double-counted as input.
    return Usage(fresh, read, output, cache_write_tokens=written)


@dataclass
class LLMResponse:
    text: str | None
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw: Any = None
    usage: Usage | None = None


class LLMClient(Protocol):
    def chat(self, messages: list[dict], tools: list[ToolSpec]) -> LLMResponse:
        """Send a normalized conversation and return a normalized response.

        Normalized message shapes:
          {"role": "system"|"user"|"assistant", "content": str}
          {"role": "assistant", "content": str, "tool_calls": [ToolCall, ...]}
          {"role": "tool", "tool_call_id": str, "name": str, "content": str}
        """
        ...
