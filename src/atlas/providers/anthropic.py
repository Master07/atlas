from __future__ import annotations

import httpx

from .base import LLMResponse, ToolCall, ToolSpec
from .errors import ModelError, build_message, category_for_status, extract_message, sanitize


class AnthropicClient:
    """Client for the Anthropic Messages API (Claude)."""

    def __init__(
        self,
        model: str,
        api_key: str,
        base_url: str = "https://api.anthropic.com/v1",
        temperature: float = 0.2,
        max_tokens: int = 4096,
        timeout: float = 120.0,
        client: httpx.Client | None = None,
        key_hint: str | None = "ANTHROPIC_API_KEY",
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.temperature = temperature
        self.max_tokens = max_tokens
        self._client = client or httpx.Client(timeout=timeout)
        self._headers = {
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        }
        self._key_hint = key_hint

    def _convert(self, messages: list[dict]) -> tuple[list[str], list[dict]]:
        system_parts: list[str] = []
        out: list[dict] = []
        pending_results: list[dict] = []

        def flush_results() -> None:
            if pending_results:
                out.append({"role": "user", "content": list(pending_results)})
                pending_results.clear()

        for m in messages:
            role = m["role"]
            if role == "system":
                if m.get("content"):
                    system_parts.append(m["content"])
                continue
            if role == "tool":
                # Anthropic requires every tool_result for an assistant turn to sit
                # in ONE user message, so buffer and flush them together.
                pending_results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": m["tool_call_id"],
                        "content": m.get("content") or "",
                    }
                )
                continue

            flush_results()
            if role == "assistant":
                blocks: list[dict] = []
                if m.get("content"):
                    blocks.append({"type": "text", "text": m["content"]})
                for tc in m.get("tool_calls") or []:
                    blocks.append(
                        {"type": "tool_use", "id": tc.id, "name": tc.name, "input": tc.arguments}
                    )
                out.append({"role": "assistant", "content": blocks or [{"type": "text", "text": ""}]})
            else:
                out.append({"role": "user", "content": [{"type": "text", "text": m.get("content") or ""}]})

        flush_results()
        return system_parts, out

    def chat(self, messages: list[dict], tools: list[ToolSpec]) -> LLMResponse:
        system_parts, wire_messages = self._convert(messages)
        payload: dict = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "messages": wire_messages,
        }
        if system_parts:
            payload["system"] = "\n\n".join(system_parts)
        if tools:
            payload["tools"] = [
                {
                    "name": t.name,
                    "description": t.description,
                    "input_schema": t.parameters,
                }
                for t in tools
            ]

        try:
            resp = self._client.post(
                f"{self.base_url}/messages", json=payload, headers=self._headers
            )
        except httpx.TimeoutException as exc:
            raise ModelError(
                "unreachable", build_message("unreachable", "the request timed out")
            ) from exc
        except httpx.HTTPError as exc:
            raise ModelError(
                "unreachable", build_message("unreachable", sanitize(str(exc)))
            ) from exc

        if resp.status_code >= 400:
            category = category_for_status(resp.status_code)
            detail = extract_message(resp)
            raise ModelError(
                category,
                build_message(category, detail, key_hint=self._key_hint),
                detail=sanitize(detail),
            )

        data = resp.json()

        text = "".join(
            b.get("text", "") for b in data.get("content", []) if b.get("type") == "text"
        ) or None
        calls = [
            ToolCall(id=b["id"], name=b["name"], arguments=b.get("input") or {})
            for b in data.get("content", [])
            if b.get("type") == "tool_use"
        ]
        return LLMResponse(text=text, tool_calls=calls, raw=data)
