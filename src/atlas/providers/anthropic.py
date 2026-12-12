from __future__ import annotations

import sys

import httpx

from .base import anthropic_usage, LLMResponse, ToolCall, ToolSpec, SystemPromptChanged, require_system_prompt
from .errors import (
    redact_messages,
    ModelError,
    build_message,
    category_for_status,
    extract_error_fields,
    extract_message,
    mark_temperature_unsupported,
    sanitize,
    register_model_name,
    temperature_rejected,
    temperature_unsupported,
)


class AnthropicClient:
    """Client for the Anthropic Messages API (Claude)."""

    def __init__(
        self,
        model: str,
        api_key: str,
        base_url: str = "https://api.anthropic.com/v1",
        temperature: float | None = None,
        max_tokens: int = 4096,
        timeout: float = 120.0,
        client: httpx.Client | None = None,
        key_hint: str | None = "ANTHROPIC_API_KEY",
        reasoning_effort: str | None = None,
    ) -> None:
        self.kind = "anthropic"
        self.model = model
        self.reasoning_effort = reasoning_effort
        register_model_name(model)
        self.base_url = base_url.rstrip("/")
        self.temperature = temperature
        self.max_tokens = max_tokens
        # E7: `chat(..., required_system_prompt=...)` checks every payload's system text (retries too).
        self.checks_system_prompt = True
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

    def _payload(
        self,
        messages: list[dict],
        tools: list[ToolSpec],
        include_temperature: bool,
        *,
        max_tokens: int | None = None,
        required_system_prompt: str | None = None,
    ) -> dict:
        # Every caller (agent, skills, memory, triage): no registered secret goes out.
        system_parts, wire_messages = self._convert(redact_messages(messages))
        require_system_prompt(required_system_prompt, list(system_parts))
        payload: dict = {
            "model": self.model,
            "max_tokens": int(max_tokens) if max_tokens is not None else self.max_tokens,
            "messages": wire_messages,
            # T1 rule 4: cache the stable prefix (tools, system, earlier messages).
            "cache_control": {"type": "ephemeral"},
        }
        if self.reasoning_effort is not None:
            payload["output_config"] = {"effort": self.reasoning_effort}
        if include_temperature and self.temperature is not None:
            payload["temperature"] = self.temperature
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
        return payload

    def chat(
        self,
        messages: list[dict],
        tools: list[ToolSpec],
        *,
        max_tokens: int | None = None,
        required_system_prompt: str | None = None,
    ) -> LLMResponse:
        # F2: once this provider+model has rejected temperature, never send
        # it again for the rest of the process.
        include_temperature = not temperature_unsupported(self.kind, self.base_url, self.model)
        payload = self._payload(
            messages, tools, include_temperature, max_tokens=max_tokens, required_system_prompt=required_system_prompt
        )
        try:
            return self._send(payload)
        except ModelError as exc:
            if include_temperature and self.temperature is not None and exc.retry_without_temperature:
                # K7: only the caller that actually flips the flag warns;
                # concurrent callers still retry (each needs its own
                # response) but silently.
                if mark_temperature_unsupported(self.kind, self.base_url, self.model):
                    print(
                        f"atlas: {self.model} rejected the temperature setting; retrying without it",
                        file=sys.stderr,
                    )
                try:
                    retry = self._payload(
                        messages, tools, include_temperature=False, max_tokens=max_tokens,
                        required_system_prompt=required_system_prompt,
                    )
                except SystemPromptChanged as changed:
                    changed.sent_before = True  # the first request already went out
                    raise
                return self._send(retry)
            raise

    def _send(self, payload: dict) -> LLMResponse:
        try:
            resp = self._client.post(
                f"{self.base_url}/messages", json=payload, headers=self._headers
            )
        except httpx.TimeoutException:
            # K2: never chain the raw transport exception into anything
            # that might be displayed or logged (`from None`).
            raise ModelError(
                "unreachable", build_message("unreachable", "the request timed out")
            ) from None
        except httpx.HTTPError as exc:
            raise ModelError(
                "unreachable", build_message("unreachable", sanitize(str(exc)))
            ) from None

        if resp.status_code >= 400:
            category = category_for_status(resp.status_code)
            detail = extract_message(resp)
            fields = extract_error_fields(resp)
            raise ModelError(
                category,
                build_message(category, detail, status=resp.status_code, key_hint=self._key_hint),
                detail=sanitize(detail),
                status=resp.status_code,
                retry_without_temperature=temperature_rejected(
                    resp.status_code, detail, fields.get("param"), fields.get("code")
                ),
            )

        # K6: a 200 with an empty or non-JSON body must not crash with a raw
        # JSONDecodeError — turn it into a sanitized, categorized error.
        try:
            data = resp.json()
        except ValueError:
            raise ModelError(
                "provider_error",
                build_message("provider_error", "", status=resp.status_code),
                status=resp.status_code,
            ) from None

        text = "".join(
            b.get("text", "") for b in data.get("content", []) if b.get("type") == "text"
        ) or None
        calls = [
            ToolCall(id=b["id"], name=b["name"], arguments=b.get("input") or {})
            for b in data.get("content", [])
            if b.get("type") == "tool_use"
        ]
        return LLMResponse(text=text, tool_calls=calls, raw=data, usage=anthropic_usage(data))
