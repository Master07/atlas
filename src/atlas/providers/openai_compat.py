from __future__ import annotations

import json
import uuid
import sys

import httpx

from .base import openai_usage, LLMResponse, ToolCall, ToolSpec, SystemPromptChanged, require_system_prompt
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


class OpenAICompatClient:
    """Client for any OpenAI-shaped chat-completions API.

    Covers OpenAI, xAI/Grok, Ollama, LM Studio, vLLM, and Gemini's
    OpenAI-compatible endpoint — they differ only by base_url and key.
    """

    def __init__(
        self,
        model: str,
        base_url: str,
        api_key: str = "",
        temperature: float | None = None,
        timeout: float = 120.0,
        client: httpx.Client | None = None,
        key_hint: str | None = None,
        unreachable_hint: str | None = None,
        reasoning_effort: str | None = None,
        provider_name: str | None = None,
        max_tokens: int | None = None,
    ) -> None:
        self.kind = "openai"
        self.provider_name = provider_name
        self.reasoning_effort = reasoning_effort
        self.model = model
        register_model_name(model)
        self.base_url = base_url.rstrip("/")
        self.temperature = temperature
        self.max_tokens = max_tokens
        # E7: `chat(..., required_system_prompt=...)` checks every payload's system text (retries too).
        self.checks_system_prompt = True
        self._client = client or httpx.Client(timeout=timeout)
        self._headers = {"Content-Type": "application/json"}
        if api_key:
            self._headers["Authorization"] = f"Bearer {api_key}"
        # Used only to build a plain-language message (F1): which secret to
        # point at, and what to suggest when the provider can't be reached.
        self._key_hint = key_hint
        self._unreachable_hint = unreachable_hint

    def _wire_messages(self, messages: list[dict]) -> list[dict]:
        out: list[dict] = []
        for m in messages:
            role = m["role"]
            if role == "tool":
                out.append(
                    {
                        "role": "tool",
                        "tool_call_id": m["tool_call_id"],
                        "content": m.get("content") or "",
                    }
                )
            elif role == "assistant" and m.get("tool_calls"):
                out.append(
                    {
                        "role": "assistant",
                        "content": m.get("content") or "",
                        "tool_calls": [
                            {
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": json.dumps(tc.arguments),
                                },
                            }
                            for tc in m["tool_calls"]
                        ],
                    }
                )
            else:
                out.append({"role": role, "content": m.get("content") or ""})
        return out

    def _payload(
        self,
        messages: list[dict],
        tools: list[ToolSpec],
        include_temperature: bool,
        *,
        max_tokens: int | None = None,
        required_system_prompt: str | None = None,
    ) -> dict:
        payload: dict = {
            "model": self.model,
            # Every caller (agent, skills, memory, triage): no registered secret goes out.
            "messages": self._wire_messages(redact_messages(messages)),
        }
        require_system_prompt(
            required_system_prompt,
            [str(m.get("content") or "") for m in payload["messages"] if m.get("role") == "system"],
        )
        if include_temperature and self.temperature is not None:
            payload["temperature"] = self.temperature
        limit = max_tokens if max_tokens is not None else self.max_tokens
        if limit is not None:
            key = "max_completion_tokens" if self.provider_name == "openai" else "max_tokens"
            payload[key] = int(limit)
        # T1 rule 5: only the `openai` provider sends reasoning_effort; others ignore it.
        if self.reasoning_effort is not None and self.provider_name == "openai":
            payload["reasoning_effort"] = self.reasoning_effort
        if tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    },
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
                f"{self.base_url}/chat/completions", json=payload, headers=self._headers
            )
        except httpx.TimeoutException:
            # K2: never chain the raw transport exception into anything
            # that might be displayed or logged (`from None`).
            raise ModelError(
                "unreachable",
                build_message("unreachable", "the request timed out", unreachable_hint=self._unreachable_hint),
            ) from None
        except httpx.HTTPError as exc:
            raise ModelError(
                "unreachable",
                build_message("unreachable", sanitize(str(exc)), unreachable_hint=self._unreachable_hint),
            ) from None

        if resp.status_code >= 400:
            category = category_for_status(resp.status_code)
            detail = extract_message(resp)
            fields = extract_error_fields(resp)
            raise ModelError(
                category,
                build_message(
                    category,
                    detail,
                    status=resp.status_code,
                    key_hint=self._key_hint,
                    unreachable_hint=self._unreachable_hint,
                ),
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
        try:
            message = data["choices"][0]["message"]
        except (KeyError, IndexError, TypeError):
            raise ModelError(
                "provider_error",
                build_message("provider_error", "", status=resp.status_code),
                status=resp.status_code,
            ) from None

        calls: list[ToolCall] = []
        for tc in message.get("tool_calls") or []:
            fn = tc.get("function", {})
            raw_args = fn.get("arguments")
            if isinstance(raw_args, str):
                try:
                    args = json.loads(raw_args) if raw_args.strip() else {}
                except json.JSONDecodeError:
                    args = {}
            elif isinstance(raw_args, dict):
                args = raw_args
            else:
                args = {}
            calls.append(
                ToolCall(
                    # A provider that leaves out the id gets a fresh one: the tool's name would repeat
                    # across turns, and every call must be answered by its own result.
                    id=tc.get("id") or f"call_{uuid.uuid4().hex[:16]}",
                    name=fn.get("name", ""),
                    arguments=args,
                )
            )

        return LLMResponse(text=message.get("content"), tool_calls=calls, raw=data, usage=openai_usage(data))
