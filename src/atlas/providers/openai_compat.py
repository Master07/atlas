from __future__ import annotations

import json

import httpx

from .base import LLMResponse, ToolCall, ToolSpec
from .errors import ModelError, build_message, category_for_status, extract_message, sanitize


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
        temperature: float = 0.2,
        timeout: float = 120.0,
        client: httpx.Client | None = None,
        key_hint: str | None = None,
        unreachable_hint: str | None = None,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.temperature = temperature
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

    def chat(self, messages: list[dict], tools: list[ToolSpec]) -> LLMResponse:
        payload: dict = {
            "model": self.model,
            "messages": self._wire_messages(messages),
            "temperature": self.temperature,
        }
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

        try:
            resp = self._client.post(
                f"{self.base_url}/chat/completions", json=payload, headers=self._headers
            )
        except httpx.TimeoutException as exc:
            raise ModelError(
                "unreachable",
                build_message("unreachable", "the request timed out", unreachable_hint=self._unreachable_hint),
            ) from exc
        except httpx.HTTPError as exc:
            raise ModelError(
                "unreachable",
                build_message("unreachable", sanitize(str(exc)), unreachable_hint=self._unreachable_hint),
            ) from exc

        if resp.status_code >= 400:
            category = category_for_status(resp.status_code)
            detail = extract_message(resp)
            raise ModelError(
                category,
                build_message(category, detail, key_hint=self._key_hint, unreachable_hint=self._unreachable_hint),
                detail=sanitize(detail),
            )

        data = resp.json()
        message = data["choices"][0]["message"]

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
                    id=tc.get("id") or fn.get("name", "call"),
                    name=fn.get("name", ""),
                    arguments=args,
                )
            )

        return LLMResponse(text=message.get("content"), tool_calls=calls, raw=data)
