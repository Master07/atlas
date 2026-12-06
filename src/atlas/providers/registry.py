from __future__ import annotations

import httpx

from ..config import default_config_dir
from ..secrets import get_secret
from .anthropic import AnthropicClient
from .base import LLMClient
from .openai_compat import OpenAICompatClient


class ProviderError(RuntimeError):
    pass


# F1: when a local provider can't be reached, tell the user how to start it
# instead of a generic "check your network" hint.
_LOCAL_START_HINT: dict[str, str] = {
    "ollama": "Start Ollama (`ollama serve`), then try again.",
    "lmstudio": "Start LM Studio's local server, then try again.",
}

PROVIDERS: dict[str, dict] = {
    "ollama": {
        "base_url": "http://localhost:11434/v1",
        "api_key_env": None,
        "default_key": "ollama",
        "kind": "openai",
    },
    "lmstudio": {
        "base_url": "http://localhost:1234/v1",
        "api_key_env": None,
        "default_key": "lmstudio",
        "kind": "openai",
    },
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "api_key_env": "OPENAI_API_KEY",
        "kind": "openai",
    },
    "grok": {
        "base_url": "https://api.x.ai/v1",
        "api_key_env": "XAI_API_KEY",
        "kind": "openai",
    },
    "gemini": {
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "api_key_env": "GEMINI_API_KEY",
        "kind": "openai",
    },
    "anthropic": {
        "base_url": "https://api.anthropic.com/v1",
        "api_key_env": "ANTHROPIC_API_KEY",
        "kind": "anthropic",
    },
}


def build_client(
    provider: str,
    model: str,
    temperature: float | None = None,
    client: httpx.Client | None = None,
    reasoning_effort: str | None = None,
    max_tokens: int | None = None,
) -> LLMClient:
    if provider not in PROVIDERS:
        raise ProviderError(
            f"Unknown provider {provider!r}. Known: {', '.join(PROVIDERS)}"
        )
    spec = PROVIDERS[provider]

    api_key = spec.get("default_key", "")
    if spec.get("api_key_env"):
        api_key = get_secret(spec["api_key_env"], "")
        if not api_key:
            raise ProviderError(
                f"Provider {provider!r} needs {spec['api_key_env']} set "
                f"(keyring via `atlas secrets set`, or {default_config_dir() / '.env'})."
            )

    if spec["kind"] == "anthropic":
        kwargs = {"max_tokens": max_tokens} if max_tokens is not None else {}
        return AnthropicClient(
            model=model,
            api_key=api_key,
            base_url=spec["base_url"],
            temperature=temperature,
            client=client,
            key_hint=spec.get("api_key_env"),
            reasoning_effort=reasoning_effort,
            **kwargs,
        )
    return OpenAICompatClient(
        model=model,
        base_url=spec["base_url"],
        api_key=api_key,
        temperature=temperature,
        client=client,
        key_hint=spec.get("api_key_env"),
        unreachable_hint=_LOCAL_START_HINT.get(provider),
        reasoning_effort=reasoning_effort,
        provider_name=provider,
        max_tokens=max_tokens,
    )
