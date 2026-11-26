"""Shared, provider-agnostic classification of a failed model call (F1).

Both ``OpenAICompatClient`` and ``AnthropicClient`` raise :class:`ModelError`
instead of letting ``httpx`` raise a bare ``HTTPStatusError`` (which drops the
provider's own error message) or any other transport exception escape raw.

``category`` is one of :data:`CATEGORIES`. It is the only thing that may ever
reach the audit log (which stays categorical, as P3a designed); the plain
``message`` is for the user (SSE ``error`` event, and the synchronous CLI).

The provider's own text is never trusted as-is: :func:`sanitize` redacts
anything key-shaped and caps the result, before it becomes part of a message,
an event, a log line or a console print.
"""
from __future__ import annotations

import re

CATEGORIES = (
    "unreachable",       # connection refused, DNS, timeout
    "auth",               # 401/403 — key missing or rejected
    "not_found",          # 404 — model not found
    "invalid_request",    # 400 (and other unclassified 4xx) — request rejected
    "rate_limit",         # 429 — rate limit or quota
    "provider_error",     # 5xx, or anything unexpected
)

# Anything that looks like a secret: sk-... keys, bearer tokens, and long
# base64-ish runs (as a catch-all for keys we don't have a prefix for).
_KEY_LIKE = re.compile(
    r"sk-[A-Za-z0-9_-]{8,}"
    r"|xai-[A-Za-z0-9_-]{8,}"
    r"|Bearer\s+\S+"
    r"|[A-Za-z0-9+/]{24,}={0,2}",
    re.IGNORECASE,
)

_MESSAGE_CAP = 300


def sanitize(text: str | None, limit: int = _MESSAGE_CAP) -> str:
    """The provider's own text, key-shaped substrings redacted, length capped."""
    if not text:
        return ""
    redacted = _KEY_LIKE.sub("[redacted]", text)
    redacted = " ".join(redacted.split())
    if len(redacted) > limit:
        redacted = redacted[: limit - 1].rstrip() + "\u2026"
    return redacted


class ModelError(Exception):
    """A model call failed in a way the user can act on.

    ``message`` is already plain-language, sanitized and includes what to do
    next; it is safe to show in the SSE ``error`` event, the console, or the
    chat. ``detail`` is the sanitized provider text alone (may be empty),
    kept separately so callers (the F2 temperature retry) can inspect it
    without re-parsing the composed message.
    """

    def __init__(self, category: str, message: str, detail: str = "") -> None:
        super().__init__(message)
        self.category = category
        self.message = message
        self.detail = detail


def category_for_status(status: int) -> str:
    if status in (401, 403):
        return "auth"
    if status == 404:
        return "not_found"
    if status == 429:
        return "rate_limit"
    if status >= 500:
        return "provider_error"
    return "invalid_request"


def extract_message(response) -> str:
    """The provider's own short message from a JSON (or plain-text) error body.

    Covers both the OpenAI shape (``{"error": {"message": ...}}``) and the
    Anthropic shape (``{"type": "error", "error": {"message": ...}}``).
    """
    try:
        data = response.json()
    except ValueError:
        return (response.text or "").strip()
    if isinstance(data, dict):
        err = data.get("error", data)
        if isinstance(err, dict):
            message = err.get("message")
            if isinstance(message, str) and message.strip():
                return message.strip()
        elif isinstance(err, str) and err.strip():
            return err.strip()
        message = data.get("message")
        if isinstance(message, str) and message.strip():
            return message.strip()
    return (response.text or "").strip()


def build_message(
    category: str,
    detail: str,
    *,
    key_hint: str | None = None,
    unreachable_hint: str | None = None,
) -> str:
    """The plain-language message for ``category``, including what to do next."""
    detail = sanitize(detail)
    if category == "unreachable":
        hint = unreachable_hint or "Check the provider's address and your network connection."
        prefix = "Can't reach the model."
        return f"{prefix} {detail}. {hint}" if detail else f"{prefix} {hint}"
    if category == "auth":
        hint = f"Check your API key with `atlas secrets set {key_hint}`." if key_hint else (
            "Check your API key with `atlas secrets set`."
        )
        return f"The model provider rejected the request: the API key is missing or invalid. {hint}"
    if category == "not_found":
        return "The model provider couldn't find this model. Check the model name in Settings."
    if category == "invalid_request":
        return (
            f"The model provider rejected the request: {detail}"
            if detail
            else "The model provider rejected the request."
        )
    if category == "rate_limit":
        return (
            "The model provider says you're being rate-limited or are out of quota. "
            "Wait a bit and try again, or check your plan."
        )
    # provider_error, and any category we don't recognize.
    prefix = "The model provider had an internal error."
    return f"{prefix} {detail}. Try again in a moment." if detail else f"{prefix} Try again in a moment."


def looks_like_temperature_rejection(detail: str) -> bool:
    """Whether a 400's own message says ``temperature`` specifically isn't supported (F2)."""
    lowered = detail.lower()
    if "temperature" not in lowered:
        return False
    return any(
        phrase in lowered
        for phrase in ("unsupported", "not support", "does not support", "only the default", "invalid")
    )


# F2: "remember that for the rest of the process". Module-level, keyed by the
# provider endpoint and model, so every client instance pointed at the same
# one (across sessions/runs in this process) skips the doomed retry.
_unsupported_temperature: set[tuple[str, str]] = set()


def temperature_unsupported(base_url: str, model: str) -> bool:
    return (base_url, model) in _unsupported_temperature


def mark_temperature_unsupported(base_url: str, model: str) -> None:
    _unsupported_temperature.add((base_url, model))


def reset_temperature_memory() -> None:
    """Test-only: clear the process-wide memory of rejected temperatures."""
    _unsupported_temperature.clear()
