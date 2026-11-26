"""Shared, provider-agnostic classification of a failed model call (F1).

Both ``OpenAICompatClient`` and ``AnthropicClient`` raise :class:`ModelError`
instead of letting ``httpx`` raise a bare ``HTTPStatusError`` (which drops the
provider's own error message) or any other transport exception escape raw.

``category`` is one of :data:`CATEGORIES`. It is the only thing that may ever
reach the audit log (which stays categorical, as P3a designed); the plain
``message`` is for the user (SSE ``error`` event, and the synchronous CLI).

The provider's own text is never trusted as-is: :func:`sanitize` redacts
anything key-shaped and caps the result, before it becomes part of a message,
an event, a log line or a console print. :class:`ModelError` sanitizes its
own ``message``/``detail`` in its constructor (K2), so even a caller that
builds one from an untrusted string directly (bypassing ``build_message``)
cannot leak a secret through it; every place the text subsequently leaves
Atlas (the SSE event, the CLI print, the HTTP response) runs it through
:func:`sanitize` again, defense in depth.
"""
from __future__ import annotations

import base64
import re
import threading
import urllib.parse

CATEGORIES = (
    "unreachable",       # connection refused, DNS, timeout
    "auth",               # 401/403 — key missing or rejected
    "not_found",          # 404 — model not found
    "invalid_request",    # 400 (and other unclassified 4xx) — request rejected
    "rate_limit",         # 429 — rate limit or quota
    "provider_error",     # 5xx, or anything unexpected
)

_MESSAGE_CAP = 300

# A fixed, categorical message for anything unexpected (K2): never the
# exception's own text, which might embed request/response content.
GENERIC_ERROR_MESSAGE = "Something failed in Atlas. The details are in the log."

# ---------------------------------------------------------------------------
# K1.1: the actually-configured credentials. Every secret Atlas resolves
# (provider keys, the Telegram token, the web token) is registered here —
# see ``secrets.get_secret`` — so sanitize() redacts its *exact* value (and
# its URL-encoded and base64 forms) no matter what shape it has.
# ---------------------------------------------------------------------------
_known_secrets: list[str] = []
_known_secrets_lock = threading.Lock()


def register_secret(value: str | None) -> None:
    """Remember a literal, actually-configured secret value for ``sanitize()``."""
    if not value or len(value) < 4:
        return
    variants = {value}
    try:
        variants.add(urllib.parse.quote(value, safe=""))
    except Exception:  # noqa: BLE001 - never let registration break a caller
        pass
    try:
        variants.add(base64.b64encode(value.encode("utf-8")).decode("ascii"))
    except Exception:  # noqa: BLE001
        pass
    with _known_secrets_lock:
        for variant in variants:
            if variant and variant not in _known_secrets:
                _known_secrets.append(variant)
        # Longest first: a shorter variant must never shadow a longer one
        # that contains it.
        _known_secrets.sort(key=len, reverse=True)


def reset_known_secrets() -> None:
    """Test-only: clear the process-wide memory of configured secret values."""
    with _known_secrets_lock:
        _known_secrets.clear()


def _known_secret_snapshot() -> list[str]:
    with _known_secrets_lock:
        return list(_known_secrets)


# ---------------------------------------------------------------------------
# K1.2: the *value* of a sensitive field — in a query string, a form body,
# JSON, or a header — with any of '=', ':' or '": ' as the separator.
# ---------------------------------------------------------------------------
_SENSITIVE_NAME = (
    r"(?:x-api-key|api[_-]?key|apikey|access[_-]?token|authorization|token|secret|password|key)"
)
_SENSITIVE_KV = re.compile(
    rf"(?i)(\b{_SENSITIVE_NAME}\b\s*[\"']?\s*[:=]\s*[\"']?)([^\"'\n,}}&]+)"
)

# K1.3: everything after Bearer/Basic, conservatively, to the end of the
# line or a quote.
_AUTH_SCHEME = re.compile(r"(?i)\b(Bearer|Basic)\s+[^\"'\n]*")

# K1.4: known key prefixes. Tolerant of a single interior space (a key
# sometimes arrives "wrapped" by logging/formatting, splitting it into
# whitespace-separated chunks); each chunk must still look key-like.
_PREFIXES = ("sk-proj-", "sk-ant-", "sk-", "xai-", "gsk_", "hf_", "ghp_", "gho_", "AIza")
_PREFIX_ALTERNATION = "|".join(re.escape(p) for p in sorted(_PREFIXES, key=len, reverse=True))
_PREFIXED_KEY = re.compile(
    rf"(?:{_PREFIX_ALTERNATION})[A-Za-z0-9_-]*(?:[ \t]+[A-Za-z0-9_-]{{2,}})*",
    re.IGNORECASE,
)

# A JWT: three dot-separated base64url parts, header always "eyJ..." (the
# base64 of '{"').
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")

# K1.4 catch-all: a long URL-safe run (letters, digits, '-', '_') with both
# letters and digits. Real secrets are usually one *unbroken* alnum blob;
# human-readable, hyphen-separated things (model names, dates) are not, so
# only a run whose longest '-'/'_'-free segment is itself long counts.
_CANDIDATE_RUN = re.compile(r"\b[A-Za-z0-9_-]{24,}\b")


def _looks_key_like(token: str) -> bool:
    if not (any(c.isalpha() for c in token) and any(c.isdigit() for c in token)):
        return False
    segments = re.split(r"[-_]", token)
    return max(len(s) for s in segments) >= 20


def _redact_if_key_like(match: re.Match) -> str:
    token = match.group(0)
    return "[redacted]" if _looks_key_like(token) else token


def sanitize(text: str | None, limit: int = _MESSAGE_CAP) -> str:
    """The provider's own text, every secret shape redacted, length capped last.

    Order (K1): exact configured credentials, then named sensitive fields,
    then Bearer/Basic, then recognized key prefixes and JWTs, then the
    generic long-random-run catch-all — only *then* is the result capped.
    """
    if not text:
        return ""
    redacted = text

    for secret in _known_secret_snapshot():
        if secret and secret in redacted:
            redacted = redacted.replace(secret, "[redacted]")

    redacted = _SENSITIVE_KV.sub(lambda m: m.group(1) + "[redacted]", redacted)
    redacted = _AUTH_SCHEME.sub(lambda m: m.group(1) + " [redacted]", redacted)
    redacted = _PREFIXED_KEY.sub("[redacted]", redacted)
    redacted = _JWT.sub("[redacted]", redacted)
    redacted = _CANDIDATE_RUN.sub(_redact_if_key_like, redacted)

    redacted = " ".join(redacted.split())
    if len(redacted) > limit:
        redacted = redacted[: limit - 1].rstrip() + "\u2026"
    return redacted


class ModelError(Exception):
    """A model call failed in a way the user can act on.

    ``message`` is already plain-language and includes what to do next.
    ``detail`` is the provider text alone (may be empty). Both are sanitized
    right here in the constructor (K2) — safe to show in the SSE ``error``
    event, the console, the chat, or an HTTP response, even if a caller built
    this directly from an untrusted string instead of via ``build_message``.
    ``status`` is the real HTTP status (0 when there wasn't one, e.g.
    unreachable) — kept even though ``category`` buckets several statuses
    together, so K3's "never the provider's text outside an actual 400" can
    still be checked precisely.
    """

    def __init__(self, category: str, message: str, detail: str = "", *, status: int = 0) -> None:
        message = sanitize(message)
        detail = sanitize(detail) if detail else ""
        super().__init__(message)
        self.category = category
        self.message = message
        self.detail = detail
        self.status = status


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
    status: int = 0,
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
        # K3: the provider's own text is shown only for an actual HTTP 400.
        # Every other status that falls in this bucket (402, 405, 409, 422,
        # ...) gets fixed advice only — never the provider's text — while
        # the real status stays on ModelError.status for anyone who needs it.
        if status == 400 and detail:
            return f"The model provider rejected the request: {detail}"
        return (
            "The model provider rejected the request. "
            "Check the model name, parameters and request, then try again."
        )
    if category == "rate_limit":
        return (
            "The model provider says you're being rate-limited or are out of quota. "
            "Wait a bit and try again, or check your plan."
        )
    # provider_error (5xx), and any category we don't recognize: fixed
    # advice only (K3) — a 5xx body is the provider's internals, never the
    # user's, so it must never be shown even sanitized.
    return "The model provider had an internal error. Try again in a moment."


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
