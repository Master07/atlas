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
import dataclasses
import functools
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
_PROVIDER_INPUT_CAP = 64 * 1024

# A fixed, categorical message for anything unexpected (K2): never the
# exception's own text, which might embed request/response content.
GENERIC_ERROR_MESSAGE = "Something failed in Atlas. The details are in the log."


_error_log_path = None


def set_error_log(path) -> None:
    """Where report_unexpected() writes: the state folder's errors.log, set by each entry
    point (CLI, web, Telegram, scheduler). Unset, it uses Python logging instead."""
    global _error_log_path
    _error_log_path = path


def mask_everything(text: str) -> str:
    """Every rule at once, uncapped: what sanitize() masks (sensitive fields, key shapes)
    plus what redact_secrets() masks (registered secrets across layout). For logs that
    keep full detail, such as a traceback."""
    if not text:
        return text
    return _mask_spans(text, _secret_spans(text) + displayed_secret_spans(text))


def mask_location_text(text: str) -> str:
    """Mask secrets inside a value kept because it is a tool's location argument.

    The stored-value masker calls this only for an argument named in its
    location table (a path, a folder, or an address the card already shows).
    Every other string uses :func:`mask_everything`. A labelled password, a
    registered secret, a prefixed key and an unlabelled key shape are still
    masked.

    A web address (it has a scheme, or it starts with ``//``) keeps its
    scheme, host and path. A password in the user-info is masked, including
    a schemeless ``user:pass@host`` and one that starts with ``//``.
    Everything from the first ``?`` or ``#`` is masked with
    :func:`mask_everything`, and a query parameter whose name is a
    credential has its whole value masked.

    A slash-split secret inside a file path, or inside the path of a web
    address, is a known limit. A folder name and a secret cut by slashes
    look the same, so this function does not guess. It must never leave a
    password, a registered secret, a key shape that stands on its own, or
    a query or fragment secret in the clear.
    """
    if not text:
        return text
    head, tail = _split_address(text)
    spans = _secret_spans(head, location=True) + displayed_secret_spans(head)
    userinfo = _BARE_USERINFO.match(head)
    if userinfo:
        spans.append((userinfo.start(2), userinfo.end(3)))
    masked = _mask_spans(head, spans)
    if tail:
        masked += _mask_address_tail(tail)
    return masked


# A password before the host, with no scheme, or with only "//". A scheme
# such as https:// is already covered by _USERINFO.
_BARE_USERINFO = re.compile(r"^(//)?([^/\\\s@:]{1,256}):([^/\\\s@]{1,256})@")


def _is_web_address(text: str) -> bool:
    """True when the value is a web address: a scheme, or a leading //."""
    if text.startswith("//"):
        return True
    return bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text))


def _split_address(text: str) -> tuple[str, str]:
    """Split a web address into the part before the query and the rest.

    A file path is returned whole. The rest starts at the first ? or #.
    """
    if not _is_web_address(text) and not _BARE_USERINFO.match(text):
        return text, ""
    # A ? or # inside a password (user:p?ss@host) is not the start of the
    # query. Scan from the end of the user part, when there is one.
    scheme = re.match(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?//", text)
    start = scheme.end() if scheme else 0
    userinfo = re.match(r"[^/\\\s@]*@", text[start:])
    if userinfo:
        start += userinfo.end()
    for index in range(start, len(text)):
        if text[index] in "?#":
            return text[:index], text[index:]
    return text, ""


def _mask_address_tail(tail: str) -> str:
    """Mask a query or a fragment, and a credential parameter's whole value."""
    if tail.startswith("?"):
        query, sep, frag = tail[1:].partition("#")
        masked = "?" + _redact_query_values(query)
        if sep:
            masked += "#" + _redact_fragment(frag)
    elif tail.startswith("#"):
        masked = "#" + _redact_fragment(tail[1:])
    else:
        masked = tail
    return mask_everything(masked)


def _redact_fragment(frag: str) -> str:
    """A fragment may hold parameters itself, or a route and then ?parameters."""
    before, sep, query = frag.partition("?")
    return _redact_query_values(before) + ("?" + _redact_query_values(query) if sep else "")


def _redact_query_values(query: str) -> str:
    """Replace the value of each credential parameter. The name stays."""
    parts = []
    for piece in query.split("&"):
        name, sep, _value = piece.partition("=")
        if sep and _query_name_is_credential(name):
            parts.append(name + "=[redacted]")
        else:
            parts.append(piece)
    return "&".join(parts)


def _query_name_is_credential(name: str) -> bool:
    bare = urllib.parse.unquote_plus(name).strip().strip("\"'")
    return sensitive_field(bare) or sensitive_field(name)


def report_unexpected(exc: BaseException, where: str) -> str:
    """Log an unexpected error once, with an id, and return the plain message that names it.

    The log entry holds the id, the exception type, where it happened, and its text and
    traceback, all masked by every rule (mask_everything), so "the details are in the
    log" is true and the user can match the two. It goes to errors.log in the state
    folder, never to the console: the user only ever sees the id. The same exception
    reported twice (the loop, then the runner) keeps its first id.
    """
    existing = getattr(exc, "_atlas_error_message", None)
    if existing:
        return existing
    import secrets as _secrets
    import time as _time
    import traceback

    error_id = _secrets.token_hex(4)
    try:
        trace = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    except Exception:  # noqa: BLE001
        trace = ""
    detail = mask_everything(str(exc))[:2000]
    entry = (f"{_time.strftime('%Y-%m-%dT%H:%M:%S%z')} [error id {error_id}] "
             f"{type(exc).__name__} in {where}: {detail}\n{mask_everything(trace)[-8000:]}")
    if _error_log_path is not None:
        from ..logs import append_log

        append_log(_error_log_path, entry)
        try:
            import os as _os

            _os.chmod(_error_log_path, 0o600)  # it holds masked tracebacks: owner only
        except OSError:
            pass
    else:
        import logging

        logging.getLogger("atlas").error("%s", entry)
    message = f"Something failed in Atlas (error id {error_id}). The details are in the log."
    try:
        exc._atlas_error_message = message
    except Exception:  # noqa: BLE001 - some exceptions refuse attributes
        pass
    return message


# ---------------------------------------------------------------------------
# K1.1: the actually-configured credentials. Every secret Atlas resolves
# (provider keys, the Telegram token, the web token) is registered here —
# see ``secrets.get_secret`` — so sanitize() redacts its *exact* value (and
# its URL-encoded and base64 forms) no matter what shape it has.
# ---------------------------------------------------------------------------
_MIN_SECRET = 8
_secrets_version = 0  # bumped whenever the set of secrets changes (cache key)
_known_secrets: list[str] = []
_known_secrets_lock = threading.Lock()


def register_secret(value: str | None) -> None:
    """Remember a literal, actually-configured secret value for ``sanitize()``."""
    # Shorter values can't be redacted safely: they collide with ordinary words and
    # field names ("text"). Credentials are far longer than this.
    if not value or len(value) < _MIN_SECRET:
        return
    variants = {
        value, urllib.parse.quote_plus(value),
        "".join(f"%{b:02X}" for b in value.encode()),
        "".join(f"%{b:02x}" for b in value.encode()),
        base64.urlsafe_b64encode(value.encode()).decode(),
        base64.urlsafe_b64encode(value.encode()).decode().rstrip("="),
    }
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
        global _secrets_version
        _secrets_version += 1


def reset_known_secrets() -> None:
    """Test-only: clear the process-wide memory of configured secret values."""
    global _secrets_version
    with _known_secrets_lock:
        _known_secrets.clear()
        _secrets_version += 1


def _known_secret_snapshot() -> list[str]:
    with _known_secrets_lock:
        return list(_known_secrets)


# ---------------------------------------------------------------------------
# K1.2: the *value* of a sensitive field — in a query string, a form body,
# JSON, or a header — with any of '=', ':' or '": ' as the separator.
# ---------------------------------------------------------------------------
# Longer words come first. A repeating prefix of word_ pieces is not used:
# on a long dash-separated line that prefix takes time that grows with the
# square of the line. A compound label is the word itself, with a dash or
# an underscore immediately before it (refresh_token, client_secret). Bare
# "key" is not accepted there, so keyboard, my_key and primary_key stay
# ordinary. token_count and password_hint stay too.
_CREDENTIAL_WORD = (
    r"x-api-key|api[_-]?key|apikey|access[_-]?token|authorization|"
    r"private[_-]?key|secret[_-]access[_-]key|secret[_-]?key|signing[_-]?key|access[_-]?key|"
    r"encryption[_-]?key|passphrase|password|passwd|secret|"
    r"(?:access|refresh|auth|api|session|bearer|id|oauth|csrf)[_-]tokens|token|cookie"
)
# Plurals (tokens, cookies) are left out of the inline rule on purpose:
# max_tokens=4096 and "Cookies: prefers oatmeal" are ordinary text.
_SENSITIVE_NAME = rf"(?:{_CREDENTIAL_WORD}|key)"
# A stored field is a credential when the name is one of these words, or a
# longer name that ends in that word after a dash or an underscore
# (db_password, refresh_token, client_secret, secret_key, aws_secret_access_key).
# camelCase is split first, so refreshToken matches the same way as
# refresh_token. Bare "key" matches only that exact name, so keyboard,
# my_key and primary_key stay ordinary. token_count and password_hint stay
# too: a count is not a token, and a hint is not a password.
_CREDENTIAL_TAIL = (
    r"x[_-]?api[_-]?key|api[_-]?key|apikey|access[_-]?token|authorization|"
    r"private[_-]?key|secret[_-]?(?:access[_-]?)?key|signing[_-]?key|access[_-]?key|"
    r"encryption[_-]?key|passphrase|passwords|password|passwd|secrets|secret|token|cookies|cookie"
)
# "tokens" alone, or after a word that names a credential (access_tokens,
# refresh_tokens). max_tokens, input_tokens and the other counts stay ordinary.
_FIELD_NAME = re.compile(
    rf"(?i)(?:^|.*[_-])(?:{_CREDENTIAL_TAIL})$|^key$|^tokens$"
    r"|(?:^|.*[_-])(?:access|refresh|auth|api|session|bearer|id|oauth|csrf)[_-]tokens$"
)
_ACRONYM_BOUNDARY = re.compile(r"([A-Z]+)([A-Z][a-z])")
_CAMEL_BOUNDARY = re.compile(r"([a-z0-9])([A-Z])")


def sensitive_field(name: str) -> bool:
    """Whether a stored field's name is a credential.

    The same words :func:`sanitize` treats as sensitive (password, token,
    api_key, authorization, secret, and the rest of that list), plus passwd,
    cookie, private_key, secret_key, secret_access_key, signing_key,
    access_key, encryption_key and passphrase, and the plurals passwords,
    secrets and cookies; tokens only alone or as access_tokens, refresh_tokens
    and the like, so max_tokens and input_tokens stay ordinary counts. A longer name matches when it ends in one of those words
    after a dash or an underscore, such as db_password, refresh_token,
    client_secret, x_api_key or aws_secret_access_key. A camelCase name is
    split first, so refreshToken, clientSecret, dbPassword, authToken and
    sessionCookie match too, and so does an acronym such as DBPassword. Case does not matter, and neither does a dash
    versus an underscore. Bare key matches only the exact name.
    token_count, password_hint, keyboard, my_key and primary_key are
    ordinary. Must never treat an ordinary name, such as path, note or
    city, as a credential.
    """
    if not isinstance(name, str) or not name:
        return False
    split = _CAMEL_BOUNDARY.sub(r"\1_\2", _ACRONYM_BOUNDARY.sub(r"\1_\2", name))
    return bool(_FIELD_NAME.fullmatch(split))


# The underscore in refresh_token is a word character, so a word boundary
# does not fall before token. A dash or underscore may introduce the word.
# Bare key is only the whole label.
_SENSITIVE_KV = re.compile(
    rf"(?i)((?:(?<=[_-])(?:{_CREDENTIAL_WORD})|(?<![A-Za-z0-9_]){_SENSITIVE_NAME})"
    rf"\b(?:[\"']\s{{0,8}}|\s{{0,8}})[:=]\s{{0,8}})"
    rf"(?:\"([^\"]{{0,4096}})\"|'([^']{{0,4096}})'|([^\"'\s&,;}}<]+))"
)

# A plain Authorization header owns its entire line, including legacy chunks.
_AUTH_HEADER = re.compile(r"(?im)(\bauthorization[ \t]{0,8}:[ \t]{0,8})([^\r\n]+)")

# Authentication values are one token; Basic must look base64 encoded.

_AUTH_SCHEME = re.compile(
    r"(?i)\b(?:(Bearer)[ \t]{1,8}([^\s\"'&,;}<]+)|(Basic)[ \t]{1,8}([A-Za-z0-9+/=]{12,}))"
)
_PREFIXES = (
    "sk-proj-",
    "sk-ant-",
    "sk-",
    "xai-",
    "gsk_",
    "hf_",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "github_pat_",
    "AIza",
)
_PREFIX_ALTERNATION = "|".join(re.escape(p) for p in sorted(_PREFIXES, key=len, reverse=True))
_PREFIXED_KEY = re.compile(
    rf"(?<![A-Za-z0-9_])(?:{_PREFIX_ALTERNATION})[A-Za-z0-9+/_-]{{16,}}"
)
_PREFIX_START = re.compile(
    rf"(?<![A-Za-z0-9_])(?:{_PREFIX_ALTERNATION})(?:[A-Za-z0-9+/_-]{{16,}}|[A-Za-z0-9+/_-]{{3,15}}(?=[\r\n]))"
)
_NEXT_CHUNK = re.compile(r"\r?\n[ \t]{0,8}([A-Za-z0-9+/_=-]{3,})(?![A-Za-z0-9+/_=-])")

# A JWT: three dot-separated base64url parts, header always "eyJ..." (the
# base64 of '{"').
_JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{16,}\b")

# Unlabelled key-like runs, with explicit exceptions for model identifiers.
_CANDIDATE_RUN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,}=*")
_ID_LABEL = re.compile(r"(?i)(?:request|trace|correlation|span|session|run)[ _-]?id[\"']?\s{0,3}[:=]?\s{0,3}$|\bid[\"']?\s{0,3}[:=]\s{0,3}$")
_UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_MODEL_ID = re.compile(r"[a-z]{1,12}(?:-[a-z]{1,12})*-\d{1,8}(?:-(?:[a-z]{1,12}|\d{1,8}))*")
_model_names: set[str] = set()


def register_model_name(name: str) -> None:
    """Keep the configured model's identifier readable in diagnostics."""
    with _known_secrets_lock:
        _model_names.add(name)


def _looks_key_like(token: str) -> bool:
    with _known_secrets_lock:
        model = token in _model_names
    return (not model and not _MODEL_ID.fullmatch(token)
            and any(c.isalpha() for c in token) and any(c.isdigit() for c in token))


_HTML_VALUE = re.compile(
    rf"""(?i)\bname\s{{0,8}}=\s{{0,8}}["']{_SENSITIVE_NAME}["'][^>]{{0,256}}?"""
    r"""\bvalue\s{0,8}=\s{0,8}(?:"([^"]*)"|'([^']*)')"""
)
_USERINFO = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]{0,20}://([^/\s@]{1,256})@")
_DECODE_UNIT = re.compile(r"\\u([0-9a-fA-F]{4})|%([0-9a-fA-F]{2})|([+])|\\([\"\\/])")
_WRAPPED_CHUNK = re.compile(r"[A-Za-z0-9+/_=-]{8,}")
_LEADING_CHUNK = re.compile(r"[ \t]{0,8}([A-Za-z0-9+/_=-]{8,})(?=[ \t]|$)")


def _decoded_view(text: str) -> tuple[str, list[tuple[int, int]]]:
    """Decode once, retaining the original span of every decoded character."""
    chars, spans = [], []
    pos = 0
    for match in _DECODE_UNIT.finditer(text):
        for i in range(pos, match.start()):
            chars.append(text[i])
            spans.append((i, i + 1))
        chars.append(chr(int(match[1], 16)) if match[1] else
                     chr(int(match[2], 16)) if match[2] else
                     match[4] if match[4] else " ")
        spans.append(match.span())
        pos = match.end()
    for i in range(pos, len(text)):
        chars.append(text[i])
        spans.append((i, i + 1))
    return "".join(chars), spans


_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")


def _is_layout(c: str) -> bool:
    return c.isspace() or "\u2500" <= c <= "\u257f"


def registered_spans_across_layout(text: str) -> list[tuple[int, int]]:
    """Where a registered secret appears once whitespace, box borders and ANSI codes are ignored.

    A secret wrapped over lines, inside a panel, or split by terminal styling no longer
    matches as one string. Search a view without those characters, and map each match
    back to the original characters (never the layout between them), so masking keeps
    the layout intact.
    """
    secrets_ = [x for x in _known_secret_snapshot() if not any(_is_layout(c) for c in x)]
    if not secrets_:
        return []
    keep, pos = [], 0
    for m in _ANSI.finditer(text):
        keep.extend(i for i in range(pos, m.start()) if not _is_layout(text[i]))
        pos = m.end()
    keep.extend(i for i in range(pos, len(text)) if not _is_layout(text[i]))
    if len(keep) == len(text):
        return []  # nothing to skip: the direct search already covers it
    view = "".join(text[i] for i in keep)
    spans = []
    for secret in secrets_:
        at = 0
        while (at := view.find(secret, at)) >= 0:
            run = keep[at:at + len(secret)]
            start = prev = run[0]
            for i in run[1:]:
                if i != prev + 1:
                    spans.append((start, prev + 1))
                    start = i
                prev = i
            spans.append((start, prev + 1))
            at += len(secret)
    return spans


def _continues_key(text: str, chunk: re.Match) -> bool:
    """A chunk after a newline continues a wrapped key only if it fills its line or is key-like.

    Otherwise the first word of an ordinary sentence after a key ("The request failed.")
    would be swallowed.
    """
    after = text[chunk.end():chunk.end() + 1]
    if re.fullmatch(r"[A-Z][a-z]+", chunk[1]):
        return False  # a capitalised word starts a sentence, not the rest of a key
    if after in ("", "\n", "\r", '"', "'"):
        return True
    value = chunk[1]
    # 8+ characters with a digit: ordinary words don't look like that; key chunks do
    # (including all-digit ones, "…\n90123456 for this project").
    # Or 16+ characters: ordinary words are rarely that long.
    return (len(value) >= 8 and any(c.isdigit() for c in value)) or len(value) >= 16


def _labelled_id(text: str, m: re.Match) -> bool:
    """A UUID labelled as a request, trace or correlation id is diagnostic, not a key."""
    return bool(_UUID.fullmatch(m[0]) and _ID_LABEL.search(text[max(0, m.start() - 24):m.start()]))


def _secret_spans(text: str, *, location: bool = False) -> list[tuple[int, int]]:
    spans = registered_spans_across_layout(text)
    for secret in _known_secret_snapshot():
        pos = 0
        while (pos := text.find(secret, pos)) >= 0:
            spans.append((pos, pos + len(secret)))
            pos += len(secret)
    for pattern in (_PREFIXED_KEY, _JWT):
        spans.extend(m.span() for m in pattern.finditer(text))
    spans.extend(m.span() for m in _UUID.finditer(text) if not _labelled_id(text, m))
    # A location was chosen by the argument's name. The unlabelled key-shape
    # rule also matches a long location, because a slash counts as part of the
    # run. That whole run is kept. A key shape that stands on its own between
    # the slashes is still masked, as are registered secrets and labelled passwords.
    for match in _CANDIDATE_RUN.finditer(text):
        token = match[0]
        if not _looks_key_like(token) or _labelled_id(text, match):
            continue
        if location and ("/" in token or "\\" in token):
            base = match.start()
            for piece in re.finditer(r"[^/\\]+", token):
                if len(piece[0]) >= 24 and _looks_key_like(piece[0]):
                    spans.append((base + piece.start(), base + piece.end()))
            continue
        spans.append(match.span())
    for pattern in (_SENSITIVE_KV, _HTML_VALUE):
        for m in pattern.finditer(text):
            # Last participating capture is the value (the KV first group is its label).
            groups = range(2, 5) if pattern is _SENSITIVE_KV else range(1, 3)
            for i in groups:
                if not m[i]:
                    continue
                # Bare "key" also names ordinary request fields and paths.
                # A quoted value that reads as prose ("missing field: model") is the
                # provider's explanation, not a credential.
                if pattern is _SENSITIVE_KV and i in (2, 3) and re.search(r"\s", m[i]) \
                        and not any(c.isdigit() for c in m[i]) and len(m[i].split()) >= 2:
                    continue
                if pattern is _SENSITIVE_KV and re.match(r"(?i)key\b", m[1]):
                    value = m[i].rstrip(".:")
                    if not (_looks_key_like(value) and len(value) >= 8):
                        continue
                spans.append(m.span(i))
    spans.extend(m.span(2) for m in _AUTH_HEADER.finditer(text))
    for m in _AUTH_SCHEME.finditer(text):
        spans.append(m.span(2) if m[1] else m.span(4))
        if m[1] and len(m[2]) == 8:
            # Compatibility with old diagnostics split into eight-byte chunks.
            pos = m.end()
            while (chunk := _NEXT_CHUNK.match(text, pos)) and len(chunk[1]) >= 8:
                spans.append(chunk.span(1))
                pos = chunk.end()
    consumed = 0
    for m in _PREFIX_START.finditer(text):
        if m.start() < consumed:
            continue
        pos, width = m.end(), None
        # A chunk continues the key if it looks like one, or if it has the same width as the
        # wrapped chunks before it (fixed-width wrapping), even with prose after it.
        while (chunk := _NEXT_CHUNK.match(text, pos)) and (
                _continues_key(text, chunk) or (width is not None and width >= 6 and len(chunk[1]) == width)):
            width = len(chunk[1])
            pos = chunk.end()
        consumed = pos
        combined = text[m.start():pos]
        if pos > m.end() and len(combined) >= 19 and (
            any(c.isdigit() for c in combined) or "\n" in combined
        ):
            spans.append((m.start(), pos))
    spans.extend(m.span(1) for m in _USERINFO.finditer(text))
    # Continuation lines are consumed only immediately after a credential.
    offset, continuing, index, width = 0, False, 0, None
    seeds = sorted(spans)
    for line in text.splitlines(keepends=True):
        while index < len(seeds) and seeds[index][1] <= offset:
            index += 1
        chunk = line.strip()
        if continuing and _WRAPPED_CHUNK.fullmatch(chunk):
            spans.append((offset, offset + len(line.rstrip("\r\n"))))
            width = len(chunk)
        else:
            # The wrapped value's last line may carry prose after it ("…ijkl9012 for this
            # project"): redact its leading chunk when that chunk is key-like, or has the
            # width of the wrapped chunks before it.
            lead = _LEADING_CHUNK.match(line) if continuing else None
            if lead and ((any(c.isalpha() for c in lead[1]) and any(c.isdigit() for c in lead[1]))
                         or (width is not None and len(lead[1]) == width)):
                spans.append((offset + lead.start(1), offset + lead.end(1)))
            continuing = index < len(seeds) and seeds[index][0] < offset + len(line)
            width = None
        offset += len(line)
    return spans


def _mask_spans(text: str, spans: list[tuple[int, int]], *, preserve_length: bool = False) -> str:
    merged = []
    for start, end in sorted(spans):
        if start == end:
            continue
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    parts, pos = [], 0
    for start, end in merged:
        parts.extend((text[pos:start], "*" * (end - start) if preserve_length else "[redacted]"))
        pos = end
    parts.append(text[pos:])
    return "".join(parts)


_STRONG_PREFIX = re.compile(
    rf"(?<![A-Za-z0-9_])(?:{_PREFIX_ALTERNATION})[A-Za-z0-9+/_-]{{16,}}"
)


def redact_secrets(text: str) -> str:
    """Length-preserving, uncapped output redaction; ordinary prose is untouched.

    Results are cached per text for the current set of secrets: a conversation is
    re-sent to the model every turn, and its earlier messages haven't changed."""
    if not isinstance(text, str) or not text:
        return text
    if len(text) > 65_536:
        return _redact_secrets_uncached(text)  # only small texts are cached (bounded memory)
    return _redact_cached(text, _secrets_version)


@functools.lru_cache(maxsize=4096)
def _redact_cached(text: str, version: int) -> str:
    return _redact_secrets_uncached(text)


def _redact_secrets_uncached(text: str) -> str:
    def spans_for(view):
        spans = [m.span() for pattern in (_STRONG_PREFIX, _JWT) for m in pattern.finditer(view)]
        for secret in _known_secret_snapshot():
            pos = 0
            while (pos := view.find(secret, pos)) >= 0:
                spans.append((pos, pos + len(secret)))
                pos += len(secret)
        return spans
    # The same layout-aware matcher as the terminal (wraps, ASCII and Unicode borders,
    # fragments, keys joined across line breaks), so every output checks the same way.
    spans = spans_for(text) + displayed_secret_spans(text)
    # Decode only when necessary; the output itself retains its exact encoding.
    if "%" in text or "\\" in text or "+" in text:
        decoded, mapping = _decoded_view(text)
        for start, end in spans_for(decoded):
            spans.append((mapping[start][0], mapping[end - 1][1]))
    return _mask_spans(text, spans, preserve_length=True)


_WINDOW = 12


_ASCII_BORDER_LINE = re.compile(r"(?m)^[ \t]*[+|][-=+|: \t]*[+|][ \t]*$")


def _border_drop(text: str) -> list[bool]:
    """Characters that are table or panel structure, Unicode or ASCII (``+--+`` / ``| a |``).

    A ``|`` counts only with a space or a line edge on both sides, so a pipe inside a
    value (``a|b``) is still data.
    """
    drop = [c in "\r\n" or "\u2500" <= c <= "\u257f" for c in text]
    for m in _ASCII_BORDER_LINE.finditer(text):
        for i in range(m.start(), m.end()):
            drop[i] = True
    n = len(text)
    for i, c in enumerate(text):
        if c == "|":
            left = i == 0 or text[i - 1] in " \t\r\n"
            right = i == n - 1 or text[i + 1] in " \t\r\n"
            if left and right:
                drop[i] = True
    return drop


# Markdown emphasis and code markers: raw Markdown (what the web API returns and the browser
# renders) can split a secret with them. Registered secrets are matched with them removed,
# on both sides, so a secret that itself contains one still matches.
_MARKUP = frozenset("*_`~")


def _layout_view(text: str) -> tuple[str, list[int]]:
    drop = _border_drop(text)
    keep = [i for i, c in enumerate(text) if not (drop[i] or c.isspace() or c in _MARKUP)]
    return "".join(text[i] for i in keep), keep


def _is_break(c: str) -> bool:
    return c in "\r\n" or "\u2500" <= c <= "\u257f"


_SENTENCE_START = re.compile(r"[A-Z][a-z]+(?:[ .,;:!?\r\n]|$)")


def _line_view(text: str) -> tuple[str, list[int]]:
    """Drop line breaks, borders, and the padding or indent next to them (linear).

    A line break stays (so nothing is joined across it) when the next line starts like a
    sentence ("The request failed."), not like the rest of a wrapped key.
    """
    drop = _border_drop(text)
    for m in re.finditer(r"\n([^\n]*)", text):
        # Join across a line break only into a line that is one unbroken token (borders
        # and padding aside), the shape of a wrapped key. A line with words in it, or one
        # that starts like a sentence, keeps its break.
        content = re.sub(r"[\u2500-\u257f]", " ", m[1]).replace(" | ", " ").strip(" \t|")
        if _SENTENCE_START.match(content) or re.search(r"\s", content):
            drop[m.start()] = False
    for m in re.finditer(r"[ \t]+", text):
        before = m.start() == 0 or (drop[m.start() - 1] and text[m.start() - 1] != "\n") \
            or (text[m.start() - 1] == "\n" and drop[m.start() - 1])
        after = m.end() == len(text) or drop[m.end()]
        if before or after:
            for i in range(m.start(), m.end()):
                drop[i] = True
    keep = [i for i, d in enumerate(drop) if not d]
    return "".join(text[i] for i in keep), keep


def _fragment_is_evidence(view: str, start: int, end: int, secret: str) -> bool:
    """A partial match of a registered secret counts only with real evidence.

    Ordinary words can be 12-character pieces of a registered value ("instructions" in
    "token-instructions-abc123"). Count a fragment when it has both letters and digits,
    when it's next to an ellipsis (Rich truncated it), when it's the secret's own start or
    end, or when it's long (20+ characters).
    """
    piece = view[start:end]
    if any(c.isdigit() for c in piece) and any(c.isalpha() for c in piece):
        return True
    if end - start >= 20:
        return True
    if view[end:end + 1] == "\u2026" or view[start - 1:start] == "\u2026" or view[end:end + 3] == "...":
        return True
    return secret.startswith(piece) and len(piece) >= 16 or secret.endswith(piece) and len(piece) >= 16


@functools.lru_cache(maxsize=8)
def _fragment_tables(targets: tuple[str, ...]) -> tuple[dict[str, str], frozenset[str]]:
    """12-character windows and 6–12 character pieces of the registered secrets.

    Built once per set of secrets, not on every call (secrets rarely change)."""
    windows: dict[str, str] = {}
    for target in targets:
        for i in range(len(target) - _WINDOW + 1):
            windows.setdefault(target[i:i + _WINDOW], target)
    pieces = frozenset(t[i:j] for t in targets for i in range(len(t))
                       for j in range(i + 6, min(len(t), i + _WINDOW) + 1))
    return windows, pieces


def displayed_secret_spans(text: str) -> list[tuple[int, int]]:
    """Character ranges of ``text`` (already laid out for a terminal) that show a secret.

    - A registered secret, ignoring whitespace, line wraps and box borders; a registered
      value that itself contains spaces is matched with all whitespace removed.
    - Any 12-character window of a registered secret: Rich may truncate a value
      ("sk-ddd…") or show only part of it.
    - Strong-prefixed keys and JWTs, ignoring line wraps, borders and line padding (but not
      the spaces between words, so ordinary prose isn't joined into a "key").

    Only the secret's own characters are returned, never the layout between them.
    """
    found: list[int] = []
    secrets_ = _known_secret_snapshot()
    squashed, keep = _layout_view(text)
    targets = [t for t in ("".join(c for c in x if not (_is_layout(c) or c in _MARKUP)) for x in secrets_)
               if len(t) >= 4]
    for target in targets:
        at = 0
        while (at := squashed.find(target, at)) >= 0:
            found.extend(keep[at:at + len(target)])
            at += len(target)
    windows, pieces = _fragment_tables(tuple(targets))
    if windows:
        i = 0
        while i <= len(squashed) - _WINDOW:
            owner = windows.get(squashed[i:i + _WINDOW])
            if owner is None:
                i += 1
                continue
            end = i + _WINDOW
            while end < len(squashed) and squashed[end - _WINDOW + 1:end + 1] in windows:
                end += 1
            if _fragment_is_evidence(squashed, i, end, owner):
                found.extend(keep[i:end])
            i = end
    # Truncated by Rich ("sk-dddddddd…"): shorter pieces (6+) count right next to an ellipsis.
    if pieces and "\u2026" in squashed:
        for e in (i for i, c in enumerate(squashed) if c == "\u2026"):
            if squashed[max(0, e - 6):e] in pieces:
                n = 6
                while n < _WINDOW and e - n - 1 >= 0 and squashed[e - n - 1:e] in pieces:
                    n += 1
                found.extend(keep[e - n:e])
            if squashed[e + 1:e + 7] in pieces:
                n = 6
                while n < _WINDOW and squashed[e + 1:e + n + 2] in pieces:
                    n += 1
                found.extend(keep[e + 1:e + 1 + n])
    lined, keep2 = _line_view(text)
    for pattern in (_STRONG_PREFIX, _JWT):
        for m in pattern.finditer(lined):
            found.extend(keep2[m.start():m.end()])
    # Encoded forms (%64, \u0064, '+' for a space): decode, match, map back.
    if "%" in text or "\\" in text or "+" in text:
        decoded, mapping = _decoded_view(text)
        hits = [m.span() for pattern in (_STRONG_PREFIX, _JWT) for m in pattern.finditer(decoded)]
        for secret in secrets_:
            at = 0
            while (at := decoded.find(secret, at)) >= 0:
                hits.append((at, at + len(secret)))
                at += len(secret)
        for a, b in hits:
            found.extend(range(mapping[a][0], mapping[b - 1][1]))
    if not found:
        return []
    spans = []
    for i in sorted(set(found)):
        if spans and spans[-1][1] == i:
            spans[-1] = (spans[-1][0], i + 1)
        else:
            spans.append((i, i + 1))
    return spans


def mask_rendered(raw: str) -> str:
    """Mask secrets in rendered terminal output: ANSI codes, borders and line breaks kept.

    Matches registered secrets across layout, and strong-prefixed keys and JWTs within
    the ANSI-free text.
    """
    spans = registered_spans_across_layout(raw)
    keep, pos = [], 0
    for m in _ANSI.finditer(raw):
        keep.extend(range(pos, m.start()))
        pos = m.end()
    keep.extend(range(pos, len(raw)))
    view = "".join(raw[i] for i in keep)
    found = [m.span() for pattern in (_STRONG_PREFIX, _JWT) for m in pattern.finditer(view)]
    for secret in _known_secret_snapshot():
        at = 0
        while (at := view.find(secret, at)) >= 0:
            found.append((at, at + len(secret)))
            at += len(secret)
    for start, end in found:
        spans.extend((i, i + 1) for i in keep[start:end])
    # OSC payloads (terminal hyperlinks, "\x1b]8;;<url>\x1b\\") are excluded from the views
    # above, but a URL can carry a secret (Rich decodes "&#100;" entities in Markdown links).
    for m in _ANSI.finditer(raw):
        if raw.startswith("\x1b]", m.start()):
            segment = m.group(0)
            masked_segment = redact_secrets(segment)
            spans.extend((m.start() + i, m.start() + i + 1)
                         for i, (a, b) in enumerate(zip(segment, masked_segment)) if a != b)
    if not spans:
        return raw
    chars = list(raw)
    for start, end in spans:
        for i in range(start, end):
            if not _is_layout(chars[i]):
                chars[i] = "*"
    return "".join(chars)


def _redact_key(key):
    return redact_secrets(key) if isinstance(key, str) else key


def _redact_number(value):
    """A number whose digits are a registered secret (a PIN, a numeric token) is masked."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return value
    text = str(value)
    return "*" * len(text) if redact_secrets(text) != text else value


def redact_values(value):
    """Copy a JSON-shaped payload with every secret masked: string values, dict keys
    that carry one (dynamic keys such as labels or pack names), and numbers whose
    digits are a registered secret. Ordinary schema keys are never touched, because
    values shorter than 8 characters are never registered."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, dict):
        return {_redact_key(k): redact_values(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_values(v) for v in value]
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        # A tool call (id, name, arguments): mask its fields the same way.
        return dataclasses.replace(value, **{f.name: redact_values(getattr(value, f.name))
                                             for f in dataclasses.fields(value)})
    return _redact_number(value)


def redact_messages(messages: list[dict]) -> list[dict]:
    """The conversation as the model may see it, or as it may be stored: every
    registered secret masked in message text, tool results and tool-call arguments.
    The model never needs a secret's value; tools run with their real arguments."""
    return [redact_values(dict(m)) if isinstance(m, dict) else m for m in messages]


def redact_payload(value):
    """Copy a JSON-shaped display payload with every secret masked (see redact_values)."""
    return redact_values(value)


def sanitize(text: str | None, limit: int = _MESSAGE_CAP) -> str:
    """Redact bounded provider diagnostics, then cap their display length."""
    if not text:
        return ""
    text = text[:_PROVIDER_INPUT_CAP].encode("utf-8", errors="replace")[:_PROVIDER_INPUT_CAP].decode("utf-8", errors="ignore")
    spans = _secret_spans(text)
    decoded, mapping = _decoded_view(text)
    if decoded != text:
        for start, end in _secret_spans(decoded):
            if start < end:
                spans.append((mapping[start][0], mapping[end - 1][1]))
    redacted = " ".join(_mask_spans(text, spans).split())
    if len(redacted) > limit:
        redacted = redacted[:limit - 1].rstrip() + "…"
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
    still be checked precisely. ``retry_without_temperature`` is computed by
    the client from the raw, untruncated response (K4) — never from this
    sanitized text — so the F2 retry can be decided precisely.
    """

    def __init__(
        self,
        category: str,
        message: str,
        detail: str = "",
        *,
        status: int = 0,
        retry_without_temperature: bool = False,
    ) -> None:
        message = sanitize(message)
        detail = sanitize(detail) if detail else ""
        super().__init__(message)
        self.category = category
        self.message = message
        self.detail = detail
        self.status = status
        self.retry_without_temperature = retry_without_temperature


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


def extract_error_fields(response) -> dict:
    """``param``/``code`` from an OpenAI-shaped error body, when present (K4).

    Used only to decide the temperature retry precisely from structured
    fields instead of display text; never shown to the user.
    """
    try:
        data = response.json()
    except ValueError:
        return {}
    if isinstance(data, dict):
        err = data.get("error", data)
        if isinstance(err, dict):
            return {"param": err.get("param"), "code": err.get("code")}
    return {}



def looks_like_temperature_rejection(detail: str) -> bool:
    """Text-only fallback: the unsupported wording must refer to temperature."""
    text = (detail or "").lower()
    if "must be between" in text or "out of range" in text:
        return False
    return bool(re.search(
        r"(?:unsupported (?:parameter|value)[: ]{0,3}|unsupported )['\"]?temperature\b"
        r"|\btemperature['\"]?[: ]{0,8}(?:is (?:not supported|unsupported)|unsupported|"
        r"does not support|doesn't support)"
        r"|(?:does not|doesn't) support (?:the )?['\"]?temperature\b",
        text,
    ))


def temperature_rejected(status: int, detail: str, param: str | None, code: str | None) -> bool:
    """Structured fields take precedence over text; unrelated parameters veto."""
    if status != 400:
        return False
    if param is not None or code is not None:
        return param == "temperature" and code in {"unsupported_value", "unsupported_parameter"}
    return looks_like_temperature_rejection(detail)


# F2: "remember that for the rest of the process". Module-level, keyed by the
# provider kind, endpoint and model, so every client instance pointed at the
# same one (across sessions/runs in this process) skips the doomed retry.
#
# K7: two sessions hitting the same endpoint+model concurrently used to both
# lose the race between "ask" and "mark unsupported", so both retried AND
# both printed the warning. A lock per (kind, base_url, model) key serializes
# the check-and-set, and mark_temperature_unsupported() reports back whether
# *this* call was the one that actually flipped it, so only one caller warns.
_unsupported_temperature: set[tuple[str, str, str]] = set()
_temperature_lock = threading.Lock()


def temperature_unsupported(kind: str, base_url: str, model: str) -> bool:
    with _temperature_lock:
        return (kind, base_url, model) in _unsupported_temperature


def mark_temperature_unsupported(kind: str, base_url: str, model: str) -> bool:
    """Record that this provider+model rejected temperature.

    Returns True only for the single call that actually added the entry, so
    callers can gate a one-time warning print on the return value instead of
    every concurrent caller printing it.
    """
    key = (kind, base_url, model)
    with _temperature_lock:
        if key in _unsupported_temperature:
            return False
        _unsupported_temperature.add(key)
        return True


def reset_temperature_memory() -> None:
    """Test-only: clear the process-wide memory of rejected temperatures."""
    with _temperature_lock:
        _unsupported_temperature.clear()


_log_redaction_installed = False
_log_redaction_previous = None


def get_error_log():
    """The path `report_unexpected` writes to, or None when it logs instead."""
    return _error_log_path


def capture_log_state():
    """Snapshot the process-wide logging state `run_service` changes: the
    record factory, whether redaction is installed, and the error-log path."""
    import logging

    return (logging.getLogRecordFactory(), _log_redaction_installed,
            _log_redaction_previous, _error_log_path)


def restore_log_state(state) -> None:
    """Put back a state taken with :func:`capture_log_state`."""
    import logging

    factory, installed, previous, error_log = state
    global _log_redaction_installed, _log_redaction_previous, _error_log_path
    logging.setLogRecordFactory(factory)
    _log_redaction_installed = installed
    _log_redaction_previous = previous
    _error_log_path = error_log


def install_log_redaction() -> None:
    """Redact every log record, including its traceback, before any handler formats it.

    Libraries log on their own (python-telegram-bot logs a crashed handler's traceback,
    and httpx logs request URLs, which for Telegram contain the bot token). A record
    factory sees each record once, whatever logger or handler it goes to.
    """
    global _log_redaction_installed, _log_redaction_previous
    if _log_redaction_installed:
        return
    import logging

    base = logging.getLogRecordFactory()
    _log_redaction_previous = base
    formatter = logging.Formatter()

    def factory(*args, **kwargs):
        record = base(*args, **kwargs)
        # Message, traceback and stack are each handled on their own: a failure in one
        # must not leave another unredacted.
        try:
            message = record.getMessage()
            redacted = redact_secrets(message)
            if redacted != message:
                # Redact inside the args first, so formatters that read record.args (uvicorn's
                # access log) still get the shape they expect.
                args = record.args
                if isinstance(args, tuple):
                    args = tuple(redact_secrets(a) if isinstance(a, str) else a for a in args)
                elif isinstance(args, dict):
                    args = {k: redact_secrets(v) if isinstance(v, str) else v for k, v in args.items()}
                try:
                    clean = redact_secrets(str(record.msg)) % args if args else redact_secrets(str(record.msg))
                except Exception:  # noqa: BLE001
                    clean = None
                if clean is not None and redact_secrets(clean) == clean:
                    record.msg, record.args = redact_secrets(str(record.msg)), args
                else:
                    record.msg, record.args = redacted, ()
        except Exception:  # noqa: BLE001 - logging must never break the caller
            record.msg, record.args = "(log message withheld: it could not be checked for secrets)", ()
        if record.exc_info and record.exc_info[0] is not None:
            try:
                record.exc_text = redact_secrets(formatter.formatException(record.exc_info))
            except Exception:  # noqa: BLE001
                record.exc_text = "(traceback withheld: it could not be checked for secrets)"
            record.exc_info = None
        if record.stack_info:
            try:
                record.stack_info = redact_secrets(record.stack_info)
            except Exception:  # noqa: BLE001
                record.stack_info = None
        return record

    logging.setLogRecordFactory(factory)
    _log_redaction_installed = True
