"""K1: the sanitizer catches every credential format from the second fix round.

Covers the exact repros from the brief, plus a property-style sweep: many
generated keys of each recognized format, inside random surrounding text,
must never appear in the sanitized output — not even an 8-character window
of one — while legitimate model names are left alone.
"""
from __future__ import annotations

import random
import re
import urllib.parse
import string

import pytest

from atlas.providers.errors import register_secret, reset_known_secrets, sanitize


@pytest.fixture(autouse=True)
def _clean_known_secrets():
    reset_known_secrets()
    yield
    reset_known_secrets()


# ---------------------------------------------------------------------------
# The exact repros from the brief.
# ---------------------------------------------------------------------------


def test_google_gemini_key_with_hyphen_and_underscore() -> None:
    out = sanitize("AIzaSyA-bCdEfGhI_jKlMnOpQ-rStUvWxYz0123")
    assert "AIzaSyA" not in out
    assert "[redacted]" in out


def test_labeled_google_key() -> None:
    out = sanitize("key=AIzaSy_abcdefgh-ijklmnop_qrstuvwx-yz12")
    assert "AIzaSy_abcdefgh" not in out
    assert "[redacted]" in out


def test_form_body_api_key() -> None:
    out = sanitize("api_key=" + "AbCdEf12-" * 50)
    assert "AbCdEf12" not in out


def test_form_body_api_key_with_trailing_field() -> None:
    out = sanitize("api_key=AbCdEf12-AbCdEf12-AbCdEf12-AbCdEf12&foo=bar")
    assert "AbCdEf12" not in out
    assert "foo=bar" in out  # only the sensitive field is touched


def test_url_query_api_key() -> None:
    out = sanitize("https://example.invalid/?api_key=AbCdEf12-AbCdEf12-AbCdEf12")
    assert "AbCdEf12" not in out
    assert "https://example.invalid/?api_key=" in out


@pytest.mark.parametrize("separator", ["\n", " "])
def test_key_split_by_whitespace(separator) -> None:
    # N5: only newline wrapping is inferred. An actual registered credential
    # remains protected verbatim even when its literal value contains spaces.
    secret = separator.join("sk-abc def ghi jkl mno pqr stu vwx yz012345".split())
    if separator == " ":
        register_secret(secret)
    out = sanitize(secret)
    for chunk in ("abc", "def", "ghi", "jkl", "mno", "pqr", "stu", "vwx", "yz012345"):
        assert chunk not in out
    assert "[redacted]" in out


def test_bearer_trailing_chunks_are_redacted() -> None:
    out = sanitize("Authorization: Bearer abcdefgh ijklmnop qrstuvwx")
    for chunk in ("abcdefgh", "ijklmnop", "qrstuvwx"):
        assert chunk not in out
    assert "[redacted]" in out


def test_long_key_is_capped_after_redaction_not_before() -> None:
    out = sanitize("api_key=" + "AbCdEf12-" * 50)
    assert "AbCdEf12" not in out
    assert len(out) < 50  # fully redacted, well under the old 291-char leak


# ---------------------------------------------------------------------------
# K1.1: the actually-configured credential, in forms no shape-based regex
# can promise to catch, is still redacted because its exact value (and its
# URL-encoded / base64 forms) is registered.
# ---------------------------------------------------------------------------


def test_registered_secret_redacted_verbatim() -> None:
    register_secret("totally-unshaped-secret-value")
    out = sanitize("oops: totally-unshaped-secret-value leaked")
    assert "totally-unshaped-secret-value" not in out
    assert "[redacted]" in out


def test_registered_secret_redacted_url_encoded() -> None:
    register_secret("a secret/with+chars")
    import urllib.parse

    encoded = urllib.parse.quote("a secret/with+chars", safe="")
    out = sanitize(f"token in url: {encoded}")
    assert encoded not in out


def test_registered_secret_redacted_base64() -> None:
    import base64

    register_secret("plain-secret-value")
    b64 = base64.b64encode(b"plain-secret-value").decode()
    out = sanitize(f"encoded: {b64}")
    assert b64 not in out


# ---------------------------------------------------------------------------
# Legitimate model names must survive.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name", ["gpt-5-mini", "claude-sonnet-5-5-20260101", "llama3.2:latest"]
)
def test_legitimate_model_names_pass_through(name: str) -> None:
    assert sanitize(f"Using model {name} for this request.") == f"Using model {name} for this request."


# ---------------------------------------------------------------------------
# Property-style sweep: many generated keys of each format, inside random
# surrounding text.
# ---------------------------------------------------------------------------

_ALPHABET = string.ascii_letters + string.digits
_URLSAFE = string.ascii_letters + string.digits + "-_"


def _random_chunk(rng: random.Random, n: int, alphabet: str = _ALPHABET) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _windows(s: str, size: int = 8):
    return {s[i : i + size] for i in range(0, max(0, len(s) - size + 1))}


def _random_sentence(rng: random.Random) -> str:
    words = ["please", "retry", "the", "request", "failed", "because", "of", "this", "oops", "see"]
    return " ".join(rng.choice(words) for _ in range(rng.randint(2, 6)))


def _key_generators(rng: random.Random):
    # Each generator returns (secret, embedded) — ``secret`` is the part
    # that must never leak (and must have no leaked 8-char window of it);
    # ``embedded`` is how it actually shows up in provider text (a labeled
    # key keeps its non-secret label, e.g. "api_key=", which is expected to
    # survive — only the value is secret).
    def _plain(prefix: str, n: int) -> tuple[str, str]:
        secret = prefix + _random_chunk(rng, n, _URLSAFE)
        return secret, secret

    def _jwt() -> tuple[str, str]:
        secret = (
            "eyJ" + _random_chunk(rng, 20, _URLSAFE) + "." + _random_chunk(rng, 20, _URLSAFE)
            + "." + _random_chunk(rng, 20, _URLSAFE)
        )
        return secret, secret

    def _generic() -> tuple[str, str]:
        secret = _random_chunk(rng, 32, string.ascii_lowercase + string.digits)
        return secret, secret

    def _labeled() -> tuple[str, str]:
        value = _random_chunk(rng, 40, _URLSAFE)
        return value, f"api_key={value}"

    return {
        "aiza": lambda: _plain("AIza", 35),
        "sk": lambda: _plain("sk-", 48),
        "sk-proj": lambda: _plain("sk-proj-", 48),
        "sk-ant": lambda: _plain("sk-ant-", 48),
        "xai": lambda: _plain("xai-", 40),
        "gsk": lambda: _plain("gsk_", 48),
        "hf": lambda: _plain("hf_", 36),
        "ghp": lambda: _plain("ghp_", 36),
        "gho": lambda: _plain("gho_", 36),
        "jwt": _jwt,
        # Generic, unlabeled, unprefixed high-entropy blob: the catch-all.
        "generic": _generic,
        # Labeled with a sensitive field name, in query-string shape.
        "labeled": _labeled,
    }


@pytest.mark.parametrize("fmt_seed", list(range(30)))
def test_property_many_generated_keys_never_leak(fmt_seed: int) -> None:
    rng = random.Random(fmt_seed)
    generators = _key_generators(rng)
    fmt = list(generators.keys())[fmt_seed % len(generators)]
    secret, embedded = generators[fmt]()
    surrounding = f"{_random_sentence(rng)} {embedded} {_random_sentence(rng)}"
    out = sanitize(surrounding)

    assert '[redacted]' in out
    decoded = urllib.parse.unquote_plus(re.sub(r'\\u([0-9a-fA-F]{4})', lambda m: chr(int(m[1], 16)), out))
    assert secret not in decoded
    assert secret not in out
    for window in _windows(secret):
        assert window not in decoded
        assert window not in out, f"format={fmt!r} window={window!r} leaked in {out!r}"

    # Legitimate model names survive even right next to a redacted key.
    model_text = sanitize(f"model gpt-5-mini failed: {embedded}")
    assert "[redacted]" in model_text
    assert "gpt-5-mini" in model_text
    assert secret not in model_text
    decoded_model = urllib.parse.unquote_plus(re.sub(r'\\u([0-9a-fA-F]{4})', lambda m: chr(int(m[1], 16)), model_text))
    assert secret not in decoded_model
    assert all(window not in decoded_model for window in _windows(secret))
