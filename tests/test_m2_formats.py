import base64
import random
import re
import string
import urllib.parse
import uuid
import pytest
from atlas.providers.errors import sanitize, register_secret, reset_known_secrets

CASES = [
("sk-abcdefgh\n12345678\nijklmnop\n90123456", ["abcdefgh", "12345678", "ijklmnop", "90123456"]),
("api_key=abcd1234\nefgh5678\nijkl9012", ["abcd1234", "efgh5678", "ijkl9012"]),
('<input name="api_key" value="AbCdEf12-AbCdEf12-AbCdEf12">', ["AbCdEf12"]),
(r'{"api_key":"AbCdEf12-AbCdEf12-AbCdEf12"}', ["AbCdEf12"]),
("random AbCdEf12-AbCdEf12-AbCdEf12 end", ["AbCdEf12"]),
("invalid credential 3f2a9c1e-77b4-4d1a-9a0e-5c6b7d8e9f01 for project", ["3f2a9c1e"]),
("upstream said: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY rejected", ["wJalrXUt"]),
("https://user:hunter2Secret99@proxy.example/v1", ["hunter2S"]),
(r'{"api_key":"\u0041bCdEf12-AbCdEf12-AbCdEf12"}', ["AbCdEf12"]),
]
@pytest.mark.parametrize("text,chunks", CASES)
def test_exact_formats(text, chunks):
    out = sanitize(text)
    assert all(c not in out for c in chunks)

def test_registered_encodings():
    reset_known_secrets()
    try:
        for secret in ["plain secret/with+chars", "sk-" + "q"*48]:
            register_secret(secret)
            for encoded in [urllib.parse.quote_plus(secret), ''.join(f'%{b:02X}' for b in secret.encode()), base64.urlsafe_b64encode(secret.encode()).decode()]:
                assert encoded not in sanitize(encoded)
    finally:
        reset_known_secrets()

@pytest.mark.parametrize('seed', range(500))
def test_generated_formats(seed):
    rng = random.Random(seed)
    chunk = lambda n: ''.join(rng.choice(string.ascii_letters + string.digits) for _ in range(n))
    keys = [str(uuid.UUID(int=rng.getrandbits(128))), chunk(8)+'-'+chunk(8)+'-'+chunk(8), chunk(16)+'/'+chunk(12)+'+'+chunk(8)+'=']
    secret = rng.choice(keys)
    formats = [secret, 'api_key='+secret, '<input name="api_key" value="'+secret+'">', urllib.parse.quote(secret, safe=''), ''.join(f'\\u{ord(c):04x}' for c in secret), 'Bearer '+secret[:8]+'\n'+secret[8:]]
    embedded = rng.choice(formats)
    out = sanitize('failed: '+embedded)
    assert '[redacted]' in out
    decoded = urllib.parse.unquote_plus(re.sub(r'\\u([0-9a-fA-F]{4})', lambda m: chr(int(m[1], 16)), out))
    assert secret not in decoded
    for i in range(len(secret)-7):
        assert secret[i:i+8] not in out
        assert secret[i:i+8] not in decoded

def test_unpadded_registered_base64url():
    secret = 'plain words/with+chars!'
    value = base64.urlsafe_b64encode(secret.encode()).decode().rstrip('=')
    reset_known_secrets()
    try:
        register_secret(secret)
        from atlas.providers.errors import _known_secret_snapshot
        assert value in _known_secret_snapshot()
        assert value not in sanitize(value)
    finally:
        reset_known_secrets()


def test_wrapped_value_last_line_followed_by_prose():
    from atlas.providers.errors import sanitize
    out = sanitize("Invalid credential api_key=abcd1234\nefgh5678\nijkl9012 for this project")
    for chunk in ("abcd1234", "efgh5678", "ijkl9012"):
        assert chunk not in out
    assert out.endswith("for this project")


def test_ordinary_line_after_credential_survives():
    from atlas.providers.errors import sanitize
    out = sanitize("api_key=abcd1234efgh5678\nPlease check your settings and retry")
    assert "Please check your settings and retry" in out
