"""Credential field names, including compounds and camelCase, mask the whole value."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from atlas.config import Settings
from atlas.job_approvals import request
from atlas.providers.errors import mask_everything, sensitive_field

CREDENTIALS = [
    "secret_key",
    "secret_access_key",
    "aws_secret_access_key",
    "aws_secret_key",
    "signing_key",
    "access_key",
    "passphrase",
    "passwords",
    "secrets",
    "tokens",
    "cookies",
    "refreshToken",
    "clientSecret",
    "dbPassword",
    "authToken",
    "sessionCookie",
    "encryption_key",
    "DBPassword",
    "JWTToken",
    "access_tokens",
]

ORDINARY = [
    "token_count",
    "password_hint",
    "keyboard",
    "my_key",
    "primary_key",
    "path",
    "note",
    "city",
    "max_tokens",
    "maxTokens",
    "input_tokens",
    "output_tokens",
    "completion_tokens",
    "max_completion_tokens",
]


@pytest.mark.parametrize("name", CREDENTIALS)
def test_a_credential_name_matches(name: str) -> None:
    assert sensitive_field(name)


@pytest.mark.parametrize("name", ORDINARY)
def test_an_ordinary_name_stays_ordinary(name: str) -> None:
    assert not sensitive_field(name)


def test_an_inline_compound_label_hides_the_value() -> None:
    masked = mask_everything("refresh_token=cranberry! client_secret=cranberry!")
    assert "cranberry" not in masked
    assert "refresh_token=[redacted]" in masked
    assert "client_secret=[redacted]" in masked


def test_an_ordinary_inline_label_stays() -> None:
    text = "token_count=forty password_hint=fruit my_key=ordinary keyboard=qwerty primary_key=id"
    assert mask_everything(text) == text


def test_stored_credential_names_are_masked_and_a_wordlist_path_stays(tmp_path: Path) -> None:
    settings = Settings(workspace=tmp_path, state_dir=tmp_path / "state")
    wordlist = "/Users/ada/project123/wordlist.txt"
    args = {name: "cranberry!" for name in CREDENTIALS}
    args["secrets"] = {"db": "cranberry!"}
    args.update({name: "kept" for name in ORDINARY})
    request(settings, "learned_call", args, "confirm", 30)
    request(settings, "security_ffuf", {"wordlist": wordlist, "url": "https://example.com/a"}, "confirm", 30)
    import sqlite3
    from contextlib import closing

    db_path = settings.state_dir / "approvals.db"
    raw = db_path.read_bytes().decode("utf-8", errors="ignore")
    with closing(sqlite3.connect(db_path)) as conn:
        records = [
            json.loads(r[0])
            for r in conn.execute("SELECT data FROM approvals ORDER BY created ASC").fetchall()
        ]
    stored = records[0]["args"]
    for name in CREDENTIALS:
        assert stored[name] == "[redacted]", name
    for name in ORDINARY:
        assert stored[name] == "kept", name
    assert "cranberry" not in raw
    assert records[1]["args"]["wordlist"] == wordlist


@pytest.mark.parametrize("text", [
    "Invalid value for 'max_tokens': 8192 is greater than the maximum 4096",
    '{"max_tokens": 4096, "input_tokens": 12000, "output_tokens": 500}',
    "x-ratelimit-remaining-tokens: 50000",
    "- Cookies: prefers oatmeal raisin",
    "Managing secrets: see docs/SECURITY.md",
])
def test_ordinary_counts_and_prose_are_not_hidden(text: str) -> None:
    assert mask_everything(text) == text


def test_a_credential_plural_label_hides_the_value() -> None:
    masked = mask_everything("access_tokens=cranberry! refresh_tokens: blueberry! max_tokens=4096")
    assert "cranberry" not in masked and "blueberry" not in masked
    assert "max_tokens=4096" in masked
