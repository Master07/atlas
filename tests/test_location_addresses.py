"""A web address kept as a location still hides the query, the fragment and a password."""
from __future__ import annotations

import json
from pathlib import Path

from atlas.config import Settings
from atlas.job_approvals import request
from atlas.providers.errors import mask_location_text

SIG = "https://api.example.com/v1/items?sig=AbCd1234/EfGh5678/IjKl9012"
TOKENS = "https://api.example.com/v1/items?refresh_token=cranberry!&client_secret=cranberry!"
BARE = "user:pass@example.com/path"
RELATIVE = "//user:pass@example.com/path"
ORDINARY = "https://example.com/a/b?page=2"


def test_a_query_hides_a_slash_split_token() -> None:
    masked = mask_location_text(SIG)
    assert masked.startswith("https://api.example.com/v1/items?")
    assert "AbCd1234" not in masked
    assert "EfGh5678" not in masked
    assert "IjKl9012" not in masked


def test_a_query_hides_credential_parameters_whole() -> None:
    masked = mask_location_text(TOKENS)
    assert "cranberry" not in masked
    assert "refresh_token=[redacted]" in masked
    assert "client_secret=[redacted]" in masked


def test_a_schemeless_password_and_a_protocol_relative_one_are_masked() -> None:
    assert mask_location_text(BARE) == "[redacted]@example.com/path"
    assert mask_location_text(RELATIVE) == "//[redacted]@example.com/path"


def test_an_ordinary_address_is_kept() -> None:
    assert mask_location_text(ORDINARY) == ORDINARY
    assert mask_location_text("https://user:pass@example.com/path?page=2") == (
        "https://[redacted]@example.com/path?page=2"
    )


def test_a_stored_web_fetch_address_hides_the_query_and_the_password(tmp_path: Path) -> None:
    settings = Settings(workspace=tmp_path, state_dir=tmp_path / "state")
    request(settings, "web_fetch", {"url": SIG}, "confirm", 30)
    request(settings, "web_fetch", {"url": TOKENS}, "confirm", 30)
    request(settings, "web_fetch", {"url": BARE}, "confirm", 30)
    request(settings, "web_fetch", {"url": RELATIVE}, "confirm", 30)
    request(settings, "web_fetch", {"url": ORDINARY}, "confirm", 30)
    import sqlite3
    from contextlib import closing

    db_path = settings.state_dir / "approvals.db"
    text = db_path.read_bytes().decode("utf-8", errors="ignore")
    with closing(sqlite3.connect(db_path)) as conn:
        rows = [
            json.loads(r[0])
            for r in conn.execute("SELECT data FROM approvals ORDER BY created ASC").fetchall()
        ]
    stored = [row["args"]["url"] for row in rows]
    assert stored[0].startswith("https://api.example.com/v1/items?")
    assert "AbCd1234" not in text
    assert "EfGh5678" not in text
    assert "IjKl9012" not in text
    assert "cranberry" not in text
    assert "user:pass" not in text
    assert "pass@" not in text
    assert ORDINARY in stored


def test_a_windows_path_with_an_at_sign_is_kept() -> None:
    for path in (
        r"C:\Users\ada\shots\hero@2x.png",
        r"C:\Users\ada\app\node_modules\@types\node\index.d.ts",
    ):
        assert mask_location_text(path) == path


def test_a_fragment_credential_is_hidden() -> None:
    for url in (
        "https://app.example.com/callback#refreshToken=cranberry!&clientSecret=blueberry!",
        "https://app.example.com/cb?state=1#refreshToken=cranberry!",
    ):
        masked = mask_location_text(url)
        assert "cranberry" not in masked and "blueberry" not in masked
        assert masked.startswith("https://app.example.com/c")


def test_a_schemeless_address_with_a_password_hides_its_query() -> None:
    masked = mask_location_text(
        "user:pass@example.com/path?sig=AbCd1234/EfGh5678/IjKl9012&refreshToken=cranberry!"
    )
    assert masked.startswith("[redacted]@example.com/path?")
    assert "AbCd1234" not in masked and "cranberry" not in masked
    assert "cranberry" not in mask_location_text("user:pass@example.com/p#refreshToken=cranberry!")


def test_a_question_mark_or_hash_inside_a_password_is_still_masked() -> None:
    for url in ("user:p?ss@example.com/path", "user:p#ss@example.com/path", "//user:p?ss@example.com/path"):
        masked = mask_location_text(url)
        assert "p?ss" not in masked and "p#ss" not in masked
        assert masked.endswith("[redacted]@example.com/path")


def test_a_route_query_inside_the_fragment_after_a_query_is_masked() -> None:
    masked = mask_location_text("https://app.example.com/?lang=en#/cb?refreshToken=cranberry!")
    assert "cranberry" not in masked
    assert masked.startswith("https://app.example.com/?lang=en#/cb?refreshToken=")
