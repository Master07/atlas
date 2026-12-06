from __future__ import annotations

import json
import os
import stat
import threading
import time
from pathlib import Path

import pytest

from atlas.approvals import Confirmation
from atlas.config import Settings
from atlas.job_approvals import complete_pending, get, list_pending, request, resolve, status, wait


def make_settings(tmp_path: Path) -> Settings:
    return Settings(workspace=tmp_path, state_dir=tmp_path / "state")


def test_request_is_pending_and_redacts_args(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    secret = "sk-" + ("d" * 24)
    approval_id = request(
        settings, "fs_write", {"path": "notes.txt", "content": secret}, "confirm", 30
    )
    pending = list_pending(settings)
    assert [r["id"] for r in pending] == [approval_id]
    assert pending[0]["tool"] == "fs_write"
    assert pending[0]["args"]["path"] == "notes.txt"
    db_path = settings.state_dir / "approvals.db"
    stored = db_path.read_bytes().decode("utf-8", errors="ignore")
    assert secret not in stored
    assert "[redacted]" in stored
    assert "notes.txt" in stored


def test_resolve_allows_and_is_idempotent(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    approval_id = request(settings, "fs_write", {}, "r", 30)
    assert resolve(settings, approval_id, "allow") is True
    assert status(settings, approval_id) == "allow"
    assert resolve(settings, approval_id, "allow") is False
    assert list_pending(settings) == []


def test_resolve_unknown_is_false(tmp_path: Path) -> None:
    assert resolve(make_settings(tmp_path), "missing", "deny") is False


def test_invalid_decision_raises(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        resolve(make_settings(tmp_path), "x", "maybe")


def test_wait_returns_when_resolved(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    approval_id = request(settings, "fs_write", {}, "r", 5)

    def approve() -> None:
        time.sleep(0.05)
        resolve(settings, approval_id, "allow")

    thread = threading.Thread(target=approve)
    thread.start()
    assert wait(settings, approval_id, 2, poll=0.02) == "allow"
    thread.join(timeout=5)


def test_wait_expires(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    approval_id = request(settings, "fs_write", {}, "r", 0.2)
    assert wait(settings, approval_id, 0.3, poll=0.05) == "expired"
    assert status(settings, approval_id) == "expired"


def test_job_confirm_true_when_approved(monkeypatch, tmp_path: Path) -> None:
    from atlas import scheduler

    settings = Settings(workspace=tmp_path, state_dir=tmp_path / "state", approval_timeout=5)
    monkeypatch.setattr(scheduler, "queue_wait", lambda *args, **kwargs: "allow")
    confirmation = Confirmation(tool="fs_write", question="q", args={"path": "x"}, reason="r")
    assert scheduler.job_confirm(settings, confirmation) is True


def test_job_confirm_false_when_denied(monkeypatch, tmp_path: Path) -> None:
    from atlas import scheduler

    settings = Settings(workspace=tmp_path, state_dir=tmp_path / "state", approval_timeout=5)
    monkeypatch.setattr(scheduler, "queue_wait", lambda *args, **kwargs: "deny")
    confirmation = Confirmation(tool="fs_write", question="q", args={}, reason="r")
    assert scheduler.job_confirm(settings, confirmation) is False


def test_a_scheduled_write_and_a_message_show_every_value(monkeypatch, tmp_path: Path) -> None:
    """The job card carries each argument. The activity log still stores shapes only."""
    import json

    from atlas import scheduler
    from atlas.audit import read
    from atlas.job_approvals import get, list_pending

    monkeypatch.setattr(scheduler, "build_client", lambda *a, **k: None)
    monkeypatch.setattr(scheduler, "deliver", lambda *_a, **_k: False)
    monkeypatch.setattr(scheduler, "queue_wait", lambda *_a, **_k: "deny")
    workspace = Path("/work")
    settings = Settings(workspace=workspace, state_dir=tmp_path / "state", job_approvals=True)
    settings.approval_timeout = 30
    settings.policy.include_cwd = False
    target = str(workspace / "report.txt")
    content = "the quarterly numbers"
    scheduler._job_agent(settings, "Morning notes")._execute("fs_write", {
        "path": target, "content": content, "overwrite": False,
    })
    write = list_pending(settings)[-1]
    assert write["args"]["path"] == target
    assert write["args"]["content"] == content
    assert write["args"]["overwrite"] is False

    scheduler.job_confirm(settings, Confirmation(
        tool="imessage_send",
        question="Send a Messages text to Ada?",
        args={"to": "Ada", "text": "meet at the station\nbring the notes", "service": "auto"},
        reason="requires confirmation",
    ))
    message = list_pending(settings)[-1]
    assert message["tool"] == "imessage_send"
    assert message["args"]["to"] == "Ada"
    assert message["args"]["text"] == "meet at the station\nbring the notes"
    assert message["args"]["service"] == "auto"

    secret = "sk-" + ("c" * 24)
    scheduler.job_confirm(settings, Confirmation(
        tool="fs_write",
        question="Save this text?",
        args={"path": target, "content": secret, "overwrite": True},
        reason="requires confirmation",
    ))
    masked = get(settings, list_pending(settings)[-1]["id"])
    dumped = json.dumps(masked["args"])
    assert secret not in dumped
    assert masked["args"]["content"] == "[redacted]"
    assert masked["args"]["path"] == target
    assert masked["args"]["overwrite"] is True

    log = (settings.state_dir / "audit.jsonl").read_text(encoding="utf-8")
    assert content not in log
    assert secret not in log
    assert "<str:" in log
    logged = [row for row in read(settings, limit=20) if row.get("tool") == "fs_write"]
    assert logged
    assert all(isinstance(value, str) and value.startswith("<") for value in logged[0]["args"].values())


# A password written into a settings file, and a command that carries a token
# and a user:pass address. Neither is an Atlas-registered credential.
ENV_LINE = "password=cranberry!\n"
CURL = "curl -H 'Authorization: Bearer corp-token-99887766' https://user:pass@host/sync"
CLEAR = ("cranberry", "corp-token-99887766", "user:pass@")
VISIBLE = "the quarterly numbers"


def _legacy_file(settings: Settings) -> Path:
    return settings.state_dir / "job_approvals.json"


def _db_file(settings: Settings) -> Path:
    return settings.state_dir / "approvals.db"


def _db_text(settings: Settings) -> str:
    return _db_file(settings).read_bytes().decode("utf-8", errors="ignore")


def _db_rows(settings: Settings) -> list[dict]:
    import sqlite3
    from contextlib import closing

    with closing(sqlite3.connect(_db_file(settings))) as conn:
        return [
            json.loads(row[0])
            for row in conn.execute("SELECT data FROM approvals ORDER BY created ASC").fetchall()
        ]


def _no_clear_secrets(text: str) -> None:
    for secret in CLEAR:
        assert secret not in text, secret


def test_stored_job_values_mask_passwords_tokens_and_addresses(tmp_path, monkeypatch) -> None:
    """A waiting card keeps values, but not a password, a bearer token or user:pass.

    The file, the approvals list and the event stream all show the same masked
    text. After the answer, the file keeps shapes only.
    """
    from fastapi.testclient import TestClient

    from atlas.interfaces.web import build_app

    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    settings = make_settings(tmp_path)

    class Runner:
        def run(self, text, **kwargs):
            return "ok"

        def reset(self):
            pass

    app = build_app(settings, runner=Runner())
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    auth = {"Authorization": "Bearer " + app.state.auth.token}
    approval_id = request(
        settings,
        "fs_write",
        {"path": "/work/service.env", "content": ENV_LINE, "command": CURL},
        "confirm",
        30,
        preview=ENV_LINE,
        extra={"question": CURL, "note": ENV_LINE, "job_name": "Morning notes"},
    )
    stored = _db_text(settings)
    _no_clear_secrets(stored)
    assert "[redacted]" in stored
    assert "/work/service.env" in stored

    listed = client.get("/api/approvals", headers=auth)
    assert listed.status_code == 200, listed.text
    _no_clear_secrets(listed.text)
    card = next(row for row in listed.json()["jobs"] if row["id"] == approval_id)
    on_disk = next(row for row in _db_rows(settings) if row["id"] == approval_id)
    assert card["args"] == on_disk["args"]
    assert card["preview"] == on_disk["preview"]
    assert card["question"] == on_disk["question"]

    streamed = json.dumps([event for event in app.state.bus.ring if event["kind"] == "approval"])
    _no_clear_secrets(streamed)
    assert approval_id in streamed

    assert resolve(settings, approval_id, "deny") is True
    after = _db_text(settings)
    _no_clear_secrets(after)
    record = get(settings, approval_id)
    assert record["status"] == "deny"
    assert record["args"]["path"].startswith("<str:")
    assert record["args"]["content"].startswith("<")
    assert "preview" not in record
    assert "question" not in record
    assert "note" not in record
    assert "service.env" not in after


def _arm(settings: Settings, timeout: float = 30) -> str:
    return request(
        settings,
        "fs_write",
        {"path": "/work/service.env", "content": VISIBLE},
        "confirm",
        timeout,
        preview=VISIBLE + " in full",
        extra={"question": "Write " + VISIBLE + "?", "content": VISIBLE, "job_name": "Morning notes"},
    )


def _expire(settings: Settings, approval_id: str) -> None:
    import atlas.job_approvals as jobs
    jobs._mutate(
        settings,
        lambda records: [record.update(expires=0) for record in records if record.get("id") == approval_id],
    )


def _assert_only_shapes(settings: Settings, approval_id: str) -> None:
    record = get(settings, approval_id)
    assert record is not None
    assert record["status"] != "pending"
    text = _db_text(settings)
    assert VISIBLE not in text
    assert record["args"]["content"].startswith("<str:")
    assert record["args"]["path"].startswith("<str:")
    assert "preview" not in record
    assert "question" not in record
    assert "content" not in record
    assert record["job_name"] == "Morning notes"


@pytest.mark.parametrize("path", [
    "allowed",
    "denied",
    "allowed_by_the_checker",
    "denied_by_the_checker",
    "withdrawn",
    "expired_while_waiting",
    "expired_noticed_when_allowing",
    "expired_noticed_when_denying",
    "expired_noticed_when_listed",
    "expired_noticed_when_waiting",
    "expired_noticed_when_another_card_is_asked",
])
def test_values_leave_the_file_once_the_card_is_not_waiting(path: str, tmp_path: Path) -> None:
    """Every way a card stops waiting replaces its values with shapes."""
    settings = make_settings(tmp_path)
    approval_id = _arm(settings)
    assert VISIBLE in _db_text(settings)
    if path == "allowed":
        assert resolve(settings, approval_id, "allow") is True
    elif path == "denied":
        assert resolve(settings, approval_id, "deny") is True
    elif path == "allowed_by_the_checker":
        assert complete_pending(settings, approval_id, "allow") == "ok"
    elif path == "denied_by_the_checker":
        assert complete_pending(settings, approval_id, "deny") == "ok"
    elif path == "withdrawn":
        assert wait(settings, approval_id, 5, poll=0.01, cancelled=lambda: True) == "withdrawn"
    elif path == "expired_while_waiting":
        assert wait(settings, approval_id, 0.2, poll=0.05) == "expired"
    elif path == "expired_noticed_when_allowing":
        _expire(settings, approval_id)
        assert resolve(settings, approval_id, "allow") is False
    elif path == "expired_noticed_when_denying":
        _expire(settings, approval_id)
        assert complete_pending(settings, approval_id, "deny") == "stale"
    elif path == "expired_noticed_when_listed":
        _expire(settings, approval_id)
        assert list_pending(settings) == []
    elif path == "expired_noticed_when_waiting":
        _expire(settings, approval_id)
        assert wait(settings, approval_id, 0.2, poll=0.05) == "expired"
    elif path == "expired_noticed_when_another_card_is_asked":
        _expire(settings, approval_id)
        request(settings, "fs_write", {"path": "other.txt", "content": "still waiting"}, "confirm", 30)
        assert "still waiting" in _db_text(settings)
    else:
        raise AssertionError(path)
    _assert_only_shapes(settings, approval_id)


def test_the_approval_file_is_readable_only_by_its_owner(tmp_path: Path, monkeypatch) -> None:
    """The unified approval DB is created and kept owner-only (0o600)."""
    import atlas.job_approvals as jobs

    seen: dict[str, int] = {}
    real_open = os.open

    def spy_open(file, flags, *args, **kwargs):
        fd = real_open(file, flags, *args, **kwargs)
        if os.path.basename(os.fspath(file)) == "approvals.db" and os.name != "nt":
            seen["created"] = stat.S_IMODE(os.fstat(fd).st_mode)
        return fd

    monkeypatch.setattr(os, "open", spy_open)
    previous = os.umask(0o022)
    try:
        request(make_settings(tmp_path), "fs_write", {"path": "notes.txt"}, "confirm", 30)
    finally:
        os.umask(previous)
    if os.name == "nt":
        pytest.skip("Windows does not use POSIX permission bits")
    path = tmp_path / "state" / "approvals.db"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert seen["created"] == 0o600
    assert jobs.JOB_APPROVALS_FILENAME == "job_approvals.json"


def test_a_structured_credential_is_masked_and_an_ordinary_field_is_kept(tmp_path: Path) -> None:
    """A password or token inside a dict is masked whole, including in a list and in extra.

    A short note and a job name stay as written. This tool does not name
    path as a location, and the strong masker leaves this short path as written.
    """
    settings = make_settings(tmp_path)
    request(
        settings,
        "learned_call",
        {
            "password": "cranberry!",
            "path": "/work/report.txt",
            "note": "bring the notes",
            "rows": [
                {"password": "cranberry!", "name": "Ada"},
                {"note": "still ordinary", "city": "Paris"},
            ],
            "secret": {"plain": "cranberry!", "hint": "the fruit"},
        },
        "confirm",
        30,
        extra={
            "job_name": "Morning notes",
            "context": {"token": "corp-token-99887766", "city": "Paris"},
            "passwd": "cranberry!",
            "cookie": "session-crumb",
            "private_key": "begin-private",
            "api_key": "corp-token-99887766",
            "authorization": "Bearer corp-token-99887766",
            "Api-Key": "still-secret",
            "Private-Key": "begin-private",
        },
    )
    text = _db_text(settings)
    for secret in ("cranberry", "corp-token-99887766", "session-crumb", "begin-private", "still-secret"):
        assert secret not in text, secret
    record = _db_rows(settings)[0]
    assert record["args"]["password"] == "[redacted]"
    assert record["args"]["secret"] == "[redacted]"
    assert record["args"]["path"] == "/work/report.txt"
    assert record["args"]["note"] == "bring the notes"
    assert record["args"]["rows"][0] == {"password": "[redacted]", "name": "Ada"}
    assert record["args"]["rows"][1] == {"note": "still ordinary", "city": "Paris"}
    assert record["context"]["token"] == "[redacted]"
    assert record["context"]["city"] == "Paris"
    assert record["passwd"] == "[redacted]"
    assert record["cookie"] == "[redacted]"
    assert record["private_key"] == "[redacted]"
    assert record["api_key"] == "[redacted]"
    assert record["authorization"] == "[redacted]"
    assert record["Api-Key"] == "[redacted]"
    assert record["Private-Key"] == "[redacted]"
    assert record["job_name"] == "Morning notes"


def test_a_file_path_stays_and_other_text_follows_the_strong_masker(tmp_path: Path) -> None:
    """fs_write's path is a location, so it is stored as written.

    A file name, a sentence and the preview are not location arguments, so
    they follow the strong masker. A password, a bearer token, a user:pass
    address, a key shape and a registered secret are masked.
    """
    from atlas.providers.errors import mask_everything, register_secret, reset_known_secrets

    path = "/Users/ada/Documents/Q3-2024/report.txt"
    filename = "Q3-2024-quarterly-report.txt"
    sentence = "Notes from 2024-03-15 about the Q3-2024-quarterly-report file."
    key = "AbCdEf12AbCdEf12AbCdEf12"
    registered = "registered-secret-value"
    both = f"password=cranberry! see {path}"
    preview = f"{sentence} {path}"
    reset_known_secrets()
    register_secret(registered)
    try:
        settings = make_settings(tmp_path)
        request(
            settings,
            "fs_write",
            {
                "path": path,
                "name": filename,
                "note": sentence,
                "content": "password=cranberry!",
                "header": "Authorization: Bearer corp-token-99887766",
                "url": "https://user:pass@host/sync",
                "blob": key,
                "echo": f"the value is {registered} today",
                "both": both,
            },
            "confirm",
            30,
            preview=preview,
        )
        text = _db_text(settings)
    finally:
        reset_known_secrets()
    record = _db_rows(settings)[0]
    assert record["args"]["path"] == path
    assert record["args"]["name"] == mask_everything(filename)
    assert record["args"]["note"] == mask_everything(sentence)
    assert record["args"]["both"] == mask_everything(both)
    assert record["preview"] == mask_everything(preview)
    assert filename not in text
    for secret in ("cranberry", "corp-token-99887766", "user:pass@", key, registered):
        assert secret not in text, secret
    assert "[redacted]" in text


def test_a_location_is_kept_and_every_other_string_follows_the_strong_masker(tmp_path: Path) -> None:
    """A path stays only when it is that tool's location argument.

    The same characters in the file's contents follow the strong masker.
    A location that holds a password, a registered secret or a key shape
    is still masked.
    """
    from atlas.providers.errors import mask_everything, register_secret, reset_known_secrets

    slashy = "abcd/efgh/ijkl/2024/mnopqr"
    numbered = "/Users/ada/project123/report.txt"
    dated = "/Users/ada/Documents/Q3-2024/report.txt"
    key = "AbCdEf12AbCdEf12AbCdEf12"
    registered = "registered-secret-value-99"
    reset_known_secrets()
    register_secret(registered)
    try:
        settings = make_settings(tmp_path)
        request(
            settings, "fs_write",
            {"path": numbered, "content": slashy},
            "confirm", 30,
        )
        request(
            settings, "fs_write",
            {"path": dated, "content": dated},
            "confirm", 30,
        )
        request(
            settings, "fs_write",
            {
                "path": f"/srv/password=x/{registered}/notes.txt",
                "content": "notes",
            },
            "confirm", 30,
        )
        request(
            settings, "fs_write",
            {"path": f"/Users/ada/{key}/report.txt", "content": "notes"},
            "confirm", 30,
        )
        saved = _db_rows(settings)
    finally:
        reset_known_secrets()
    assert saved[0]["args"]["path"] == numbered
    assert saved[0]["args"]["content"] == mask_everything(slashy)
    assert slashy not in saved[0]["args"]["content"]
    assert saved[1]["args"]["path"] == dated
    assert saved[1]["args"]["content"] == mask_everything(dated)
    assert saved[1]["args"]["content"] != dated
    held = saved[2]["args"]["path"]
    assert "password=x" not in held
    assert registered not in held
    shaped = saved[3]["args"]["path"]
    assert key not in shaped
    assert shaped.startswith("/Users/ada/")
    assert shaped.endswith("/report.txt")
    text = _db_text(settings)
    assert registered not in text
    assert key not in text
    assert "password=x" not in text


def test_a_legacy_approval_file_is_masked_tightened_and_saved(tmp_path: Path) -> None:
    """Legacy records saved in job_approvals.json are cleaned and migrated into approvals.db on read."""
    settings = make_settings(tmp_path)
    path = _legacy_file(settings)
    path.parent.mkdir(parents=True)
    later = time.time() + 3600
    path.write_text(json.dumps([
        {
            "id": "old-deny",
            "tool": "fs_write",
            "surface": "schedule",
            "reason": "confirm",
            "status": "deny",
            "args": {"path": "/secret/place.txt", "content": "the quarterly numbers"},
            "preview": "the quarterly numbers in full",
            "question": "Write the quarterly numbers?",
            "created": "2020-01-01T00:00:00",
            "expires": later,
        },
        {
            "id": "old-wait",
            "tool": "fs_write",
            "surface": "schedule",
            "reason": "confirm",
            "status": "pending",
            "args": {"password": "cranberry!", "path": "/work/report.txt"},
            "preview": "password=cranberry!",
            "created": "2020-01-01T00:00:00",
            "expires": later,
            "job_name": "Morning notes",
        },
    ]), encoding="utf-8")
    os.chmod(path, 0o644)
    pending = list_pending(settings)
    assert [row["id"] for row in pending] == ["old-wait"]
    legacy_text = path.read_text(encoding="utf-8")
    assert "cranberry" not in legacy_text
    assert "the quarterly numbers" not in legacy_text
    db_text = _db_text(settings)
    assert "cranberry" not in db_text
    assert "the quarterly numbers" not in db_text
    saved = _db_rows(settings)
    denied = next(row for row in saved if row["id"] == "old-deny")
    waiting = next(row for row in saved if row["id"] == "old-wait")
    assert denied["status"] == "deny"
    assert "preview" not in denied
    assert "question" not in denied
    assert denied["args"]["content"].startswith("<str:")
    assert denied["args"]["path"].startswith("<str:")
    assert waiting["status"] == "pending"
    assert waiting["args"]["password"] == "[redacted]"
    assert waiting["args"]["path"] == "/work/report.txt"
    assert "cranberry" not in waiting["preview"]
    assert waiting["job_name"] == "Morning notes"
    again = _db_rows(settings)
    list_pending(settings)
    assert _db_rows(settings) == again
    if os.name == "nt":
        pytest.skip("Windows does not use POSIX permission bits")
    assert stat.S_IMODE(_db_file(settings).stat().st_mode) == 0o600
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_older_records_do_not_keep_a_leftover_secret(tmp_path: Path) -> None:
    """A pending extra field is masked by its name, and a finished record keeps no secret.

    A value is not treated as already reduced just because it looks like <text:digits>.
    """
    settings = make_settings(tmp_path)
    path = _legacy_file(settings)
    path.parent.mkdir(parents=True)
    later = time.time() + 3600
    path.write_text(json.dumps([
        {
            "id": "old-wait",
            "tool": "learned_call",
            "surface": "schedule",
            "reason": "confirm",
            "status": "pending",
            "args": {"note": "hello"},
            "created": "2020-01-01T00:00:00",
            "expires": later,
            "token": "corp-token-99887766",
            "passwd": "cranberry!",
            "cookie": "session-crumb",
            "secret": {"plain": "cranberry!"},
        },
        {
            "id": "old-done",
            "tool": "fs_write",
            "surface": "schedule",
            "reason": "password=cranberry!",
            "status": "deny",
            "args": {"note": "<cranberry:99>", "path": "/work/report.txt"},
            "preview": "password=cranberry!",
            "created": "2020-01-01T00:00:00",
            "expires": later,
        },
        {
            "id": "old-shape",
            "tool": "fs_write",
            "surface": "schedule",
            "reason": "confirm",
            "status": "pending",
            "args": {"note": "<cranberry:99>"},
            "created": "2020-01-01T00:00:00",
            "expires": later,
        },
    ]), encoding="utf-8")
    os.chmod(path, 0o600)
    pending = list_pending(settings)
    assert [row["id"] for row in pending] == ["old-wait", "old-shape"]
    waiting = next(row for row in pending if row["id"] == "old-wait")
    assert waiting["token"] == "[redacted]"
    assert waiting["passwd"] == "[redacted]"
    assert waiting["cookie"] == "[redacted]"
    assert waiting["secret"] == "[redacted]"
    saved = _db_rows(settings)
    done = next(row for row in saved if row["id"] == "old-done")
    assert "preview" not in done
    assert "cranberry" not in done["reason"]
    assert done["args"]["note"] != "<cranberry:99>"
    assert done["args"]["note"].startswith("<str:")
    assert resolve(settings, "old-shape", "deny") is True
    text = _db_text(settings)
    assert "corp-token-99887766" not in text
    assert "session-crumb" not in text
    assert "cranberry" not in text
    assert "<cranberry:99>" not in text


def test_a_leftover_temp_file_never_receives_the_payload(tmp_path: Path, monkeypatch) -> None:
    """A readable temp file left by a crash is not reused for the new payload."""
    if os.name == "nt":
        pytest.skip("Windows does not use POSIX permission bits")
    settings = make_settings(tmp_path)
    state = settings.state_dir
    state.mkdir(parents=True)
    leftover = state / "job_approvals.tmp"
    leftover.write_bytes(b"OLD")
    os.chmod(leftover, 0o644)
    opened: list[tuple[str, int, int]] = []
    real_open = os.open

    def spy_open(file, flags, *args, **kwargs):
        fd = real_open(file, flags, *args, **kwargs)
        opened.append((os.path.basename(os.fspath(file)), flags, stat.S_IMODE(os.fstat(fd).st_mode)))
        return fd

    monkeypatch.setattr(os, "open", spy_open)
    request(settings, "fs_write", {"content": "password=cranberry!"}, "confirm", 30)
    names = [name for name, _flags, _mode in opened]
    assert "job_approvals.tmp" not in names
    assert any(
        name == "approvals.db" and mode == 0o600
        for name, _flags, mode in opened
    )
    text = _db_text(settings)
    assert "cranberry" not in text
    assert "fs_write" in text


def test_compound_secret_names_are_masked_and_ordinary_names_stay(tmp_path: Path) -> None:
    """A name that ends in a secret word is masked whole. A count or a hint is not.

    password_hint stays: it names a hint, not the password. token_count stays:
    it names how many tokens, not a token.
    """
    secrets = {
        "db_password": "cranberry!",
        "db-password": "cranberry!",
        "x_api_key": "corp-token-99887766",
        "refresh_token": "corp-token-99887766",
        "client_secret": "cranberry!",
        "x-auth-token": "corp-token-99887766",
    }
    ordinary = {
        "token_count": "forty two",
        "password_hint": "a fruit",
    }
    settings = make_settings(tmp_path)
    request(settings, "learned_call", {**secrets, **ordinary}, "confirm", 30)
    text = _db_text(settings)
    record = _db_rows(settings)[0]["args"]
    for name in secrets:
        assert record[name] == "[redacted]", name
    assert record["token_count"] == "forty two"
    assert record["password_hint"] == "a fruit"
    assert "cranberry" not in text
    assert "corp-token-99887766" not in text


def test_an_unreadable_queue_is_left_unchanged(tmp_path: Path, monkeypatch) -> None:
    """A missing file is an empty queue. An existing file that cannot be read is not replaced."""
    settings = make_settings(tmp_path)
    path = _legacy_file(settings)
    path.parent.mkdir(parents=True)
    original = b'[{"id": "kept", "status": "pending"}]'
    path.write_bytes(original)
    real_read = Path.read_text

    def boom(self, *args, **kwargs):
        if Path(self) == path:
            raise PermissionError("denied")
        return real_read(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", boom)
    with pytest.raises(ValueError, match="could not be read"):
        request(settings, "fs_write", {"path": "notes.txt", "content": "new"}, "confirm", 30)
    assert path.read_bytes() == original


def test_an_unparseable_queue_is_left_unchanged(tmp_path: Path) -> None:
    """An existing file that is not a list of approvals is not replaced."""
    settings = make_settings(tmp_path)
    path = _legacy_file(settings)
    path.parent.mkdir(parents=True)
    original = b'{"not": "a list"'
    path.write_bytes(original)
    with pytest.raises(ValueError, match="could not be read"):
        request(settings, "fs_write", {"path": "notes.txt"}, "confirm", 30)
    assert path.read_bytes() == original
    assert "notes.txt" not in path.read_bytes().decode("utf-8")


def test_a_permission_failure_writes_nothing(tmp_path: Path, monkeypatch) -> None:
    """If the new file cannot be made owner-only, the queue is left unchanged."""
    if os.name == "nt":
        pytest.skip("Windows does not use POSIX permission bits")
    settings = make_settings(tmp_path)
    db = _db_file(settings)
    db.parent.mkdir(parents=True)

    def boom(*_args, **_kwargs):
        raise PermissionError("denied")

    monkeypatch.setattr(os, "chmod", boom)
    monkeypatch.setattr(os, "fchmod", boom, raising=False)
    real_fstat = os.fstat

    def loose(fd):
        current = real_fstat(fd)
        return os.stat_result((stat.S_IFREG | 0o644,) + tuple(current)[1:])

    monkeypatch.setattr(os, "fstat", loose)
    with pytest.raises(PermissionError):
        request(settings, "fs_write", {"content": "password=cranberry!"}, "confirm", 30)
    assert not db.exists()
    for child in db.parent.iterdir():
        if not child.is_file():
            continue
        assert b"cranberry" not in child.read_bytes()
        assert b"fs_write" not in child.read_bytes()
