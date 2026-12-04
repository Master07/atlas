"""The voice route through the real ASGI app (rules 1, 2, 3, 8, 12, 13).

Fakes only: a recording runner stands in for ffmpeg (writes a short WAV) and Whisper (writes the
`.txt`). No test runs Whisper, downloads a model, or touches a microphone.
"""
from __future__ import annotations

import io
import json
import stat
import time
import wave
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from atlas.config import Settings
from atlas.interfaces import web_voice
from atlas.interfaces.web import build_app

NAME = "my-mac.tailscale123.ts.net"
WEBM = b"\x1a\x45\xdf\xa3" + b"\x9f\x42\x86\x81" + b"\x00" * 300
OGG = b"OggS" + b"\x00\x02" + b"\x00" * 300
MP4 = b"\x00\x00\x00\x18ftypM4A " + b"\x00" * 300
PHRASE = "planted-voice-phrase-42"


class Runner:
    def run(self, text, **kwargs):
        return "ok"

    def reset(self):
        pass


def wav_bytes(seconds: float = 1.0, rate: int = 16000) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as out:
        out.setnchannels(1)
        out.setsampwidth(2)
        out.setframerate(rate)
        out.writeframes(b"\x00\x00" * int(rate * seconds))
    return buf.getvalue()


class Programs:
    """The one seam for both programs: ffmpeg writes a short WAV, Whisper writes the `.txt`."""

    def __init__(self, seconds: float = 1.0, text: str = PHRASE, fail: str = "") -> None:
        self.calls: list[list[str]] = []
        self.seconds, self.text, self.fail = seconds, text, fail

    def __call__(self, argv: list[str], timeout: int) -> str:
        self.calls.append(list(argv))
        if self.fail:
            return self.fail
        if argv[0] == "ffmpeg":
            Path(argv[-1]).write_bytes(wav_bytes(self.seconds))
            return "(no output)"
        out_dir = Path(argv[argv.index("--output_dir") + 1])
        Path(out_dir, Path(argv[1]).stem + ".txt").write_text(self.text, encoding="utf-8")
        return "done"


def make_settings(tmp_path, *, phone_on: bool = False, voice_on: bool = True) -> Settings:
    s = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    s.web.port = 8765
    s.voice.cockpit = voice_on
    if phone_on:
        (tmp_path / "state").mkdir(parents=True, exist_ok=True)
        (tmp_path / "state" / "phone-manifest.json").write_text(json.dumps(
            {"version": 1, "enabled": True, "private_name": NAME, "cockpit_port": 8765}), encoding="utf-8")
    return s


def make_app(tmp_path, monkeypatch, *, phone_on: bool = False, programs=None, voice_on: bool = True):
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    s = make_settings(tmp_path, phone_on=phone_on, voice_on=voice_on)
    programs = programs or Programs()
    app = build_app(s, runner=Runner(), voice_run=programs)
    app.state.voice_programs = programs
    return app, s


def bearer(app) -> TestClient:
    return TestClient(app, base_url="http://127.0.0.1:8765",
                      headers={"Authorization": "Bearer " + app.state.auth.token})


def computer_cookie(app) -> dict:
    return {"Cookie": "atlas_session=" + app.state.auth.login()}


def phone_cookie(s, name="Test phone") -> str:
    from atlas.phone.devices import PhoneStore, phone_db_path

    return PhoneStore(phone_db_path(s)).create_session(name, now=time.time())


# --- rule 1: only a signed-in session may upload; a refusal writes and runs nothing ---------------


def test_without_a_session_it_is_401(tmp_path, monkeypatch):
    app, _ = make_app(tmp_path, monkeypatch)
    programs = app.state.voice_programs
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    r = client.post("/api/voice/transcribe", content=WEBM, headers={"Content-Type": "audio/webm"})
    assert r.status_code == 401
    assert programs.calls == []


def test_a_computer_session_with_a_foreign_origin_is_403(tmp_path, monkeypatch):
    app, _ = make_app(tmp_path, monkeypatch)
    programs = app.state.voice_programs
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    for origin in ("https://evil.example", "null"):
        r = client.post("/api/voice/transcribe", content=WEBM,
                        headers={"Content-Type": "audio/webm", "Origin": origin, **computer_cookie(app)})
        assert r.status_code == 403
    assert programs.calls == []


def test_a_phone_cookie_at_loopback_is_401(tmp_path, monkeypatch):
    app, s = make_app(tmp_path, monkeypatch, phone_on=True)
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    r = client.post("/api/voice/transcribe", content=WEBM,
                    headers={"Content-Type": "audio/webm", "Cookie": "atlas_phone=" + phone_cookie(s)})
    assert r.status_code == 401
    assert app.state.voice_programs.calls == []


def test_a_phone_session_at_the_private_name_is_allowed(tmp_path, monkeypatch):
    app, s = make_app(tmp_path, monkeypatch, phone_on=True)
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    r = client.post("/api/voice/transcribe", content=WEBM, headers={
        "Host": NAME, "Cookie": "atlas_phone=" + phone_cookie(s),
        "Origin": f"https://{NAME}", "Content-Type": "audio/webm"})
    assert r.status_code == 200 and r.json()["text"] == PHRASE


def test_the_bearer_token_at_loopback_is_allowed(tmp_path, monkeypatch):
    app, _ = make_app(tmp_path, monkeypatch)
    r = bearer(app).post("/api/voice/transcribe", content=WEBM, headers={"Content-Type": "audio/webm"})
    assert r.status_code == 200 and r.json()["text"] == PHRASE


def test_a_computer_session_with_the_right_origin_is_allowed(tmp_path, monkeypatch):
    app, _ = make_app(tmp_path, monkeypatch)
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    r = client.post("/api/voice/transcribe", content=WEBM,
                    headers={"Content-Type": "audio/webm", "Origin": "http://127.0.0.1:8765",
                             **computer_cookie(app)})
    assert r.status_code == 200 and r.json()["text"] == PHRASE


# --- rule 2: size is checked before anything is written or decoded -------------------------------


def asgi_call(app, body_chunks, headers, *, count=False):
    """Drive the real ASGI app directly, so the body is served in pieces and its pulling counted."""
    import asyncio

    state = {"pulled": 0, "index": 0, "started": False}

    async def receive():
        if not state["started"]:
            state["started"] = True
            return {"type": "http.request", "body": b"", "more_body": True}
        if state["index"] < len(body_chunks):
            chunk = body_chunks[state["index"]]
            state["index"] += 1
            state["pulled"] += len(chunk)
            return {"type": "http.request", "body": chunk, "more_body": state["index"] < len(body_chunks)}
        return {"type": "http.disconnect"}

    sent = []

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
             "scheme": "http", "path": "/api/voice/transcribe", "raw_path": b"/api/voice/transcribe",
             "query_string": b"", "root_path": "", "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
             "client": ("127.0.0.1", 5555), "server": ("127.0.0.1", 8765)}

    asyncio.run(app(scope, receive, send))
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return status, body, state["pulled"]


def auth_headers(app, **extra) -> dict:
    return {"authorization": "Bearer " + app.state.auth.token, "host": "127.0.0.1:8765", **extra}


def test_a_content_length_over_the_limit_is_413_without_reading_the_body(tmp_path, monkeypatch):
    app, _ = make_app(tmp_path, monkeypatch)
    status, body, pulled = asgi_call(app, [b"x" * (3 * 1024 * 1024)], {
        **auth_headers(app, content_type="audio/webm"),
        "content-length": str(3 * 1024 * 1024)})
    assert status == 413
    assert json.loads(body)["detail"].startswith("That recording is too big")
    assert pulled == 0  # the body was never pulled
    assert app.state.voice_programs.calls == []


def test_a_chunked_body_without_a_length_is_refused_at_the_limit(tmp_path, monkeypatch):
    app, _ = make_app(tmp_path, monkeypatch)
    chunks = [b"x" * (64 * 1024) for _ in range(800)]     # 50 MB
    status, _, pulled = asgi_call(app, chunks, auth_headers(app, content_type="audio/webm"))
    assert status == 413
    # Reading stopped at the limit plus at most one chunk, not the whole 50 MB.
    assert pulled <= 2 * 1024 * 1024 + 64 * 1024
    assert pulled < 3 * 1024 * 1024
    assert app.state.voice_programs.calls == []


@pytest.mark.parametrize("promised", ["10", "1"])  # a Content-Length smaller than the body is never trusted
def test_a_content_length_that_lies_small_is_still_bounded(tmp_path, monkeypatch, promised):
    app, _ = make_app(tmp_path, monkeypatch)
    chunks = [b"x" * (64 * 1024)] * 800               # 50 MB, though it promised a few bytes
    status, _, pulled = asgi_call(app, chunks, {
        **auth_headers(app, content_type="audio/webm"), "content-length": promised})
    assert status == 413
    assert pulled <= 2 * 1024 * 1024 + 64 * 1024     # the measured body decides, not the promise
    assert app.state.voice_programs.calls == []


def test_a_content_length_that_lies_big_is_refused_without_reading(tmp_path, monkeypatch):
    app, _ = make_app(tmp_path, monkeypatch)
    status, _, pulled = asgi_call(app, [b"x"], {
        **auth_headers(app, content_type="audio/webm"), "content-length": str(10 * 1024 * 1024)})
    assert status == 413 and pulled == 0             # an over-long promise is refused before reading


def test_a_content_type_with_many_parts_is_refused_quickly(tmp_path, monkeypatch):
    # §2.4: a 10 000-part Content-Type must not be quadratic; a parameter is ignored, but the
    # wrong base type is refused at once, and nothing runs.
    app, _ = make_app(tmp_path, monkeypatch)
    hostile = "text/plain;" + ";".join(f"p{i}=v" for i in range(10_000))
    started = time.perf_counter()
    r = bearer(app).post("/api/voice/transcribe", content=WEBM, headers={"Content-Type": hostile})
    elapsed = time.perf_counter() - started
    assert r.status_code == 415
    assert elapsed < 2.0                       # generous; a quadratic would be far worse
    assert app.state.voice_programs.calls == []


def test_an_empty_body_is_400_nothing_was_recorded(tmp_path, monkeypatch):
    app, _ = make_app(tmp_path, monkeypatch)
    r = bearer(app).post("/api/voice/transcribe", content=b"",
                          headers={"Content-Type": "audio/webm"})
    assert r.status_code == 400
    assert r.json()["detail"] == "Nothing was recorded. Tap the microphone, say a few words, then tap Stop."
    assert app.state.voice_programs.calls == []


def test_a_body_that_stops_mid_way_is_refused_and_nothing_runs(tmp_path, monkeypatch):
    # rule 2, §2.4: the client goes away mid-upload. The partial body can't be a whole recording,
    # so it is refused as the wrong type, and no program runs and nothing is written.
    import tempfile

    inbox = tmp_path / "temp"
    inbox.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(inbox))
    monkeypatch.setenv("TMPDIR", str(inbox))
    app, _ = make_app(tmp_path, monkeypatch)

    import asyncio

    state = {"started": False}

    async def receive():
        if not state["started"]:
            state["started"] = True
            return {"type": "http.request", "body": WEBM[:6], "more_body": True}
        return {"type": "http.disconnect"}  # the client leaves mid-body

    sent: list[dict] = []

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
             "scheme": "http", "path": "/api/voice/transcribe", "raw_path": b"/api/voice/transcribe",
             "query_string": b"", "root_path": "",
             "headers": [(k.lower().encode(), v.encode())
                         for k, v in {**auth_headers(app), "content-type": "audio/webm"}.items()],
             "client": ("127.0.0.1", 1), "server": ("127.0.0.1", 8765)}
    asyncio.run(app(scope, receive, send))
    status = next((m["status"] for m in sent if m["type"] == "http.response.start"), None)
    assert status in (400, 415)          # refused quickly, no run
    assert app.state.voice_programs.calls == []
    assert list(inbox.iterdir()) == []


# --- rule 3: only the expected audio types; nothing written, nothing run ------------------------


@pytest.mark.parametrize("content_type,body", [
    ("audio/webm", b"RIFF\x24\x00\x00\x00WAVEfmt "),                    # a WAV
    ("audio/webm", b"<!doctype html><html><body>hi</body></html>"),     # an HTML page
    ("audio/webm", b"#EXTM3U\n#EXT-X-VERSION:3\nsegment1.ts\n"),        # an HLS playlist
    ("audio/webm", b"ffconcat version 1.0\nfile 'http://evil.example/x'\n"),  # an ffconcat file
    ("audio/webm", MP4),                                               # an MP4 called WebM
    ("audio/mp4", WEBM),                                               # a WebM called MP4
    ("video/webm", WEBM),                                              # video, not audio
    (None, WEBM),
    # Neither the label nor the first bytes name a container: the answer still carries the sentence.
    (None, b"#EXTM3U\n#EXT-X-VERSION:3\nsegment1.ts\n"),
    ("audio/wav", b"RIFF\x24\x00\x00\x00WAVEfmt "),
])
def test_a_wrong_type_is_415_and_nothing_runs(tmp_path, monkeypatch, content_type, body):
    app, _ = make_app(tmp_path, monkeypatch)
    headers = {"Content-Type": content_type} if content_type else {}
    r = bearer(app).post("/api/voice/transcribe", content=body, headers=headers)
    assert r.status_code == 415
    assert r.json()["detail"].startswith("That recording isn't in a format Atlas can use.")
    assert app.state.voice_programs.calls == []


@pytest.mark.parametrize("container,body", [("audio/webm", WEBM), ("audio/ogg", OGG), ("audio/mp4", MP4)])
def test_the_three_types_are_transcribed(tmp_path, monkeypatch, container, body):
    app, _ = make_app(tmp_path, monkeypatch)
    r = bearer(app).post("/api/voice/transcribe", content=body, headers={"Content-Type": container})
    assert r.status_code == 200 and r.json()["text"] == PHRASE


# --- rule 8: one at a time, and not while suspended --------------------------------------------


def test_a_second_upload_while_one_runs_is_429_and_leaves_the_first_alone(tmp_path, monkeypatch):
    import threading

    started, release = threading.Event(), threading.Event()

    class Slow(Programs):
        def __call__(self, argv, timeout):
            if argv[0] == "whisper":
                started.set()
                release.wait(10)
            return super().__call__(argv, timeout)

    app, _ = make_app(tmp_path, monkeypatch, programs=Slow())
    first_holder = {}

    def first():
        first_holder["r"] = bearer(app).post(
            "/api/voice/transcribe", content=WEBM, headers={"Content-Type": "audio/webm"})

    thread = threading.Thread(target=first)
    thread.start()
    try:
        assert started.wait(10)
        second = bearer(app).post("/api/voice/transcribe", content=WEBM,
                                  headers={"Content-Type": "audio/webm"})
        assert second.status_code == 429
        assert second.json()["detail"] == ("Atlas is still transcribing another recording. "
                                           "Wait for it to finish, then try again.")
    finally:
        release.set()
        thread.join(10)
    assert first_holder["r"].status_code == 200 and first_holder["r"].json()["text"] == PHRASE


def voice_scope(app):
    """An ASGI POST scope for `/api/voice/transcribe`, with the Bearer token and a real
    `content-type` (hyphen, as ASGI requires)."""
    headers = {**auth_headers(app), "content-type": "audio/webm"}
    return {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
            "scheme": "http", "path": "/api/voice/transcribe",
            "raw_path": b"/api/voice/transcribe", "query_string": b"", "root_path": "",
            "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
            "client": ("127.0.0.1", 1), "server": ("127.0.0.1", 8765)}


async def post_async(app, body=WEBM):
    """Drive the real ASGI app once from inside a running loop; return its status."""
    sent: list[dict] = []

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        sent.append(message)

    await app(voice_scope(app), receive, send)
    return next(m["status"] for m in sent if m["type"] == "http.response.start")


def test_a_cancelled_request_keeps_the_lock_until_the_work_ends(tmp_path, monkeypatch):
    # rule 8: the lock is held until the programs themselves finish. If the client goes away, the
    # route's coroutine is cancelled but the worker thread keeps running ffmpeg/Whisper; the lock
    # must not be freed underneath it, or a second upload would run alongside the first.
    import asyncio
    import threading

    started, release = threading.Event(), threading.Event()

    class SlowOnce(Programs):
        def __init__(self) -> None:
            super().__init__()
            self.blocked = False

        def __call__(self, argv, timeout):
            if argv[0] == "whisper" and not self.blocked:
                self.blocked = True
                started.set()
                release.wait(10)   # the first transcription is still running
            return super().__call__(argv, timeout)

    app, _ = make_app(tmp_path, monkeypatch, programs=SlowOnce())

    async def scenario():
        async def receive():
            return {"type": "http.request", "body": WEBM, "more_body": False}

        async def send(_message):
            pass

        first = asyncio.create_task(app(voice_scope(app), receive, send))
        # Wait for the worker thread to be inside Whisper, so it holds the lock.
        await asyncio.get_running_loop().run_in_executor(None, started.wait, 5)
        first.cancel()   # the client goes away mid-transcription
        try:
            await first
        except asyncio.CancelledError:
            pass

        # The work is still running in its thread; a second upload must still get 429.
        while_running = await post_async(app)

        release.set()   # let the first recording finish and free the lock
        after = None
        for _ in range(200):
            after = await post_async(app)
            if after == 200:
                break
            await asyncio.sleep(0.01)
        return while_running, after

    while_running, after = asyncio.run(scenario())
    assert while_running == 429
    assert after == 200


def test_a_request_cancelled_mid_transcription_still_writes_one_audit_line(tmp_path, monkeypatch):
    # rule 12: the audit line is written by the worker itself, so a client that goes away during
    # transcription still leaves exactly one voice line (never the text).
    import asyncio
    import threading

    started, release = threading.Event(), threading.Event()

    class SlowOnce(Programs):
        def __init__(self) -> None:
            super().__init__()
            self.blocked = False

        def __call__(self, argv, timeout):
            if argv[0] == "whisper" and not self.blocked:
                self.blocked = True
                started.set()
                release.wait(10)
            return super().__call__(argv, timeout)

    app, s = make_app(tmp_path, monkeypatch, programs=SlowOnce())

    async def scenario():
        async def receive():
            return {"type": "http.request", "body": WEBM, "more_body": False}

        async def send(_message):
            pass

        first = asyncio.create_task(app(voice_scope(app), receive, send))
        await asyncio.get_running_loop().run_in_executor(None, started.wait, 5)
        first.cancel()   # the client goes away mid-transcription
        try:
            await first
        except asyncio.CancelledError:
            pass
        release.set()    # let the worker finish on its own

    asyncio.run(scenario())
    audit = s.state_dir / "audit.jsonl"
    for _ in range(300):
        if audit.exists() and audit.read_text(encoding="utf-8").strip():
            break
        time.sleep(0.01)
    rows = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
    voice = [row for row in rows if row.get("tool") == "atlas_voice"]
    assert len(voice) == 1
    assert voice[0]["verdict"] == "transcribed"
    assert PHRASE not in audit.read_text(encoding="utf-8")


def test_an_upload_while_suspended_writes_and_runs_nothing(tmp_path, monkeypatch):
    from atlas.lifecycle import suspension

    app, s = make_app(tmp_path, monkeypatch)
    suspension.suspend(s, "holiday", by="cockpit")
    r = bearer(app).post("/api/voice/transcribe", content=WEBM, headers={"Content-Type": "audio/webm"})
    assert r.status_code == 423 and r.json()["detail"].startswith("Atlas is suspended")
    assert app.state.voice_programs.calls == []


# --- rule 12: the transcript stays out of every record ------------------------------------------


def test_the_audit_has_one_voice_line_and_no_part_of_the_text(tmp_path, monkeypatch):
    app, s = make_app(tmp_path, monkeypatch)
    r = bearer(app).post("/api/voice/transcribe", content=WEBM, headers={"Content-Type": "audio/webm"})
    assert r.json()["text"] == PHRASE
    audit = (s.state_dir / "audit.jsonl").read_text(encoding="utf-8")
    assert PHRASE not in audit
    rows = [json.loads(line) for line in audit.splitlines()]
    voice = [row for row in rows if row.get("tool") == "atlas_voice"]
    assert len(voice) == 1
    assert voice[0]["caller"] == "computer" and voice[0]["verdict"] == "transcribed"
    assert isinstance(voice[0]["seconds"], (int, float))
    # The audit's reason says what happened, not the catch-all "policy decision".
    assert voice[0]["reason"] == "voice: transcribed"


def test_a_failed_transcription_audit_line_says_voice_refused(tmp_path, monkeypatch):
    # Rule 12: one audit line per transcription, and its reason says what happened. A failed
    # transcription is refused, so its reason is the fixed "voice: refused" — never the catch-all
    # "policy decision", and never the text.
    app, s = make_app(tmp_path, monkeypatch,
                      programs=Programs(fail="ERROR exit=1: boom sk-live-123456789 path=/x"))
    r = bearer(app).post("/api/voice/transcribe", content=WEBM, headers={"Content-Type": "audio/webm"})
    assert r.status_code == 422
    audit = (s.state_dir / "audit.jsonl").read_text(encoding="utf-8")
    rows = [json.loads(line) for line in audit.splitlines()]
    voice = [row for row in rows if row.get("tool") == "atlas_voice"]
    assert len(voice) == 1
    assert voice[0]["verdict"] == "refused"
    assert voice[0]["reason"] == "voice: refused"
    assert "sk-live" not in audit and "/x" not in audit


def test_no_part_of_the_text_reaches_the_service_log_or_a_conversation(tmp_path, monkeypatch):
    from atlas.providers.errors import set_error_log

    app, s = make_app(tmp_path, monkeypatch)
    log = s.state_dir / "errors.log"
    set_error_log(log)
    try:
        bearer(app).post("/api/voice/transcribe", content=WEBM, headers={"Content-Type": "audio/webm"})
    finally:
        set_error_log(None)
    files = [p for p in s.state_dir.rglob("*") if p.is_file()]
    for path in files:
        data = path.read_bytes().decode("utf-8", errors="ignore")
        assert PHRASE not in data, path
    assert not (s.state_dir / "sessions.db").exists() or PHRASE not in (s.state_dir / "sessions.db").read_bytes().decode("utf-8", errors="ignore")


def test_the_phone_caller_is_named_in_the_audit(tmp_path, monkeypatch):
    app, s = make_app(tmp_path, monkeypatch, phone_on=True)
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    client.post("/api/voice/transcribe", content=WEBM, headers={
        "Host": NAME, "Cookie": "atlas_phone=" + phone_cookie(s),
        "Origin": f"https://{NAME}", "Content-Type": "audio/webm"})
    rows = [json.loads(line) for line in (s.state_dir / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    voice = [row for row in rows if row.get("tool") == "atlas_voice"]
    assert voice and voice[0]["caller"] == "phone"


# --- rule 13: Permissions-Policy on every response, at both doors and on refusals ---------------


def test_every_answer_carries_the_permissions_policy(tmp_path, monkeypatch):
    app, s = make_app(tmp_path, monkeypatch, phone_on=True)
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    expected = "microphone=(self), camera=(), geolocation=()"
    cases = [
        client.get("/"),                                                   # an HTML page
        client.get("/api/health", headers={"Authorization": "Bearer " + app.state.auth.token}),
        client.get("/api/health"),                                         # a 401
        client.get("/", headers={"Host": "evil.example:8765"}),            # a 421
        client.post("/api/voice/transcribe", content=WEBM,
                    headers={"Content-Type": "audio/webm"}),              # a voice 401
        # A response at the private phone door carries it too.
        client.get("/api/health", headers={"Host": NAME,
                                           "Cookie": "atlas_phone=" + phone_cookie(s)}),
    ]
    for response in cases:
        assert response.headers["permissions-policy"] == expected


# --- the whole path through the real ASGI app, and the temp folder left empty (§1.13) -----------


def test_the_whole_path_from_a_computer_session(tmp_path, monkeypatch):
    import tempfile

    inbox = tmp_path / "temp"
    inbox.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(inbox))
    monkeypatch.setenv("TMPDIR", str(inbox))
    app, s = make_app(tmp_path, monkeypatch)
    r = bearer(app).post("/api/voice/transcribe", content=WEBM,
                         headers={"Content-Type": "audio/webm;codecs=opus"})
    assert r.status_code == 200
    assert r.json()["text"] == PHRASE and r.json()["seconds"] == 1.0
    assert list(inbox.iterdir()) == []          # the temp folder is empty
    rows = [json.loads(line) for line in (s.state_dir / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert any(row.get("tool") == "atlas_voice" for row in rows)
    assert PHRASE not in (s.state_dir / "audit.jsonl").read_text(encoding="utf-8")


def test_the_whole_path_from_a_paired_phone(tmp_path, monkeypatch):
    app, s = make_app(tmp_path, monkeypatch, phone_on=True)
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    cookie = "atlas_phone=" + phone_cookie(s)
    r = client.post("/api/voice/transcribe", content=WEBM, headers={
        "Host": NAME, "Cookie": cookie, "Origin": f"https://{NAME}", "Content-Type": "audio/webm"})
    assert r.status_code == 200 and r.json()["text"] == PHRASE
    # The computer's routes are refused at the private door, but this one is chat, so it is open.
    assert client.get("/api/health", headers={"Host": NAME, "Cookie": cookie}).status_code == 200


def test_a_failing_transcription_is_one_plain_sentence(tmp_path, monkeypatch):
    app, _ = make_app(tmp_path, monkeypatch, programs=Programs(fail="ERROR exit=1: secret sk-live-123456789 path=/x"))
    r = bearer(app).post("/api/voice/transcribe", content=WEBM, headers={"Content-Type": "audio/webm"})
    assert r.status_code == 422
    detail = r.json()["detail"]
    assert detail == "Atlas couldn't use that recording. Try again."
    assert "sk-live" not in detail and "/x" not in detail


# --- rule 7: the runner sees the cockpit's settings; strict without a sandbox; a timeout ---------


class SettingsSeeing(Programs):
    def __init__(self) -> None:
        super().__init__()
        self.modes: list[str] = []

    def __call__(self, argv, timeout):
        from atlas.browser.actions import current_settings

        self.modes.append(current_settings().policy.shell_sandbox)
        return super().__call__(argv, timeout)


def test_the_programs_run_under_the_cockpit_own_settings(tmp_path, monkeypatch):
    programs = SettingsSeeing()
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    s = make_settings(tmp_path)
    s.policy.shell_sandbox = "off"       # a test mode, not the default
    app = build_app(s, runner=Runner(), voice_run=programs)
    app.state.voice_programs = programs
    r = bearer(app).post("/api/voice/transcribe", content=WEBM, headers={"Content-Type": "audio/webm"})
    assert r.status_code == 200
    # ffmpeg and Whisper both ran under the cockpit's own setting, not the process default.
    assert programs.modes and set(programs.modes) == {"off"}


def test_strict_without_a_sandbox_is_refused_and_leaves_nothing(tmp_path, monkeypatch):
    # This goes through the real `run_cli`, not a fake answer: strict mode with no sandbox must
    # refuse both programs itself, and the upload must leave nothing behind.
    import tempfile

    from atlas.tools.shell_sandbox import NO_SANDBOX_STRICT

    # Its own temp folder, so a leftover from another test can't decide this one.
    inbox = tmp_path / "temp"
    inbox.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(inbox))
    monkeypatch.setenv("TMPDIR", str(inbox))
    # No sandbox on this system, whatever the platform: run_cli must see it as unavailable.
    monkeypatch.setattr("atlas.tools.shell_sandbox.sandboxed",
                        lambda argv, settings: (list(argv), "unavailable: no sandbox for this test"))

    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    s = make_settings(tmp_path)
    s.policy.shell_sandbox = "strict"
    app = build_app(s, runner=Runner())          # no voice runner: the real run_cli is used
    r = bearer(app).post("/api/voice/transcribe", content=WEBM, headers={"Content-Type": "audio/webm"})
    assert r.status_code == 422
    assert r.json()["detail"] == NO_SANDBOX_STRICT
    assert list(inbox.iterdir()) == []


def test_a_timeout_is_the_plain_took_too_long_sentence(tmp_path, monkeypatch):
    app, _ = make_app(tmp_path, monkeypatch, programs=Programs(fail="ERROR 'ffmpeg' timed out after 30s"))
    r = bearer(app).post("/api/voice/transcribe", content=WEBM, headers={"Content-Type": "audio/webm"})
    assert r.status_code == 422
    assert r.json()["detail"] == "That took too long. Try again with a shorter recording."


def test_the_cockpit_gives_whisper_the_configured_hint(tmp_path, monkeypatch):
    seen = []
    inner = Programs()

    def programs(argv, timeout):
        seen.append(list(argv))
        return inner(argv, timeout)

    app, s = make_app(tmp_path, monkeypatch, programs=programs)
    s.voice.stt_hint = "Atlas, Navneet"
    r = bearer(app).post("/api/voice/transcribe", content=WEBM, headers={"Content-Type": "audio/webm"})
    assert r.status_code == 200
    whisper = [a for a in seen if a[0] == "whisper"][0]
    assert whisper[whisper.index("--initial_prompt") + 1] == "Atlas, Navneet"


# --- shipped switched off: voice in the cockpit waits for a better speech engine ---------------------


def test_voice_in_the_cockpit_is_off_unless_the_settings_turn_it_on():
    assert Settings().voice.cockpit is False


def test_an_upload_is_refused_in_plain_words_while_voice_is_off(tmp_path, monkeypatch):
    programs = Programs()
    app, s = make_app(tmp_path, monkeypatch, programs=programs, voice_on=False)
    r = bearer(app).post("/api/voice/transcribe", content=WEBM, headers={"Content-Type": "audio/webm"})
    assert r.status_code == 403
    assert r.json()["detail"] == web_voice.OFF
    assert "_" not in r.json()["detail"] and "." in r.json()["detail"]
    assert programs.calls == []
    assert not (s.state_dir / "audit.jsonl").exists() or "atlas_voice" not in (s.state_dir / "audit.jsonl").read_text()


def test_the_cockpit_can_ask_whether_voice_is_on(tmp_path, monkeypatch):
    app, _ = make_app(tmp_path, monkeypatch, voice_on=False)
    assert bearer(app).get("/api/voice").json() == {"on": False}
    app2, _ = make_app(tmp_path / "b", monkeypatch, voice_on=True)
    assert bearer(app2).get("/api/voice").json() == {"on": True}
