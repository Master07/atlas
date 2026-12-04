"""Voice in the cockpit route: `POST /api/voice/transcribe` (rules 1, 2, 3, 8, 12).

The cockpit's microphone button uploads a recording as the request body; this route turns it
into text on this computer and returns `{"text": …, "seconds": …}`. It never starts a run, writes
to a conversation or touches the agent, and it never sends the recording anywhere.

The thin part lives here (reading the door's caller, the size and type checks, the lock, the
suspension check and the audit line); the work is in `atlas.speech`. The front door
(`web_auth.WebGuard`) already decides who may call a `/api/` route, so this route opens only to a
signed-in computer session or the Bearer token at loopback, or a phone session at the private
name.
"""
from __future__ import annotations

import asyncio
import threading
import time

from starlette.requests import Request
from starlette.responses import JSONResponse

from .. import speech
from ..audit import write as audit_write
from ..lifecycle import suspension
from ..providers.errors import redact_payload
from ..speech.transcribe import NOTHING_RECORDED, TOO_BIG
from ..tools._cli import run_cli


# The refusal while the cockpit's voice switch is off. Plain words; the voice guide says how to turn it on.
OFF = ("Voice messages are switched off for now, because speech recognition isn't accurate enough yet. "
       "The voice guide explains how to switch them on.")


def busy_sentence() -> str:
    """The plain reason a second upload gets while one is still being transcribed (rule 8)."""
    return "Atlas is still transcribing another recording. Wait for it to finish, then try again."


def _audit(settings, caller: str, seconds: float, ok: bool) -> None:
    """One audit line per transcription: who (computer or phone), how long, whether it worked.
    Never the text. Auditing must not break the answer."""
    try:
        audit_write(settings, {"ts": time.time(), "session_id": None, "surface": "web",
                                "tool": "atlas_voice", "verdict": "transcribed" if ok else "refused",
                                "reason": "voice: transcribed" if ok else "voice: refused", "caller": caller, "seconds": round(float(seconds), 1),
                                "approval": None}, {})
    except Exception:  # noqa: BLE001 - a failed audit write must not lose the transcript
        pass


def install_voice_routes(app, settings, run=None) -> None:
    """Mount the one voice route on `app`, and the lock that lets one transcription run at a time.

    `run` is the program seam `(argv, timeout) -> output` for both ffmpeg and Whisper; the default
    is `run_cli`, which runs them in the helper sandbox with the cockpit's settings. Tests pass a
    fake. The lock is per app, so it never leaks between tests or two cockpits."""
    lock = threading.Lock()
    app.state.voice_programs = run  # the injected runner (read at call time, so a test can stand one in)

    def program(argv: list[str], seconds: int) -> str:
        chosen = app.state.voice_programs
        return (chosen if chosen is not None else (lambda a, t: run_cli(a, timeout=t)))(argv, seconds)

    async def voice_status():
        return {"on": bool(settings.voice.cockpit)}

    async def transcribe_route(request: Request):
        caller = request.scope.get("atlas_caller", "computer")
        # Switched off: refuse before reading, writing or running anything.
        if not settings.voice.cockpit:
            return JSONResponse({"detail": OFF}, status_code=403)
        # rule 2: the length is checked before anything is written or decoded; a body without a
        # length (chunked) is read in pieces and refused at the limit; an empty body is refused.
        promised = speech.declared_length(request.headers.get("content-length"))
        if promised is not None and promised > speech.MAX_BYTES:
            return JSONResponse({"detail": TOO_BIG}, status_code=413)
        body, too_big = await speech.read_limited(request.stream(), speech.MAX_BYTES)
        if too_big:
            return JSONResponse({"detail": TOO_BIG}, status_code=413)
        if not body:
            return JSONResponse({"detail": NOTHING_RECORDED}, status_code=400)
        # rule 3: the label *and* the first bytes must name the same container.
        container, reason = speech.validate(request.headers.get("content-type"), body[:64])
        if container is None:
            return JSONResponse({"detail": reason}, status_code=415)
        # rule 8: refuse while suspended, and while another recording is being transcribed.
        if suspension.is_suspended(settings):
            return JSONResponse({"detail": suspension.message(settings)}, status_code=423)
        # The worker thread takes the lock itself (see `_work`): if this request is cancelled
        # because the client went away, the thread keeps running ffmpeg/Whisper and must keep the
        # lock for as long as it does. A `None` means another transcription already holds it.
        heard = await asyncio.to_thread(_work, settings, body, container, program, lock, caller)
        if heard is None:
            return JSONResponse({"detail": busy_sentence()}, status_code=429)
        if not heard.ok:
            return JSONResponse({"detail": heard.reason}, status_code=422)
        # rule 12: the transcript is the person's own words; it leaves through the same mask as
        # every API answer (RedactJSONResponses also re-redacts the whole body).
        return redact_payload({"text": heard.text, "seconds": round(float(heard.seconds), 1)})

    app.post("/api/voice/transcribe")(transcribe_route)
    app.get("/api/voice")(voice_status)
    app.state.voice_lock = lock
    app.state.voice_programs = run  # the injected runner, so a test can see what ran


def _work(settings, body: bytes, container: str, program, lock, caller: str):
    """The blocking part, off the event loop's thread: decode and transcribe in the helper sandbox
    with the cockpit's own settings (`run_cli` reads the settings from this context).

    It takes the one-at-a-time `lock` itself and releases it in its own `finally`, so the lock is
    held until the programs actually end. If the route's request is cancelled (the client goes
    away) the worker thread keeps running; releasing the lock in the route instead would let a
    second upload start alongside it. Returns `None` when another transcription already holds the
    lock."""
    if not lock.acquire(blocking=False):
        return None
    try:
        from ..browser.actions import using_settings

        with using_settings(settings):
            heard = speech.transcribe(body, container, program, model=settings.voice.stt_model,
                                      limit=speech.MAX_SECONDS, hint=settings.voice.stt_hint)
        # The audit line is written here, in the worker, not in the route: if the client goes away
        # the route's coroutine is cancelled, but this thread keeps running and must still record
        # the transcription. It holds who, how long, and whether it worked; never the text.
        _audit(settings, caller, heard.seconds, heard.ok)
        return heard
    finally:
        lock.release()
