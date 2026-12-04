"""Voice in the cockpit in a real browser (rule 9, end to end).

Chromium with a fake microphone (`--use-fake-device-for-media-stream
--use-fake-ui-for-media-stream`) records, the button uploads to the test cockpit with a stand-in
transcriber, and the text appears in the message box unsent: the person edits and presses Send.

Not run by the builder (no browser in its sandbox). The lead runs it in the gate.
"""
import io
import re
import wave

import pytest
from playwright.sync_api import expect

from atlas.interfaces import web_voice

from .conftest import new_session

pytestmark = [pytest.mark.browser]


def wav_seconds() -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as out:
        out.setnchannels(1)
        out.setsampwidth(2)
        out.setframerate(16000)
        out.writeframes(b"\x00\x00" * 16000)
    return buf.getvalue()


def test_record_upload_and_read_the_text_unsent(page, cockpit, login, monkeypatch):
    # A stand-in transcriber and decoder: a generated WAV, and a fixed phrase as the transcript.
    def transcribe(argv, timeout):
        if argv[0] == "ffmpeg":
            from pathlib import Path
            Path(argv[-1]).write_bytes(wav_seconds())
            return "(no output)"
        from pathlib import Path
        out_dir = Path(argv[argv.index("--output_dir") + 1])
        Path(out_dir, Path(argv[1]).stem + ".txt").write_text("this came from my voice", encoding="utf-8")
        return "done"

    # The route runs both programs through run_cli (the helper sandbox); the stand-in replaces it, so no
    # real ffmpeg or Whisper runs.
    monkeypatch.setattr(web_voice, "run_cli", lambda argv, timeout=30, **_: transcribe(argv, timeout))

    cockpit.settings.voice.cockpit = True  # voice ships switched off; this test switches it on
    login(page)
    new_session(page)
    box = page.get_by_label("Message Atlas")
    box.fill("a note first")

    # Tap the microphone: the fake device allows it, and the button turns into a Stop with the time.
    page.get_by_label("Record a voice message").click()
    stop = page.get_by_role("button", name=re.compile(r"^Stop recording"))
    expect(stop).to_be_visible(timeout=10_000)
    page.wait_for_timeout(1_500)  # record a little over a second of the fake microphone's tone
    stop.click()

    # The text lands in the box after what was typed, and nothing is sent.
    expect(box).to_have_value("a note first this came from my voice", timeout=10_000)
    expect(box).to_be_enabled()
    expect(page.get_by_role("button", name="Send", exact=True)).to_be_visible()


def test_a_long_voice_error_keeps_the_message_box_wide_on_a_phone(page, cockpit, login, monkeypatch,
                                                                  expected_http_errors):
    # Finding T (375 px): a long voice error line inside `.voice` used to widen the composer row and
    # squeeze the message box, because the form did not wrap. The note now takes its own full-width
    # line below the composer row, so the message box keeps its width and nothing overflows the page.
    def transcribe(argv, timeout):
        from pathlib import Path
        if argv[0] == "ffmpeg":
            Path(argv[-1]).write_bytes(wav_seconds())
            return "(no output)"
        # Whisper "isn't installed": the longest fixed voice sentence is shown next to the button.
        return "ERROR 'whisper' is not installed"

    monkeypatch.setattr(web_voice, "run_cli", lambda argv, timeout=30, **_: transcribe(argv, timeout))
    # The upload is refused on purpose (422, the plain "not set up" sentence).
    expected_http_errors.add((cockpit.base + "/api/voice/transcribe", 422))

    cockpit.settings.voice.cockpit = True  # voice ships switched off; this test switches it on
    login(page)
    new_session(page)
    # Phone width once the conversation is open (the shared helper uses the wide layout's side menu).
    page.set_viewport_size({"width": 375, "height": 780})
    box = page.get_by_label("Message Atlas")
    page.get_by_label("Record a voice message").click()
    stop = page.get_by_role("button", name=re.compile(r"^Stop recording"))
    expect(stop).to_be_visible(timeout=10_000)
    page.wait_for_timeout(1_200)
    stop.click()

    # The long plain sentence is shown next to the button.
    note = page.get_by_role("alert")
    expect(note).to_be_visible(timeout=10_000)
    expect(note).to_contain_text("Speech-to-text isn't set up")

    # The message box keeps at least 150 px of width, and nothing overflows the page width.
    width = box.bounding_box()["width"]
    assert width >= 150, f"the message box is only {width}px wide at 375px"
    overflow = page.evaluate(
        "() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
    assert overflow <= 0, f"the page overflows by {overflow}px at 375px"



def test_voice_is_switched_off_by_default_and_says_why(page, cockpit, login, monkeypatch):
    # Shipped switched off: the button is there, a tap explains why in plain words, and nothing runs.
    ran = []
    monkeypatch.setattr(web_voice, "run_cli", lambda argv, timeout=30, **_: ran.append(argv) or "")
    login(page)
    new_session(page)
    page.get_by_label("Voice messages are switched off").click()
    expect(page.get_by_role("alert")).to_contain_text("switched off for now")
    assert ran == []
