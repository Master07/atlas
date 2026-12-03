"""Voice in the cockpit in a real browser (rule 9, end to end).

Chromium with a fake microphone (`--use-fake-device-for-media-stream
--use-fake-ui-for-media-stream`) records, the button uploads to the test cockpit with a stand-in
transcriber, and the text appears in the message box unsent: the person edits and presses Send.

Not run by the builder (no browser in its sandbox). The lead runs it in the gate.
"""
import io
import wave

import pytest
from playwright.sync_api import expect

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


def test_record_upload_and_read_the_text_unsent(page, cockpit, login):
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

    cockpit.app.state.voice_programs = transcribe

    login(page)
    new_session(page)
    box = page.get_by_label("Message Atlas")
    box.fill("a note first")

    # Tap the microphone: the fake device allows it, and the button turns into a Stop with the time.
    page.get_by_label("Record a voice message").click()
    expect(page.get_by_label_prefix("Stop recording")).to_be_visible(timeout=10_000)
    page.get_by_label_prefix("Stop recording").click()

    # The text lands in the box after what was typed, and nothing is sent.
    expect(box).to_have_value("a note first this came from my voice", timeout=10_000)
    expect(box).to_be_enabled()
    expect(page.get_by_role("button", name="Send", exact=True)).to_be_visible()
