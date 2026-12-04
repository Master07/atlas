"""atlas.speech.upload: the accepted audio types and a bounded body read (rules 2, 3)."""
from __future__ import annotations

import asyncio

import pytest

from atlas.speech import upload

WEBM = b"\x1a\x45\xdf\xa3" + b"\x9f\x42\x86\x81" + b"\x00" * 20
OGG = b"OggS" + b"\x00\x02" + b"\x00" * 20
MP4 = b"\x00\x00\x00\x18ftypM4A " + b"\x00" * 20


@pytest.mark.parametrize("content_type,first", [
    ("audio/webm", WEBM),
    ("audio/webm;codecs=opus", WEBM),  # a parameter is ignored
    (" Audio/Ogg ", OGG),
    ("audio/ogg; codecs=opus", OGG),
    ("audio/mp4", MP4),
])
def test_the_three_browser_types_are_accepted_with_their_first_bytes(content_type, first):
    container, reason = upload.classify(content_type, first)
    assert reason is None
    assert container == {"audio/webm": "webm", "audio/ogg": "ogg", "audio/mp4": "mp4"}[
        upload.media_type(content_type)]


@pytest.mark.parametrize("content_type,first", [
    # rule 3: a label alone never decides. Each of these names audio/webm.
    ("audio/webm", b"RIFF\x24\x00\x00\x00WAVEfmt "),                       # a WAV
    ("audio/webm", b"<!doctype html><html><body>hi</body></html>"),        # an HTML page
    ("audio/webm", b"#EXTM3U\n#EXT-X-VERSION:3\nsegment1.ts\n"),           # an HLS playlist
    ("audio/webm", b"ffconcat version 1.0\nfile 'http://evil.example/x'\n"),  # an ffconcat file
    ("audio/webm", MP4),                                                   # an MP4 called WebM
    ("audio/mp4", WEBM),                                                   # a WebM called MP4
    ("audio/ogg", WEBM),
    ("video/webm", WEBM),                                                  # video, not audio
    (None, WEBM),                                                          # no Content-Type
    ("", WEBM),                                                            # empty Content-Type
    ("text/plain", WEBM),
    # Both the label and the first bytes are unknown: still one plain sentence, never a null reason.
    (None, b"#EXTM3U\n#EXT-X-VERSION:3\nsegment1.ts\n"),                   # no label, a playlist
    ("audio/wav", b"RIFF\x24\x00\x00\x00WAVEfmt "),                        # a WAV label, a WAV body
])
def test_anything_but_the_expected_types_is_refused(content_type, first):
    container, reason = upload.classify(content_type, first)
    assert container is None
    assert reason == upload.WRONG_TYPE
    # One plain sentence, and the same for every refusal.
    assert reason.startswith("That recording isn't in a format Atlas can use.")


def test_sniff_and_media_type_never_raise():
    assert upload.sniff(WEBM) == "webm"
    assert upload.sniff(OGG) == "ogg"
    assert upload.sniff(MP4) == "mp4"
    assert upload.sniff(b"") is None
    assert upload.sniff(b"RIFF") is None
    assert upload.media_type(" audio/webm; codecs=opus ") == "audio/webm"
    assert upload.media_type(None) == ""
    assert upload.media_type(123) == ""


def test_declared_length():
    assert upload.declared_length("0") == 0
    assert upload.declared_length(" 2048 ") == 2048
    assert upload.declared_length(None) is None
    assert upload.declared_length("not a number") is None
    assert upload.declared_length("-5") is None


class _Chunks:
    """An async body of fixed-size chunks, counting how many the reader pulled."""

    def __init__(self, size: int, chunk: int) -> None:
        self.size, self.chunk, self.pulled = size, chunk, 0

    def __aiter__(self):
        return self._run()

    async def _run(self):
        sent = 0
        while sent < self.size:
            n = min(self.chunk, self.size - sent)
            sent += n
            self.pulled += 1
            yield b"x" * n


def test_exactly_the_limit_is_accepted_one_more_is_not():
    limit = 1000
    body, too_big = asyncio.run(upload.read_limited(_Chunks(limit, 64), limit))
    assert not too_big and len(body) == limit
    body, too_big = asyncio.run(upload.read_limited(_Chunks(limit + 1, 64), limit))
    assert too_big and body == b""


def test_reading_stops_at_the_limit_plus_one_chunk():
    # rule 2: a 50 MB chunked body is refused quickly, and reading stops at the limit.
    stream = _Chunks(50 * 1024 * 1024, 64 * 1024)
    body, too_big = asyncio.run(upload.read_limited(stream, 2 * 1024 * 1024))
    assert too_big and body == b""
    # Pulled only until the limit was passed: at most the limit plus one chunk.
    assert stream.pulled <= (2 * 1024 * 1024) // (64 * 1024) + 1
    assert stream.pulled < 40  # not the whole 50 MB (which is 800 chunks)


def test_a_body_that_breaks_mid_stream_is_treated_as_empty():
    # rule 2: a client that goes away mid-body may leave bytes that look like a header; none of
    # them are usable, so the read returns nothing and the caller refuses it.
    class Broken:
        def __aiter__(self):
            return self._run()

        async def _run(self):
            yield b"\x1a\x45\xdf\xa3"   # the start of a WebM header, then the client leaves
            raise ConnectionError("client went away")

    body, too_big = asyncio.run(upload.read_limited(Broken(), 100))
    assert body == b"" and not too_big


def test_an_empty_body_reads_as_empty_and_fits():
    body, too_big = asyncio.run(upload.read_limited(_Chunks(0, 64), 100))
    assert body == b"" and not too_big
