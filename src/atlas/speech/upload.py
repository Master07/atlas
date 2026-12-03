"""Reading an upload: the three audio types Atlas accepts, and a bounded body read.

The cockpit's voice route takes the recording as the request body itself (no multipart). This
module decides, from the Content-Type *and* the first bytes, whether the upload is one of the
three containers a browser's MediaRecorder makes, and reads the body without trusting the
promised length: a client can promise a small Content-Length and send a large body.

Nothing here writes a file or runs a program; the route does that once an upload is accepted.
"""
from __future__ import annotations

from collections.abc import AsyncIterable

#: A recording is at most a minute, and an upload at most 2 MB (the owner's limits).
MAX_SECONDS = 60
MAX_BYTES = 2 * 1024 * 1024

#: The three media types a browser's MediaRecorder makes, and the container each names.
CONTENT_TYPES = {"audio/webm": "webm", "audio/ogg": "ogg", "audio/mp4": "mp4"}

#: The conversion ffmpeg is told to use for each container. Atlas names the format itself and
#: never lets ffmpeg guess it (a crafted file must not choose its own parser).
FFMPEG_FORMATS = {"webm": "matroska", "ogg": "ogg", "mp4": "mov"}

#: One plain sentence for a file that isn't one of the three types.
WRONG_TYPE = ("That recording isn't in a format Atlas can use. Record it with the microphone "
              "button, then try again.")

#: The first bytes of each container: WebM's EBML header, Ogg's "OggS", and MP4's "ftyp" box.
_WEBM = b"\x1a\x45\xdf\xa3"
_OGG = b"OggS"
_FTYP = b"ftyp"


def media_type(content_type: str | None) -> str:
    """The bare media type from a Content-Type header: its parameters (such as `codecs=opus`) are
    ignored, and case, surrounding space and an empty value are all handled. Never raises."""
    if not isinstance(content_type, str):
        return ""
    return content_type.split(";", 1)[0].strip().lower()


def sniff(first: bytes) -> str | None:
    """The container the first bytes show ("webm", "ogg" or "mp4"), else None.

    The bytes are what matters: a label alone never decides, and a text file that calls itself
    audio is refused here. Never raises, and reads only the bytes given."""
    first = bytes(first or b"")
    if first.startswith(_WEBM):
        return "webm"
    if first.startswith(_OGG):
        return "ogg"
    if len(first) >= 8 and first[4:8] == _FTYP:
        return "mp4"
    return None


def classify(content_type: str | None, first: bytes) -> tuple[str | None, str | None]:
    """(container, reason) for one upload; exactly one of the two is always None.

    `container` is "webm", "ogg" or "mp4" only when the declared media type is one of the three
    Atlas accepts *and* the first bytes are that same container. Otherwise `reason` is one plain
    sentence. A missing, empty, different or mismatched label is refused, as is any other
    container (a WAV, an HTML page, a playlist). Never raises."""
    declared = media_type(content_type)
    container = sniff(first)
    # An unknown label and unknown bytes both come out as None; that must still be a plain refusal,
    # not (None, None), so the route's 415 always carries a sentence.
    if container is None or CONTENT_TYPES.get(declared) != container:
        return None, WRONG_TYPE
    return container, None


def declared_length(value: str | None) -> int | None:
    """The body length the client promises, or None when it is absent or not a whole number.

    Only an early refusal uses this; :func:`read_limited` is the real bound, because a client can
    promise a small length and send a large body. Never raises."""
    if value is None:
        return None
    try:
        length = int(value.strip())
    except (AttributeError, ValueError):
        return None
    return length if length >= 0 else None


async def read_limited(stream: AsyncIterable[bytes], limit: int = MAX_BYTES) -> tuple[bytes, bool]:
    """Read a request body up to `limit` bytes: (body, too_big).

    Chunks are pulled from `stream` one at a time and reading stops on the chunk that takes the
    body past `limit`, so a far-larger upload costs at most `limit` plus that one chunk of
    reading (never the whole body). Exactly `limit` bytes is accepted; one more is not. The body
    is returned only when the whole stream ended within the limit. A client that goes away
    mid-body (the stream raises) may have sent bytes that look like the start of a recording but
    are incomplete: none of it is returned, so the caller refuses it and never writes or decodes a
    truncated upload. Never raises, and never writes anything."""
    total = 0
    chunks: list[bytes] = []
    try:
        async for chunk in stream:
            total += len(chunk)
            if total > limit:
                return b"", True
            chunks.append(chunk)
    except Exception:  # noqa: BLE001 - a client that leaves (ClientDisconnect) leaves an incomplete body
        return b"", False
    return b"".join(chunks), False
