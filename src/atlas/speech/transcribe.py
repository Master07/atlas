"""Turning a recording into text, on this computer, in the helper sandbox.

Two steps, both through one injected runner (which wraps a program in the operating system's
sandbox and gives it a timeout; tests pass a fake):

1. **ffmpeg** turns the upload into 16 kHz mono WAV. The input format is named from the sniffed
   container (`-f matroska`/`ogg`/`mov`, never ffmpeg's own guessing), only the `file` protocol is
   allowed, and decoding stops at the recording limit plus two seconds (`-t`), so a crafted file
   can't make it read other files, reach the network, or run past the limit. A decoded recording is
   refused only past the limit plus one second, so one that reaches the limit its browser stops at
   still works.
2. **Whisper** on that WAV, through the existing step `atlas voice` uses.

Every failure comes back as one plain sentence (never a program's own output), and the folder is
always deleted. Nothing here sends audio anywhere: both programs are local, and the route that
calls this opens no connection either.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from . import inbox
from .upload import FFMPEG_FORMATS

#: Time each program may run. A 60-second recording decodes in well under a second; Whisper's
#: `base` model is slower but still minutes at most.
FFMPEG_TIMEOUT = 30
WHISPER_TIMEOUT = 120

#: A browser that stops at the recording limit produces a file that can decode a little past it
#: (container overhead), so the decoded length is refused only past `limit + LIMIT_GRACE`. Decoding
#: itself is bounded at `limit + DECODE_MARGIN`, which is higher than the refusal point so a file
#: that really runs long is cut off *and* still refused, never silently truncated to fit.
LIMIT_GRACE = 1
DECODE_MARGIN = 2

#: The one seam for running a program: (argv, timeout) -> output; a string starting with
#: "ERROR" means it failed. In production this is `atlas.tools._cli.run_cli`, which sandboxes
#: the program with the cockpit's settings.
Runner = Callable[[list[str], int], str]

# The plain sentences every failure shows. Never a program's own output.
TOO_LONG = "That recording is too long. Keep it to a minute or less, then try again."
TOO_BIG = "That recording is too big. Record a shorter one, then try again."
NOTHING_RECORDED = "Nothing was recorded. Tap the microphone, say a few words, then tap Stop."
NOT_HEARD = "Atlas didn't hear any words. Try again, a little closer to the microphone."
TOOK_TOO_LONG = "That took too long. Try again with a shorter recording."
NOT_SET_UP = ("Speech-to-text isn't set up on this computer. Install Whisper and ffmpeg, then try again.")
COULDNT = "Atlas couldn't use that recording. Try again."


@dataclass(frozen=True)
class Heard:
    """What a recording became: `text` (the person's own words) when it worked, else `reason`.

    `seconds` is the length of the decoded recording (0 when it couldn't be decoded), used only
    for the audit line; it is never the transcript."""

    text: str = ""
    reason: str = ""
    seconds: float = 0.0

    @property
    def ok(self) -> bool:
        return not self.reason


def wanted_argv(source: Path, out: Path, container: str, limit: int) -> list[str]:
    """ffmpeg's argv for one upload: a format Atlas names, the file protocol only, no terminal,
    and decoding stopped at the limit plus `DECODE_MARGIN` seconds. Never lets ffmpeg guess or
    reach out."""
    return [
        "ffmpeg", "-nostdin", "-hide_banner", "-loglevel", "error", "-y",
        # Only a local file, and only this protocol: a crafted upload can't name a URL or another file.
        "-protocol_whitelist", "file",
        "-f", FFMPEG_FORMATS[container],
        "-i", str(source),
        "-t", str(int(limit) + DECODE_MARGIN),
        # Output-side defence in depth: keep only audio. No video, subtitle or data stream, and no
        # metadata from the upload, reaches the WAV.
        "-vn", "-sn", "-dn", "-map_metadata", "-1",
        "-ac", "1", "-ar", "16000", "-f", "wav", str(out),
    ]


def wav_seconds(path: Path) -> float | None:
    """The length of a WAV file this module wrote, from its header, or None if it can't be read.

    The header is Atlas's own output (ffmpeg's, to a fixed format), so its byte rate and data size
    are trustworthy; a WebM stream has no duration, which is why the limit is enforced while
    decoding (`-t`) and checked here on the decoded WAV. Never raises."""
    try:
        data = Path(path).read_bytes()
    except OSError:
        return None
    if len(data) < 44 or data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        return None
    byte_rate = int.from_bytes(data[28:32], "little")
    if byte_rate <= 0:
        return None
    # Walk the chunks to the "data" one: its size is the audio, in bytes.
    at = 12
    while at + 8 <= len(data):
        name = data[at:at + 4]
        size = int.from_bytes(data[at + 4:at + 8], "little")
        if name == b"data":
            return size / byte_rate
        at += 8 + size + (size & 1)
    return None


def _log_failure(where: str, output: str) -> None:
    """Write one line for a failed program to the service log: masked and cut, never the transcript.

    Rule 10: the person sees only the fixed sentence; the program's own output (which may hold a
    path or a secret) goes to `errors.log` through the same masking as every other log line, cut to
    a few hundred characters. The file is left owner-only (0o600), as the error-log helper does for
    every other unexpected error: it can hold a path or a secret-shaped value. Logging must never
    break the answer, so any failure here is ignored."""
    try:
        import os

        from ..logs import append_log
        from ..providers.errors import get_error_log, sanitize

        line = f"{time.strftime('%Y-%m-%dT%H:%M:%S%z')} [voice] {where} failed: {sanitize(output, 400)}"
        path = get_error_log()
        if path is not None:
            append_log(path, line)
            try:
                os.chmod(path, 0o600)  # it holds masked program output: owner only
            except OSError:
                pass
        else:
            import logging

            logging.getLogger("atlas").error("%s", line)
    except Exception:  # noqa: BLE001 - a log problem must not lose the plain sentence
        pass


def _is_timeout(output: str) -> bool:
    return "timed out" in output.lower()


def _sandbox_sentence(output: str) -> str | None:
    """The helper sandbox's own sentence when it refused to run the program (strict mode, no
    sandbox), so the person hears what the computer needs; else None."""
    from ..tools.shell_sandbox import CANT_START, NO_SANDBOX_STRICT

    for sentence in (NO_SANDBOX_STRICT, CANT_START):
        if sentence in output:
            return sentence
    return None


def _failure_sentence(output: str, fallback: str) -> str:
    """The one plain sentence for a failed program, from what it reported.

    The helper sandbox's own sentence when it refused to start the program, the "isn't set up"
    sentence when the program (Whisper or ffmpeg) isn't installed, the timeout sentence, else
    `fallback`. Never the program's own output."""
    sandbox = _sandbox_sentence(output)
    if sandbox is not None:
        return sandbox
    if "is not installed" in output:
        return NOT_SET_UP
    return TOOK_TOO_LONG if _is_timeout(output) else fallback


def transcribe(data: bytes, container: str, run: Runner, *, model: str, language: str | None = None,
               limit: int, root=None, hint: str = "") -> Heard:
    """Turn one upload into text, or into one plain sentence saying why it couldn't.

    Writes the recording into a fresh private folder (created inside `root` when given, else in
    the per-user temp folder), decodes it with ffmpeg, transcribes the WAV with Whisper, and
    deletes the folder whatever happens. `run` is the program seam, so no test runs a real
    program. `limit` is the longest recording in seconds; a decoded recording is refused only
    past `limit + LIMIT_GRACE`, so one that reaches the limit its browser stops at still works.

    Whisper is run through `run` itself (its own argv, its output folder inside the recording's
    folder) and the `.txt` is read here. So a failure is only ever the runner's own "ERROR …"
    result, and the transcript is only ever the file's content: a person who says "ERROR: the
    deal is approved" gets that as the text, never a failed run. Never sends the recording
    anywhere, never keeps it after returning, and never writes the transcript anywhere. A
    program's own output (which may hold a path or a secret) never reaches the returned sentence.
    `hint` (voice.stt_hint) tells Whisper which words to expect, such as "Atlas"."""
    if not data:
        return Heard(reason=NOTHING_RECORDED)
    from ..tools.voice import transcribe_argv

    folder = inbox.make_folder(root)
    try:
        source = inbox.write_recording(folder, data)
        wav = folder / "heard.wav"
        output = run(wanted_argv(source, wav, container, limit), FFMPEG_TIMEOUT)
        if output.startswith("ERROR"):
            _log_failure("ffmpeg", output)
            return Heard(reason=_failure_sentence(output, COULDNT))
        seconds = wav_seconds(wav)
        if seconds is None:
            return Heard(reason=COULDNT)
        if seconds > limit + LIMIT_GRACE:
            return Heard(reason=TOO_LONG, seconds=seconds)
        # Whisper writes its `.txt` into the recording's own folder, so one delete and the sweep
        # cover the recording, the WAV and the transcript together (and a crash can't strand it).
        output = run(transcribe_argv(str(wav), model, language, str(folder), hint), WHISPER_TIMEOUT)
        if output.startswith("ERROR"):
            _log_failure("whisper", output)
            return Heard(reason=_failure_sentence(output, COULDNT), seconds=seconds)
        txt = folder / f"{wav.stem}.txt"
        try:
            text = txt.read_text(encoding="utf-8")
        except OSError:
            # No transcript file: the run itself said it worked but left nothing to read. Never
            # the runner's output in the sentence; the folder is deleted either way.
            return Heard(reason=COULDNT, seconds=seconds)
        cleaned = " ".join(text.split())
        if not any(ch.isalnum() for ch in cleaned):
            return Heard(reason=NOT_HEARD, seconds=seconds)
        return Heard(text=cleaned, seconds=seconds)
    finally:
        inbox.discard(folder)
