from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from ._cli import run_cli
from .base import tool


def transcribe_argv(audio: str, model: str, language: str | None, out_dir: str, hint: str = "") -> list[str]:
    """Whisper's argv. `hint` (voice.stt_hint) is passed as the initial prompt, so names such as
    "Atlas" are heard right; a hint starting with "-" gets a leading space, so it is never an option."""
    argv = [
        "whisper",
        audio,
        "--model",
        model,
        "--output_format",
        "txt",
        "--output_dir",
        out_dir,
        "--verbose",
        "False",
    ]
    if language:
        argv += ["--language", language]
    hint = (hint or "").strip()
    if hint:
        argv += ["--initial_prompt", " " + hint if hint.startswith("-") else hint]
    return argv


def speak_argv(text: str, backend: str = "say", voice: str | None = None) -> list[str]:
    # Text starting with "-" would be read as an option (say -o FILE writes audio over FILE); a leading space
    # sounds the same and is never an option.
    if text.startswith("-"):
        text = " " + text
    if voice is not None and voice.startswith("-"):
        voice = None  # an option in disguise; the default voice is used
    if backend == "sag":
        argv = ["sag", "speak"]
        if voice:
            argv += ["-v", voice]
        argv.append(text)
        return argv
    argv = ["say"]
    if voice:
        argv += ["-v", voice]
    argv.append(text)
    return argv


def transcribe_file(
    audio: str,
    model: str = "base",
    language: str | None = None,
    *,
    timeout: int = 600,
    run=None,
    out_dir: str | None = None,
    hint: str = "",
) -> str:
    """Transcribe a local audio file to text with Whisper; "ERROR …" when it couldn't.

    `timeout` and `run` are seams for the cockpit's voice step: it gives Whisper a shorter limit
    and passes its own sandboxed runner (a program run as `run(argv, timeout)`). `out_dir` lets a
    caller give Whisper's output folder, so the cockpit can keep the transcript inside the
    recording's own folder (one delete and one sweep cover both); without it a fresh folder is
    made and removed here, exactly as `atlas voice` has always done."""
    if not Path(audio).exists():
        return f"ERROR no such audio file: {audio}"
    run_program = run if run is not None else lambda argv, seconds: run_cli(
        argv, timeout=seconds, max_output=4000)
    owned = out_dir is None
    work = tempfile.mkdtemp(prefix="atlas-stt-") if owned else str(out_dir)
    try:
        result = run_program(transcribe_argv(audio, model, language, work, hint), timeout)
        if result.startswith("ERROR"):
            return result
        txt = Path(work) / f"{Path(audio).stem}.txt"
        if not txt.exists():
            return f"ERROR transcription produced no output ({result[:200]})"
        return txt.read_text(encoding="utf-8").strip()
    finally:
        if owned:
            shutil.rmtree(work, ignore_errors=True)


def speak_text(text: str, backend: str = "say", voice: str | None = None) -> str:
    return run_cli(speak_argv(text, backend, voice), timeout=120, max_output=2000)


@tool(
    "voice_transcribe",
    "Transcribe an audio file to text with Whisper.",
    {
        "type": "object",
        "properties": {
            "path": {"type": "string", "description": "audio file path"},
            "model": {"type": "string", "default": "base"},
            "language": {"type": "string", "description": "e.g. en (optional)"},
        },
        "required": ["path"],
    },
    risk="confirm",
    requires=("whisper",),
)
def voice_transcribe(path: str, model: str = "base", language: str | None = None) -> str:
    return transcribe_file(path, model, language)


@tool(
    "voice_speak",
    "Speak text aloud (macOS 'say', or 'sag'/ElevenLabs with backend='sag').",
    {
        "type": "object",
        "properties": {
            "text": {"type": "string"},
            "backend": {"type": "string", "enum": ["say", "sag"], "default": "say"},
            "voice": {"type": "string"},
        },
        "required": ["text"],
    },
    risk="confirm",
)
def voice_speak(text: str, backend: str = "say", voice: str | None = None) -> str:
    if backend not in {"say", "sag"}:
        backend = "say"
    return speak_text(text, backend, voice)
