from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from ..agent import Agent
from ..agent.session import SessionStore
from ..config import Settings
from ..providers import build_client
from ..safety import confirm as default_confirm
from ..tools import all_tools
from ..tools.voice import speak_text, transcribe_file


def record_argv(path: str, seconds: int, device: str) -> list[str]:
    return [
        "ffmpeg",
        "-y",
        "-f",
        "avfoundation",
        "-i",
        f":{device}",
        "-t",
        str(seconds),
        "-ac",
        "1",
        "-ar",
        "16000",
        path,
    ]


def check_voice(settings: Settings) -> str | None:
    """Return a human-readable problem string, or None if the loop can run."""
    if not shutil.which("ffmpeg"):
        return "ffmpeg not found — needed to record audio (brew install ffmpeg)."
    if not shutil.which("whisper"):
        return "whisper not found — needed to transcribe (install openai-whisper)."
    if settings.voice.tts_backend == "sag" and not shutil.which("sag"):
        return "sag not found — set voice.tts_backend = say, or install sag."
    return None


def run_voice(settings: Settings) -> None:
    problem = check_voice(settings)
    if problem:
        raise RuntimeError(problem)

    client = build_client(settings.provider, settings.model, temperature=settings.temperature)
    store = SessionStore(settings.db_path)
    agent = Agent(
        client, settings, store, all_tools(), echo=lambda _s: None, confirm_fn=default_confirm
    )
    agent.new_session()
    workdir = Path(tempfile.mkdtemp(prefix="atlas-voice-"))
    wav = workdir / "input.wav"

    try:
        while True:
            try:
                input(f"Press Enter to record (~{settings.voice.seconds}s), Ctrl-C to quit: ")
            except EOFError:
                break
            wav.unlink(missing_ok=True)
            subprocess.run(
                record_argv(str(wav), settings.voice.seconds, settings.voice.input_device),
                check=False,
            )
            if not wav.exists() or wav.stat().st_size == 0:
                print("ERROR recording failed (check Microphone permission for your terminal).")
                continue
            text = transcribe_file(str(wav), settings.voice.stt_model)
            if text.startswith("ERROR"):
                print(text)
                continue
            print(f"you: {text}")
            if text.strip().lower() in {"exit", "quit", "stop"}:
                break
            reply = agent.run(text)
            print(f"atlas: {reply}")
            speak_text(reply, settings.voice.tts_backend, settings.voice.tts_voice or None)
    finally:
        agent.end_session()
        shutil.rmtree(workdir, ignore_errors=True)
