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
from ..skills.store import SkillStore
from ..tools import all_tools
from ..tools.voice import speak_text, transcribe_file


def record_argv(
    path: str,
    seconds: int,
    device: str,
    silence_seconds: float | None = None,
    noise_db: int = -35,
) -> list[str]:
    argv = ["ffmpeg", "-y", "-f", "avfoundation", "-i", f":{device}", "-t", str(seconds)]
    if silence_seconds:
        argv += ["-af", f"silencedetect=noise={noise_db}dB:d={silence_seconds}"]
    argv += ["-ac", "1", "-ar", "16000", path]
    return argv


def is_silence_event(line: str) -> bool:
    return "silence_start" in line


def passes_wake_word(text: str, wake_word: str) -> bool:
    return not wake_word or wake_word.lower() in text.lower()


def record_until_silence(
    path: str,
    seconds: int,
    device: str,
    silence_seconds: float,
    noise_db: int,
) -> None:
    """Record until ffmpeg reports trailing silence, or the max length elapses."""
    proc = subprocess.Popen(
        record_argv(path, seconds, device, silence_seconds, noise_db),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.stderr is not None:
        for line in proc.stderr:
            if is_silence_event(line):
                proc.terminate()
                break
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def check_voice(settings: Settings) -> str | None:
    """Return a human-readable problem string, or None if the loop can run."""
    if not shutil.which("ffmpeg"):
        return "ffmpeg not found — needed to record audio (brew install ffmpeg)."
    if not shutil.which("whisper"):
        return "whisper not found — needed to transcribe (install openai-whisper)."
    if settings.voice.tts_backend == "sag" and not shutil.which("sag"):
        return "sag not found — set voice.tts_backend = say, or install sag."
    return None


def respond(agent: Agent, settings: Settings, text: str) -> str:
    """Run one transcribed utterance after wake-word handling.

    An exact trigger phrase runs its skill directly, without asking the
    model to choose. Only enabled, available skills match; anything else
    falls through to a normal model turn.
    """
    skill_name = SkillStore(settings).match_trigger(text)
    if skill_name is not None:
        return agent.run_triggered_skill(text, skill_name)
    return agent.run(text)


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
                input(
                    f"Press Enter to record (stops after {settings.voice.silence_seconds}s of "
                    f"silence; max ~{settings.voice.seconds}s), Ctrl-C to quit: "
                )
            except EOFError:
                break
            wav.unlink(missing_ok=True)
            record_until_silence(
                str(wav),
                settings.voice.seconds,
                settings.voice.input_device,
                settings.voice.silence_seconds,
                settings.voice.noise_db,
            )
            if not wav.exists() or wav.stat().st_size == 0:
                print("ERROR recording failed (check Microphone permission for your terminal).")
                continue
            text = transcribe_file(str(wav), settings.voice.stt_model)
            if text.startswith("ERROR"):
                print(text)
                continue
            text = text.strip()
            if not text:
                print("(heard nothing — try again)")
                continue
            print(f"you: {text}")
            if text.lower() in {"exit", "quit", "stop"}:
                break
            if not passes_wake_word(text, settings.voice.wake_word):
                print(f"(wake word {settings.voice.wake_word!r} not detected — ignored)")
                continue
            reply = respond(agent, settings, text)
            print(f"atlas: {reply}")
            speak_text(reply, settings.voice.tts_backend, settings.voice.tts_voice or None)
    finally:
        agent.end_session()
        shutil.rmtree(workdir, ignore_errors=True)
