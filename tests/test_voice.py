from __future__ import annotations

from pathlib import Path

from atlas.config import Settings, VoiceConfig
from atlas.interfaces.voice import check_voice, record_argv
from atlas.tools.voice import speak_argv, transcribe_argv, transcribe_file


def test_transcribe_argv_defaults() -> None:
    argv = transcribe_argv("a.wav", "base", None, "/tmp/out")
    assert argv[0] == "whisper" and "a.wav" in argv
    assert "--output_format" in argv and "txt" in argv
    assert "--language" not in argv


def test_transcribe_argv_language() -> None:
    argv = transcribe_argv("a.wav", "small", "en", "/tmp/out")
    assert "--language" in argv and "en" in argv


def test_transcribe_file_missing_audio() -> None:
    out = transcribe_file("/no/such/audio.wav")
    assert "no such audio file" in out


def test_speak_argv_say() -> None:
    assert speak_argv("hi") == ["say", "hi"]
    assert speak_argv("hi", voice="Alex") == ["say", "-v", "Alex", "hi"]


def test_speak_argv_sag() -> None:
    assert speak_argv("hi", "sag") == ["sag", "speak", "hi"]
    assert speak_argv("hi", "sag", voice="Roger") == ["sag", "speak", "-v", "Roger", "hi"]


def test_record_argv() -> None:
    argv = record_argv("out.wav", 5, "0")
    assert argv[0] == "ffmpeg"
    assert ":0" in argv and "5" in argv and "out.wav" in argv


def test_check_voice_missing_ffmpeg(monkeypatch) -> None:
    monkeypatch.setattr("atlas.interfaces.voice.shutil.which", lambda name: None)
    assert "ffmpeg" in check_voice(Settings())


def test_check_voice_missing_whisper(monkeypatch) -> None:
    monkeypatch.setattr(
        "atlas.interfaces.voice.shutil.which",
        lambda name: None if name == "whisper" else "/usr/bin/" + name,
    )
    assert "whisper" in check_voice(Settings())


def test_check_voice_ok(monkeypatch) -> None:
    monkeypatch.setattr(
        "atlas.interfaces.voice.shutil.which", lambda name: "/usr/bin/" + name
    )
    assert check_voice(Settings()) is None


def test_voice_config_defaults() -> None:
    voice = VoiceConfig()
    assert voice.tts_backend == "say" and voice.stt_model == "base"
    assert isinstance(voice.seconds, int)
