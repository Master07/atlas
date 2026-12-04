from __future__ import annotations

from pathlib import Path

from atlas.config import Settings, VoiceConfig
from atlas.interfaces.voice import (
    check_voice,
    is_silence_event,
    passes_wake_word,
    record_argv,
    record_until_silence,
)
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


def test_record_argv_includes_silencedetect() -> None:
    argv = record_argv("out.wav", 10, "0", 1.2, -35)
    assert "-af" in argv
    assert "silencedetect=noise=-35dB:d=1.2" in argv


def test_is_silence_event() -> None:
    assert is_silence_event("[silencedetect @ 0x1] silence_start: 1.2")
    assert not is_silence_event("silence_end: 0.4 | silence_duration: 0.4")


def test_passes_wake_word() -> None:
    assert passes_wake_word("anything", "")
    assert passes_wake_word("Hey Atlas, open mail", "atlas")
    assert not passes_wake_word("open mail", "atlas")


class _FakeProc:
    def __init__(self, lines: list[str]) -> None:
        self.stderr = iter(lines)
        self.stdout = None
        self.returncode = 0
        self.terminated = False
        self.killed = False

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:
        self.killed = True

    def wait(self, timeout=None) -> int:
        return 0


def test_record_until_silence_stops_on_silence(monkeypatch) -> None:
    import atlas.interfaces.voice as voice

    fake = _FakeProc(["[silencedetect] silence_start: 1.2\n"])
    monkeypatch.setattr(voice.subprocess, "Popen", lambda *args, **kwargs: fake)
    voice.record_until_silence("out.wav", 10, "0", 1.2, -35)
    assert fake.terminated


def test_record_until_silence_runs_to_end_without_silence(monkeypatch) -> None:
    import atlas.interfaces.voice as voice

    fake = _FakeProc(["frame= 1\n"])
    monkeypatch.setattr(voice.subprocess, "Popen", lambda *args, **kwargs: fake)
    voice.record_until_silence("out.wav", 10, "0", 1.2, -35)
    assert not fake.terminated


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
    assert voice.silence_seconds > 0
    assert voice.wake_word == ""


def test_transcribe_argv_passes_the_hint_to_whisper() -> None:
    # Phase 8 real check: without a hint, the default model heard "Hey Atlas" as "Hey, at least".
    argv = transcribe_argv("a.wav", "base", None, "/tmp/out", hint="Atlas")
    assert argv[argv.index("--initial_prompt") + 1] == "Atlas"


def test_transcribe_argv_no_hint_no_option() -> None:
    assert "--initial_prompt" not in transcribe_argv("a.wav", "base", None, "/tmp/out", hint="")


def test_a_hint_starting_with_a_dash_is_never_read_as_an_option() -> None:
    argv = transcribe_argv("a.wav", "base", None, "/tmp/out", hint="--output_dir /elsewhere")
    value = argv[argv.index("--initial_prompt") + 1]
    assert not value.startswith("-") and value.strip() == "--output_dir /elsewhere"
    assert argv.count("--output_dir") == 1


def test_the_hint_defaults_to_atlas() -> None:
    from atlas.config import Settings

    assert Settings().voice.stt_hint == "Atlas"
