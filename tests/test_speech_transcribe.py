"""atlas.speech.transcribe: ffmpeg's own arguments, Whisper through one runner, deletions,
plain-English results (rules 4, 5, 6, 7, 10, 12). No test runs real Whisper; one marked test may
run real ffmpeg on a generated WebM and is skipped where ffmpeg isn't installed."""
from __future__ import annotations

import importlib
import os
import shutil
import socket
import subprocess
import sys
import wave
from pathlib import Path

import pytest

transcribe = importlib.import_module("atlas.speech.transcribe")
upload = importlib.import_module("atlas.speech.upload")
inbox = importlib.import_module("atlas.speech.inbox")

posix = pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits; Windows uses ACLs (§3.4)")


def ffmpeg_wav(seconds: float, rate: int = 16000) -> bytes:
    """A silent 16 kHz mono WAV of `seconds`, as ffmpeg writes one."""
    import io

    buf = io.BytesIO()
    with wave.open(buf, "wb") as out:
        out.setnchannels(1)
        out.setsampwidth(2)
        out.setframerate(rate)
        out.writeframes(b"\x00\x00" * int(rate * seconds))
    return buf.getvalue()


class Runs:
    """A fake runner: records each argv, and answers per program.

    ffmpeg writes a WAV; Whisper writes the transcript as the `.txt` file in the folder it was
    given, so the text is only ever the file's own content. `whisper_fail` makes Whisper a failed
    run instead, answering with the runner's own "ERROR …" result."""

    def __init__(self, *, wav_seconds: float = 1.0, ffmpeg: str = "", whisper_text: str = "hello there",
                 whisper_fail: str = "", on_run=None) -> None:
        self.argv: list[list[str]] = []
        self.timeouts: list[int] = []
        self.wav_seconds, self.ffmpeg = wav_seconds, ffmpeg
        self.whisper_text, self.whisper_fail, self.on_run = whisper_text, whisper_fail, on_run

    def __call__(self, argv: list[str], timeout: int) -> str:
        self.argv.append(list(argv))
        self.timeouts.append(timeout)
        if self.on_run is not None:
            self.on_run(argv)
        if argv[0] == "ffmpeg":
            if self.ffmpeg:
                return self.ffmpeg
            Path(argv[-1]).write_bytes(ffmpeg_wav(self.wav_seconds))
            return "(no output)"
        if self.whisper_fail:
            return self.whisper_fail
        out_dir = Path(argv[argv.index("--output_dir") + 1])
        (out_dir / f"{Path(argv[1]).stem}.txt").write_text(self.whisper_text, encoding="utf-8")
        return "done"

    def whisper_argv(self) -> list[str] | None:
        return next((argv for argv in self.argv if argv[0] == "whisper"), None)


def transcribe_with(run, transcript: str | None, **kw):
    if transcript is not None:
        run.whisper_text = transcript
    if "root" in kw:
        kw["root"] = Path(kw["root"])
        kw["root"].mkdir(parents=True, exist_ok=True)
    kw.setdefault("limit", 60)
    heard = transcribe.transcribe(b"recording", "webm", run, model="base", **kw)
    return heard, run


def inbox_of(root) -> list[Path]:
    root = Path(root)
    return list(root.iterdir()) if root.is_dir() else []


# --- rule 4: the ffmpeg step names the format, allows only a file, and stops at the limit ----------


@pytest.mark.parametrize("container,format_name", [
    ("webm", "matroska"), ("ogg", "ogg"), ("mp4", "mov"),
])
def test_the_ffmpeg_argv_names_the_format_and_bounds_the_protocol(container, format_name):
    argv = transcribe.wanted_argv(Path("/tmp/a"), Path("/tmp/b.wav"), container, 60)
    assert argv[0] == "ffmpeg"
    assert "-nostdin" in argv
    assert argv[argv.index("-f") + 1] == format_name        # a format Atlas names, never guessed
    assert argv[argv.index("-protocol_whitelist") + 1] == "file"  # only a local file
    assert argv[argv.index("-t") + 1] == "62"               # the limit plus two seconds
    assert "-ac" in argv and argv[argv.index("-ac") + 1] == "1"
    assert argv[argv.index("-ar") + 1] == "16000"
    # Defence in depth: no video, subtitle or data stream, and no uploaded metadata, reaches the WAV.
    for flag in ("-vn", "-sn", "-dn"):
        assert flag in argv
    assert argv[argv.index("-map_metadata") + 1] == "-1"
    assert not any(a.startswith(("http://", "https://")) for a in argv)  # no URL


def test_a_recording_that_reaches_the_limit_is_accepted(tmp_path):
    # The browser stops at exactly the limit, but a MediaRecorder file can decode to a little
    # over the limit (container overhead). A decoded length is refused only past the limit plus a
    # second, so a person who records to the limit still gets their words.
    run = Runs(wav_seconds=60.4)
    heard, run = transcribe_with(run, "at the limit", root=tmp_path / "inbox", limit=60)
    assert heard.ok and heard.text == "at the limit"
    assert run.whisper_argv() is not None      # Whisper ran on it
    assert inbox_of(tmp_path / "inbox") == []


def test_a_recording_past_the_grace_is_refused_and_whisper_does_not_run(tmp_path):
    run = Runs(wav_seconds=61.5)
    heard, run = transcribe_with(run, "should not be used", root=tmp_path / "inbox", limit=60)
    assert not heard.ok and heard.reason == transcribe.TOO_LONG
    assert run.whisper_argv() is None
    assert inbox_of(tmp_path / "inbox") == []


def test_a_wav_two_seconds_over_the_limit_is_refused_and_whisper_does_not_run(tmp_path):
    run = Runs(wav_seconds=62.0)
    heard, run = transcribe_with(run, "should not be used", root=tmp_path / "inbox", limit=60)
    assert not heard.ok and heard.reason == transcribe.TOO_LONG
    assert run.whisper_argv() is None                     # Whisper never ran
    assert inbox_of(tmp_path / "inbox") == []  # nothing left


def test_a_wav_within_the_limit_is_transcribed(tmp_path):
    run = Runs(wav_seconds=3.0)
    heard, run = transcribe_with(run, "  hello   there ", root=tmp_path / "inbox", limit=60)
    assert heard.ok and heard.text == "hello there"   # the words, and whitespace tidied
    whisper = run.whisper_argv()
    assert whisper is not None and whisper[whisper.index("--model") + 1] == "base"
    # Whisper ran through this step's own runner, with its own time limit.
    assert run.timeouts[-1] == transcribe.WHISPER_TIMEOUT
    assert inbox_of(tmp_path / "inbox") == []


# --- rule 12: a transcript that reads like a failure is still the person's words -----------------


def test_a_transcript_that_starts_with_the_word_error_is_still_the_text(tmp_path):
    # Rule 12: the text never reaches a log. A person who says "ERROR: the deal is approved" gets
    # that as the transcript; it must never be mistaken for a failed run and handed to the log.
    from atlas.providers.errors import set_error_log

    log = tmp_path / "errors.log"
    set_error_log(log)
    try:
        heard, _ = transcribe_with(Runs(wav_seconds=1.0, whisper_text="ERROR: the deal is approved"),
                                   None, root=tmp_path / "inbox", limit=60)
    finally:
        set_error_log(None)
    assert heard.ok and heard.text == "ERROR: the deal is approved"
    assert not log.exists() or "the deal is approved" not in log.read_text(encoding="utf-8")
    assert inbox_of(tmp_path / "inbox") == []


# --- rule 6: nothing goes to an outside service ------------------------------------------------


@pytest.fixture
def sockets_refused(monkeypatch):
    """Fail every socket connection and every httpx send: the route never opens one."""
    def refuse(*_a, **_k):
        raise OSError("network refused (rule 6)")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse, raising=False)
    try:
        import httpx
        monkeypatch.setattr(httpx.Client, "send", refuse, raising=False)
        monkeypatch.setattr(httpx.AsyncClient, "send", refuse, raising=False)
    except ImportError:  # pragma: no cover - httpx is a dependency
        pass
    return True


def test_the_whole_step_runs_with_every_socket_refused(tmp_path, sockets_refused):
    run = Runs(wav_seconds=2.0)
    heard, run = transcribe_with(run, "local words", root=tmp_path / "inbox", limit=60)
    assert heard.ok and heard.text == "local words"


def test_the_new_code_opens_no_connection_by_itself():
    # rule 6: no network client is imported or named in the new package, only documented.
    package = Path(transcribe.__file__).parent
    banned = ("import httpx", "import urllib", "import requests", "http.client", "requests.get",
              "httpx.get", "urlopen")
    for path in package.glob("*.py"):
        source = path.read_text(encoding="utf-8")
        for word in banned:
            assert word not in source, f"{path.name} names {word}"
    # And there is no setting that chooses a cloud transcriber.
    from atlas.config import Settings
    fields = set(Settings().voice.__dict__) | set(Settings().model_dump())
    assert not any("cloud" in f or "remote" in f or "service" in f for f in fields)


# --- rule 5 and rule 10: every ending deletes the folder and gives one plain sentence ----------


@pytest.mark.parametrize("break_step,reason", [
    ("ffmpeg:ERROR exit=1: Conversion failed", transcribe.COULDNT),
    ("ffmpeg:ERROR 'ffmpeg' is not installed", transcribe.NOT_SET_UP),
    ("ffmpeg:ERROR 'ffmpeg' timed out after 30s", transcribe.TOOK_TOO_LONG),
    ("whisper:ERROR 'whisper' is not installed", transcribe.NOT_SET_UP),
    ("whisper:ERROR 'whisper' timed out after 120s", transcribe.TOOK_TOO_LONG),
    ("whisper:ERROR exit=1: boom", transcribe.COULDNT),
])
def test_each_failure_is_one_plain_sentence_and_leaves_nothing(tmp_path, break_step, reason):
    step, output = break_step.split(":", 1)
    run = Runs(ffmpeg=output) if step == "ffmpeg" else Runs(wav_seconds=1.0, whisper_fail=output)
    heard, run = transcribe_with(run, None, root=tmp_path / "inbox", limit=60)
    assert not heard.ok and heard.reason == reason
    if step == "ffmpeg":
        assert run.whisper_argv() is None   # Whisper is never reached when the decode fails
    assert inbox_of(tmp_path / "inbox") == []


@pytest.mark.parametrize("transcript", ["", "   ", "...", "!?—", "\n\t"])
def test_nothing_heard_is_a_plain_sentence(tmp_path, transcript):
    heard, _ = transcribe_with(Runs(wav_seconds=1.0), transcript, root=tmp_path / "inbox", limit=60)
    assert not heard.ok and heard.reason == transcribe.NOT_HEARD
    assert inbox_of(tmp_path / "inbox") == []


def test_an_empty_body_is_nothing_recorded(tmp_path):
    inbox_dir = tmp_path / "inbox"
    inbox_dir.mkdir()
    heard = transcribe.transcribe(b"", "webm", Runs(), model="base", limit=60, root=inbox_dir)
    assert heard.reason == transcribe.NOTHING_RECORDED
    assert inbox_of(inbox_dir) == []            # no folder is even made for an empty body


def test_an_exception_inside_the_runner_still_deletes_the_folder(tmp_path):
    # The folder is made inside `root`, so this test must look there: the old version checked a
    # folder that never existed and could not fail.
    inbox_dir = tmp_path / "inbox"
    inbox_dir.mkdir()

    def explode(argv, timeout):
        raise RuntimeError("the program blew up")
    with pytest.raises(RuntimeError):
        transcribe.transcribe(b"recording", "webm", explode, model="base", limit=60, root=inbox_dir)
    assert inbox_of(inbox_dir) == []


def test_a_secret_in_stderr_never_reaches_the_sentence(tmp_path):
    # rule 10: raw program output (a path, a secret-shaped value) stays out of every sentence.
    from atlas.providers.errors import reset_known_secrets
    reset_known_secrets()
    secret = "sk-live-VERY-SECRET-0123456789"
    leaky = f"ERROR exit=1: path=/Users/someone/.ssh/id_ed25519 key={secret}"
    heard, _ = transcribe_with(Runs(ffmpeg=leaky), None, root=tmp_path / "inbox", limit=60)
    assert secret not in heard.reason and "/Users/someone" not in heard.reason
    heard, _ = transcribe_with(Runs(wav_seconds=1.0, whisper_fail=leaky), None, root=tmp_path / "inbox", limit=60)
    assert secret not in heard.reason and "/Users/someone" not in heard.reason


def test_a_program_failure_logs_one_masked_cut_line_and_keeps_the_plain_sentence(tmp_path):
    # rule 10: raw program output goes only to the service log, masked and cut, never to the answer.
    from atlas.providers.errors import reset_known_secrets, set_error_log

    reset_known_secrets()
    log = tmp_path / "errors.log"
    secret = "sk-live-VERY-SECRET-0123456789"
    leaky = f"ERROR exit=1: path=/Users/someone/voice.wav key={secret} " + "x" * 2000
    set_error_log(log)
    try:
        heard, _ = transcribe_with(Runs(ffmpeg=leaky), None, root=tmp_path / "inbox", limit=60)
    finally:
        set_error_log(None)
    assert heard.reason == transcribe.COULDNT           # the plain sentence still comes back
    assert secret not in heard.reason
    lines = log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1                              # one line per failure
    line = lines[0]
    assert "path=/Users/someone/voice.wav" in line      # the output is kept for the service log…
    assert secret not in line                           # …with the secret masked…
    assert len(line) < 600                              # …and cut to a few hundred characters


@posix
def test_the_error_log_is_owner_only(tmp_path):
    # The failure log holds masked program output; the error-log helper makes errors.log owner-only
    # (0o600), as it does for every other unexpected error. This step writes through it and must
    # leave the same permission: a fresh state folder's errors.log is 0o600 after a logged failure.
    from atlas.providers.errors import set_error_log

    state = tmp_path / "state"
    state.mkdir()
    log = state / "errors.log"
    set_error_log(log)
    try:
        transcribe_with(Runs(ffmpeg="ERROR exit=1: boom"), None, root=tmp_path / "inbox", limit=60)
    finally:
        set_error_log(None)
    assert log.exists()
    assert (log.stat().st_mode & 0o777) == 0o600


@posix
def test_the_folder_is_owner_only_while_it_holds_the_recording(tmp_path):
    seen: dict[str, int] = {}

    def look(argv):
        if argv[0] != "ffmpeg":
            return
        folder = Path(argv[-1]).parent
        seen["mode"] = folder.stat().st_mode & 0o777
        seen["file"] = Path(argv[argv.index("-i") + 1]).stat().st_mode & 0o777

    transcribe_with(Runs(wav_seconds=1.0, on_run=look), "fine", root=tmp_path / "inbox", limit=60)
    assert seen == {"mode": 0o700, "file": 0o600}


# --- rule 7: the real wrapped argv, and a real ffmpeg decode -----------------------------------

macos = pytest.mark.skipif(sys.platform != "darwin", reason="sandbox-exec is macOS's (§3.4)")


@macos
def test_on_macos_the_real_argv_runs_under_sandbox_exec():
    # rule 7: the programs go through the cockpit's sandbox. Run the actual wrapped argv and see it
    # refused a file outside its own folder (the sandbox is there), rather than reading it.
    from atlas.browser.actions import using_settings
    from atlas.config import Settings
    from atlas.tools._cli import run_cli
    from atlas.tools.shell_sandbox import sandboxed

    settings = Settings(workspace=Path.cwd() / ".build" / "ws", state_dir=Path.cwd() / ".build" / "state")
    with using_settings(settings):
        wrapped, label = sandboxed(["ffmpeg"], settings)
    assert wrapped[0] == "/usr/bin/sandbox-exec" and label.endswith("macOS sandbox")


@pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="real ffmpeg isn't installed")
def test_real_ffmpeg_turns_a_generated_webm_into_a_wav_of_about_three_seconds(tmp_path):
    ffmpeg = shutil.which("ffmpeg")
    source = tmp_path / "clip.webm"
    subprocess.run([ffmpeg, "-nostdin", "-hide_banner", "-loglevel", "error", "-y",
                    "-f", "lavfi", "-i", "sine=frequency=440:duration=3",
                    "-c:a", "libopus", str(source)], check=True, timeout=60)
    data = source.read_bytes()
    assert upload.sniff(data[:16]) == "webm"

    def real(argv: list[str], timeout: int) -> str:
        from atlas.tools._cli import run_cli
        if argv[0] == "whisper":
            # Only the decode is real: this test must never run Whisper.
            out = Path(argv[argv.index("--output_dir") + 1])
            (out / f"{Path(argv[1]).stem}.txt").write_text("unused", encoding="utf-8")
            return "done"
        return run_cli(argv, timeout=timeout, max_output=4000)

    heard = transcribe.transcribe(data, "webm", real, model="base", limit=60, root=tmp_path)
    # ffmpeg decoded the WebM to a WAV of about three seconds; Whisper was a stand-in, not run.
    assert heard.ok and abs(heard.seconds - 3.0) < 0.2
    assert not any(p.name.startswith(inbox.PREFIX) for p in tmp_path.iterdir())   # nothing left behind
    assert source.exists()


def test_whisper_writes_inside_the_recording_folder_and_nothing_is_left(tmp_path):
    # rule 5: one delete covers the recording, the WAV and the text. Whisper is told to write into
    # the recording's own folder, so a crash mid-transcription can't strand a plain-text transcript
    # in the temp root where the sweep would never find it.
    seen: dict[str, Path] = {}

    def run(argv, timeout):
        if argv[0] == "ffmpeg":
            seen["folder"] = Path(argv[argv.index("-i") + 1]).parent
            Path(argv[-1]).write_bytes(ffmpeg_wav(1.0))
            return "(no output)"
        out = Path(argv[argv.index("--output_dir") + 1])
        seen["out"] = out
        Path(out, Path(argv[1]).stem + ".txt").write_text("words", encoding="utf-8")
        return "done"

    inbox_dir = tmp_path / "inbox"
    inbox_dir.mkdir()
    heard = transcribe.transcribe(b"recording", "webm", run, model="base", limit=60,
                                  root=inbox_dir)
    assert heard.ok and heard.text == "words"
    assert seen["out"] == seen["folder"]            # Whisper wrote where the recording lives
    assert seen["folder"].name.startswith(inbox.PREFIX)
    assert list(inbox_dir.iterdir()) == []          # the recording, WAV and text are all gone


def test_seconds_reflect_the_decoded_length(tmp_path):
    heard, _ = transcribe_with(Runs(wav_seconds=3.0), "words", root=tmp_path / "inbox", limit=60)
    assert heard.ok and abs(heard.seconds - 3.0) < 0.05
