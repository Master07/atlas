"""Screenshots: Atlas gets the text on them, and never pretends to have seen more.

In session e59b6ac7c30f Atlas took a screenshot it couldn't look at (the model only
gets text), read its size with `sips`, then said "I familiarized myself with
Lovable" and later asked the user to paste the screenshot so it could OCR it.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import atlas.platform.macos as mac
import atlas.tools  # noqa: F401  (registers tools)
import atlas.tools.system as system
from atlas.agent.prompts import build_system_prompt
from atlas.config import Settings
from atlas.platform.base import BasePlatform
from atlas.platform.macos import HostApp, MacOSPlatform
from atlas.tools import all_tools, get_tool

CLAUDE = HostApp("Claude", "/Applications/Claude.app")


class _FakeMac(MacOSPlatform):
    def __init__(self, text: str | None) -> None:
        self.text = text
        self.read: list[Path] = []

    def screenshot(self, path: Path, app: str | None = None) -> str:
        path.write_bytes(b"png")
        return f"saved screenshot to {path}"

    def image_text(self, path: Path) -> str | None:
        self.read.append(path)
        return self.text


@pytest.fixture
def mac_host(monkeypatch):
    monkeypatch.setattr(mac, "host_app", lambda: CLAUDE)
    monkeypatch.setattr(mac, "screen_recording_allowed", lambda: True)
    monkeypatch.setattr(mac, "macos_version", lambda: (27, 0, 1))


def test_screenshot_result_carries_the_text_on_it_verbatim(monkeypatch, tmp_path, mac_host) -> None:
    fake = _FakeMac("Create a new project\nmy_file.txt  {\"a\": 1}")
    monkeypatch.setattr(system, "current", lambda: fake)
    shot = tmp_path / "shot.png"
    out = system.screen_capture(path=str(shot))
    assert out.startswith(f"saved screenshot to {shot}")
    assert fake.read == [shot]
    # The user's data stays verbatim: underscores, spacing and JSON included.
    assert "Create a new project\nmy_file.txt  {\"a\": 1}" in out
    assert "Atlas can't see the picture itself" in out


def test_screenshot_with_no_readable_text_says_so(monkeypatch, tmp_path, mac_host) -> None:
    monkeypatch.setattr(system, "current", lambda: _FakeMac(""))
    out = system.screen_capture(path=str(tmp_path / "shot.png"))
    assert "No text could be read from the screenshot" in out
    assert "Atlas can't see the picture itself" in out
    assert "doesn't know what it shows" in out


def test_screenshot_without_text_recognition_says_atlas_cannot_see_it(monkeypatch, tmp_path) -> None:
    class Plain(BasePlatform):
        def screenshot(self, path: Path, app: str | None = None) -> str:
            path.write_bytes(b"png")
            return f"saved screenshot to {path}"

    monkeypatch.setattr(system, "current", lambda: Plain())
    out = system.screen_capture(path=str(tmp_path / "shot.png"))
    assert "Atlas can't see the picture itself" in out
    assert "couldn't read the text on it" in out
    assert "ask the user to describe" in out


def test_screenshot_says_when_screen_recording_is_off(monkeypatch, tmp_path, mac_host) -> None:
    monkeypatch.setattr(mac, "screen_recording_allowed", lambda: False)
    monkeypatch.setattr(system, "current", lambda: _FakeMac("Finder File Edit"))
    out = system.screen_capture(path=str(tmp_path / "shot.png"))
    assert "Screen & System Audio Recording" in out
    assert "Claude" in out
    assert "only the desktop and the menu bar" in out


def test_screen_recording_note_without_a_known_host_app(monkeypatch, tmp_path, mac_host) -> None:
    monkeypatch.setattr(mac, "host_app", lambda: None)
    monkeypatch.setattr(mac, "screen_recording_allowed", lambda: False)
    monkeypatch.setattr(system, "current", lambda: _FakeMac("Finder"))
    out = system.screen_capture(path=str(tmp_path / "shot.png"))
    assert "the app Atlas was started from" in out


def test_long_text_is_cut_with_a_note(monkeypatch, tmp_path, mac_host) -> None:
    monkeypatch.setattr(system, "current", lambda: _FakeMac("x" * 50_000))
    out = system.screen_capture(path=str(tmp_path / "shot.png"))
    assert "x" * 10_000 in out and "x" * 10_001 not in out
    assert "The rest of the text was cut." in out


def test_app_window_fallback_says_it_captured_the_whole_screen(monkeypatch, tmp_path) -> None:
    import atlas.platform.base as base

    class _Sct:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def shot(self, mon=None, output=None):
            Path(output).write_bytes(b"png")

    monkeypatch.setattr(base, "mss", type("M", (), {"mss": staticmethod(lambda: _Sct())}))

    def no_peekaboo(*args, **kwargs):
        raise FileNotFoundError("peekaboo")

    monkeypatch.setattr(mac.subprocess, "run", no_peekaboo)
    out = MacOSPlatform().screenshot(tmp_path / "shot.png", "Lovable")
    assert out.startswith(f"saved screenshot to {tmp_path / 'shot.png'}")
    assert "the whole screen" in out and "only the Lovable window" in out


def test_screen_capture_description_is_honest() -> None:
    description = get_tool("screen_capture").description
    assert "text" in description.lower()
    assert "can't see the picture" in description


def test_prompt_forbids_claiming_what_no_tool_result_shows(tmp_path: Path) -> None:
    prompt = build_system_prompt(Settings(workspace=tmp_path), all_tools())
    lower = prompt.lower()
    assert "never claim to have seen, read or understood" in lower
    assert "can't receive images" in lower
    assert "never ask the user to paste or attach" in lower


# --- macOS text recognition --------------------------------------------------

def test_image_text_runs_the_built_in_text_recognition(monkeypatch, tmp_path) -> None:
    seen: dict = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["input"] = kwargs.get("input")
        return subprocess.CompletedProcess(argv, 0, stdout="Line one\nLine two\n", stderr="")

    monkeypatch.setattr(mac, "_run_text_recognition", fake_run)
    out = MacOSPlatform().image_text(tmp_path / "shot.png")
    assert out == "Line one\nLine two"
    assert seen["argv"] == ["osascript", "-", str(tmp_path / "shot.png")]
    assert 'use framework "Vision"' in seen["input"]


@pytest.mark.parametrize(
    "outcome",
    [
        subprocess.CompletedProcess([], 1, stdout="", stderr="execution error (-2700)"),
        FileNotFoundError("osascript"),
        subprocess.TimeoutExpired("osascript", 60),
    ],
)
def test_image_text_failures_mean_no_text(monkeypatch, tmp_path, outcome) -> None:
    def fake_run(argv, **kwargs):
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(mac, "_run_text_recognition", fake_run)
    assert MacOSPlatform().image_text(tmp_path / "shot.png") is None


def test_other_platforms_read_no_text(tmp_path) -> None:
    assert BasePlatform().image_text(tmp_path / "shot.png") is None


_MAKE_IMAGE = r"""
ObjC.import('AppKit');
function run(argv) {
  var img = $.NSImage.alloc.initWithSize($.NSMakeSize(900, 200));
  img.lockFocus;
  $.NSColor.whiteColor.setFill;
  $.NSRectFill($.NSMakeRect(0, 0, 900, 200));
  var attrs = $.NSDictionary.dictionaryWithObjectForKey($.NSFont.systemFontOfSize(40), $.NSFontAttributeName);
  $('Create a new project').drawAtPointWithAttributes($.NSMakePoint(30, 80), attrs);
  img.unlockFocus;
  var rep = $.NSBitmapImageRep.imageRepWithData(img.TIFFRepresentation);
  rep.representationUsingTypeProperties($.NSBitmapImageFileTypePNG, $()).writeToFileAtomically(argv[0], true);
  return 'ok';
}
"""


@pytest.mark.skipif(
    sys.platform != "darwin" or shutil.which("osascript") is None,
    reason="macOS text recognition only",
)
def test_real_text_recognition_reads_a_rendered_image(tmp_path) -> None:
    image = tmp_path / "sample.png"
    subprocess.run(
        ["osascript", "-l", "JavaScript", "-", str(image)],
        input=_MAKE_IMAGE, text=True, capture_output=True, check=True, timeout=60,
    )
    assert image.is_file()
    assert MacOSPlatform().image_text(image) == "Create a new project"
