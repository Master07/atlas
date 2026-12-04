"""Phase 8 section 4: the voice docs exist and say the plain-English things they must."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_the_voice_guide_explains_setup_and_what_happens_to_a_recording() -> None:
    guide = (ROOT / "docs" / "web" / "VOICE.md").read_text(encoding="utf-8")
    assert "Whisper" in guide and "ffmpeg" in guide
    assert "downloads the speech model" in guide
    assert "Nothing is sent" in guide
    assert "60 seconds" in guide and "2 MB" in guide
    assert "from a phone" in guide.lower()


def test_known_limits_names_the_voice_limits() -> None:
    limits = (ROOT / "docs" / "KNOWN_LIMITS.md").read_text(encoding="utf-8")
    assert "Voice needs Whisper and ffmpeg" in limits
    assert "Built, not yet tried on a real phone" in limits


def test_the_user_guide_points_at_voice() -> None:
    guide = (ROOT / "docs" / "USER_GUIDE.md").read_text(encoding="utf-8")
    assert "web/VOICE.md" in guide


def test_the_leftovers_line_says_voice_is_built() -> None:
    leftovers = (ROOT / "docs" / "handoff" / "LEFTOVERS.md").read_text(encoding="utf-8")
    assert "push-to-talk in the cockpit is built" in leftovers
