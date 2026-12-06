"""Phase 4c section 5: the user guide and known limits describe starting at
login and desktop notifications, in plain English."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_user_guide_describes_the_service_commands() -> None:
    guide = (ROOT / "docs" / "USER_GUIDE.md").read_text(encoding="utf-8")
    for command in ("atlas service install", "atlas service status", "atlas service uninstall"):
        assert command in guide
    assert "notifications.desktop" in guide


def test_known_limits_records_the_notification_limits() -> None:
    limits = (ROOT / "docs" / "KNOWN_LIMITS.md").read_text(encoding="utf-8")
    assert "notification settings" in limits  # macOS visibility depends on them
    assert "Windows desktop notifications aren't there yet" in limits
    assert "Unified single-install approvals store" in limits
    assert "external drive" in limits
