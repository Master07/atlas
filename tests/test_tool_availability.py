from __future__ import annotations

from atlas.tools import all_tools, get_tool, tool_reason
from atlas.tools.base import Tool


def test_macos_only_tool_hidden_on_windows(monkeypatch) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    names = {t.name for t in all_tools()}
    assert "imessage_chats" not in names
    assert "things_search" not in names


def test_reason_is_platform_label(monkeypatch) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    assert tool_reason(get_tool("imessage_chats")) == "macOS only"


def test_available_only_false_includes_hidden(monkeypatch) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    names = {t.name for t in all_tools(available_only=False)}
    assert "imessage_chats" in names


def test_missing_binary_is_reported(monkeypatch) -> None:
    tool_obj = Tool(
        "needs_binary",
        "d",
        {"type": "object"},
        "safe",
        lambda: "",
        requires=("atlas-no-such-binary-xyz",),
    )
    assert "missing binary" in (tool_reason(tool_obj) or "")


def test_cross_platform_tool_available(monkeypatch) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "linux")
    assert tool_reason(get_tool("screen_capture")) is None
    assert tool_reason(get_tool("apps_list")) is None


def test_peekaboo_aliases_registered() -> None:
    assert get_tool("peekaboo_screenshot") is not None
    assert get_tool("peekaboo_list_apps") is not None
