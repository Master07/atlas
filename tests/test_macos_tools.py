from __future__ import annotations

import atlas.tools.macos as macos  # noqa: F401
from atlas.tools import get_tool
from atlas.tools.macos import _things_add_argv, _things_search_argv

EXPECTED = {
    "imessage_chats",
    "imessage_history",
    "imessage_send",
    "reminder_list",
    "reminder_add",
    "things_search",
    "things_add",
    "sonos_status",
    "sonos_volume",
    "peekaboo_list_apps",
    "peekaboo_screenshot",
}


def test_expected_tools_registered() -> None:
    for name in EXPECTED:
        assert get_tool(name) is not None, name


def test_missing_binary_reports_clearly() -> None:
    out = macos._run(["atlas-no-such-binary-xyz"])
    assert "not installed" in out


def test_things_search_puts_options_before_query() -> None:
    argv = _things_search_argv("my query", 5)
    assert argv[0:2] == ["things", "search"]
    assert argv[-1] == "my query"
    assert argv.index("--") < argv.index("my query")
    assert "--limit" in argv


def test_things_add_puts_options_before_title() -> None:
    argv = _things_add_argv("Buy milk", None, "Errands", "today", None, None)
    assert argv[0:2] == ["things", "add"]
    assert argv[-1] == "Buy milk"
    assert argv[-2] == "--"
    assert "--list=Errands" in argv
    assert "--when=today" in argv


def test_things_add_guards_dash_prefixed_title() -> None:
    argv = _things_add_argv("-not-a-flag", None, None, None, None, None)
    assert argv[-2:] == ["--", "-not-a-flag"]
