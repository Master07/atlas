"""macOS permissions: which app macOS checks, lasting grants, the right Settings link.

From a real cockpit conversation (session e59b6ac7c30f): keystrokes failed with
"not allowed to send keystrokes (1002)", Atlas sent the user to enable Terminal
(the cockpit ran under the Claude app), agreed to "this session only" access that
macOS doesn't have, and opened a Settings link that showed iCloud on macOS 27.
"""

from __future__ import annotations

import plistlib
import sys
from pathlib import Path

import pytest

import atlas.platform.macos as mac
import atlas.tools  # noqa: F401  (registers tools)
import atlas.tools.shell as shell
from atlas.agent.prompts import build_system_prompt
from atlas.config import Settings
from atlas.platform.macos import (
    HostApp,
    MacOSPlatform,
    find_host_app,
    permission_hint,
    privacy_settings_url,
)
from atlas.safety.policy import decide
from atlas.tools import all_tools, get_tool

CLAUDE = HostApp("Claude", "/Applications/Claude.app")
OSA_1002 = (
    "147:181: execution error: System Events got an error: "
    "osascript is not allowed to send keystrokes. (1002)"
)
OSA_1743 = (
    "12:40: execution error: Not authorized to send Apple events to Lovable. (-1743)"
)


def _stem(bundle: str) -> str:
    return Path(bundle).stem


# --- 1. The app Atlas runs under ---------------------------------------------

#: The chain `ps` showed for the cockpit: Claude → Claude Helper → zsh → uv → python.
CLAUDE_PANEL = {
    500: (400, "/Users/u/atlas/.venv/bin/python3"),
    400: (300, "/opt/homebrew/bin/uv"),
    300: (200, "/bin/zsh"),
    200: (100, "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"),
    100: (1, "/Applications/Claude.app/Contents/MacOS/Claude"),
    1: (0, "/sbin/launchd"),
}


def test_host_app_is_claude_not_terminal_for_the_cockpit_chain() -> None:
    assert find_host_app(500, CLAUDE_PANEL, read_name=_stem) == CLAUDE


def test_host_app_prefers_the_process_macos_holds_responsible() -> None:
    # A cockpit started from the ChatGPT app's Codex: macOS names ChatGPT (pid 709).
    procs = {
        29326: (29317, "/Users/u/atlas/.venv/bin/python3"),
        29317: (1239, "uv"),
        1239: (1215, "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"),
        1215: (709, "/Applications/ChatGPT.app/Contents/Frameworks/Codex Framework.framework/Versions/1/Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)"),
        709: (1, "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT"),
    }
    host = find_host_app(29326, procs, responsible=709, read_name=_stem)
    assert host == HostApp("ChatGPT", "/Applications/ChatGPT.app")


def test_responsible_process_wins_when_the_parent_chain_has_no_app() -> None:
    # tmux: the server's parent is launchd, but macOS still holds Terminal responsible.
    procs = {
        50: (40, "/usr/bin/python3"),
        40: (1, "/opt/homebrew/bin/tmux"),
        1: (0, "/sbin/launchd"),
        30: (1, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"),
    }
    host = find_host_app(50, procs, responsible=30, read_name=_stem)
    assert host == HostApp("Terminal", "/System/Applications/Utilities/Terminal.app")


def test_framework_python_app_is_not_mistaken_for_the_host() -> None:
    procs = {
        10: (9, "/Library/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python"),
        9: (8, "/bin/zsh"),
        8: (1, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"),
    }
    host = find_host_app(10, procs, read_name=_stem)
    assert host == HostApp("Terminal", "/System/Applications/Utilities/Terminal.app")


def test_no_host_app_over_ssh() -> None:
    procs = {
        10: (9, "/usr/bin/python3"),
        9: (8, "-zsh"),
        8: (1, "/usr/sbin/sshd"),
        1: (0, "/sbin/launchd"),
    }
    assert find_host_app(10, procs, read_name=_stem) is None


def test_parent_loops_end_the_walk() -> None:
    procs = {10: (11, "/bin/zsh"), 11: (10, "/bin/zsh")}
    assert find_host_app(10, procs, read_name=_stem) is None


def test_bundle_name_comes_from_the_app_info(tmp_path: Path) -> None:
    bundle = tmp_path / "claude.app"
    (bundle / "Contents").mkdir(parents=True)
    (bundle / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleName": "Claude Code", "CFBundleIdentifier": "x"})
    )
    assert mac.bundle_name(str(bundle)) == "Claude Code"
    assert mac.bundle_name(str(tmp_path / "My Tool.app")) == "My Tool"


def test_host_app_is_none_off_macos(monkeypatch) -> None:
    monkeypatch.setattr(mac.sys, "platform", "linux")
    mac.host_app.cache_clear()
    try:
        assert mac.host_app() is None
    finally:
        mac.host_app.cache_clear()


# --- 3. The right Settings link for this macOS -------------------------------

@pytest.mark.parametrize(
    "section, anchor",
    [
        ("accessibility", "Privacy_Accessibility"),
        ("automation", "Privacy_Automation"),
        ("screen_recording", "Privacy_ScreenCapture"),
        ("full_disk_access", "Privacy_AllFiles"),
    ],
)
@pytest.mark.parametrize("version", [(13, 0), (15, 4), (27, 0, 1)])
def test_settings_link_on_macos_13_and_later(section: str, anchor: str, version) -> None:
    assert privacy_settings_url(section, version) == (
        f"x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?{anchor}"
    )


def test_settings_link_on_older_macos() -> None:
    assert privacy_settings_url("accessibility", (12, 7)) == (
        "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
    )


def test_unknown_settings_section_is_refused() -> None:
    with pytest.raises(ValueError):
        privacy_settings_url("icloud", (27, 0))


def test_screen_recording_label_follows_the_os() -> None:
    assert mac.privacy_section_label("screen_recording", (27, 0)) == "Screen & System Audio Recording"
    assert mac.privacy_section_label("screen_recording", (14, 5)) == "Screen Recording"
    assert mac.privacy_section_label("accessibility", (27, 0)) == "Accessibility"


def test_privacy_settings_tool_is_a_confirm_tool_for_macos_only() -> None:
    tool = get_tool("privacy_settings_open")
    assert tool is not None
    assert tool.risk == "confirm"
    assert tool.platforms == frozenset({"darwin"})
    assert set(tool.parameters["properties"]["section"]["enum"]) == {
        "accessibility", "automation", "screen_recording", "full_disk_access",
    }
    settings = Settings(workspace=Path("/tmp/atlas-test-workspace"))
    assert decide(tool, {"section": "accessibility"}, settings)[0] == "ask"
    settings.policy.mode = "readonly"
    assert decide(tool, {"section": "accessibility"}, settings)[0] == "deny"


def test_privacy_settings_tool_opens_the_right_page_and_explains(monkeypatch) -> None:
    opened: list[list[str]] = []
    monkeypatch.setattr(mac, "_open", lambda argv: opened.append(argv) or 0)
    monkeypatch.setattr(mac, "host_app", lambda: CLAUDE)
    monkeypatch.setattr(mac, "macos_version", lambda: (27, 0, 1))
    out = get_tool("privacy_settings_open").func(section="accessibility")
    assert opened == [[
        "open",
        "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_Accessibility",
    ]]
    assert "Privacy & Security → Accessibility" in out
    assert "Claude" in out and "Terminal" not in out
    assert "/Applications/Claude.app" in out
    # 1: the warning about what a host-app grant really allows.
    assert "everything started from Claude" in out
    # 2: a grant lasts until it's switched off; there's no "this session only".
    assert "until you switch it off" in out
    assert "no “this session only” option" in out


def test_privacy_settings_tool_reports_a_failed_open(monkeypatch) -> None:
    monkeypatch.setattr(mac, "_open", lambda argv: 1)
    monkeypatch.setattr(mac, "host_app", lambda: CLAUDE)
    monkeypatch.setattr(mac, "macos_version", lambda: (27, 0, 1))
    out = get_tool("privacy_settings_open").func(section="automation")
    assert out.startswith("ERROR")
    assert "Privacy & Security → Automation" in out


def test_privacy_settings_tool_with_an_unknown_host_app(monkeypatch) -> None:
    monkeypatch.setattr(mac, "_open", lambda argv: 0)
    monkeypatch.setattr(mac, "host_app", lambda: None)
    monkeypatch.setattr(mac, "macos_version", lambda: (27, 0, 1))
    out = get_tool("privacy_settings_open").func(section="accessibility")
    # Under launchd (the Telegram deployment) macOS checks the Atlas program itself.
    assert "the app Atlas was started from" in out
    assert "the Atlas program itself" in out and "background service" in out
    assert "Terminal" not in out
    assert "quit the app Atlas was started from" not in out


# --- 1. Error text names the host app ---------------------------------------

def test_keystroke_error_names_the_host_app_and_warns() -> None:
    hint = permission_hint(OSA_1002, CLAUDE)
    assert hint is not None
    assert "Accessibility" in hint
    assert "Claude" in hint and "Terminal" not in hint.replace("not Terminal", "")
    assert "everything started from Claude" in hint
    assert "until it's switched off" in hint


def test_automation_error_names_automation() -> None:
    hint = permission_hint(OSA_1743, CLAUDE)
    assert hint is not None and "Automation" in hint and "Claude" in hint


def test_assistive_access_error_is_accessibility() -> None:
    hint = permission_hint(
        'execution error: System Events got an error: osascript is not allowed assistive access. (-1719)',
        CLAUDE,
    )
    assert hint is not None and "Accessibility" in hint


def test_unrelated_errors_get_no_hint() -> None:
    assert permission_hint("ls: /nope: No such file or directory", CLAUDE) is None


def test_hint_without_a_known_host_app() -> None:
    hint = permission_hint(OSA_1002, None)
    assert hint is not None and "the app Atlas was started from" in hint
    # With no app found, Atlas may be a background service: then macOS checks the
    # Atlas program itself, so the note must not say the opposite.
    assert "not Atlas itself" not in hint
    assert "the Atlas program itself" in hint and "background service" in hint


class _MacWithSh(MacOSPlatform):
    """macOS rules with a POSIX shell that exists on every CI host."""

    def shell_argv(self, command: str) -> list[str]:
        return ["/bin/sh", "-c", command]


@pytest.mark.skipif(sys.platform == "win32", reason="needs /bin/sh")
def test_shell_run_adds_the_hint_after_the_verbatim_output(monkeypatch) -> None:
    monkeypatch.setattr(shell, "current", lambda: _MacWithSh())
    monkeypatch.setattr(mac, "host_app", lambda: CLAUDE)
    out = shell.shell_run(f"echo '{OSA_1002}' >&2; exit 1")
    assert out.startswith("exit=1\n[stderr]\n" + OSA_1002)
    note = out[len("exit=1\n[stderr]\n" + OSA_1002):]
    assert "Claude" in note and "Accessibility" in note


@pytest.mark.skipif(sys.platform == "win32", reason="needs /bin/sh")
def test_shell_run_adds_no_hint_when_the_command_succeeds(monkeypatch) -> None:
    monkeypatch.setattr(shell, "current", lambda: _MacWithSh())
    monkeypatch.setattr(mac, "host_app", lambda: CLAUDE)
    out = shell.shell_run(f"echo '{OSA_1002}' >&2; exit 0")
    assert out == "exit=0\n[stderr]\n" + OSA_1002


@pytest.mark.skipif(sys.platform == "win32", reason="needs /bin/sh")
def test_shell_run_adds_no_hint_off_macos(monkeypatch) -> None:
    from atlas.platform.linux import LinuxPlatform

    monkeypatch.setattr(shell, "current", lambda: LinuxPlatform())
    out = shell.shell_run(f"echo '{OSA_1002}' >&2; exit 1")
    assert out == "exit=1\n[stderr]\n" + OSA_1002


# --- 1, 2. The system prompt --------------------------------------------------

def _mac_prompt(monkeypatch, tmp_path: Path, host: HostApp | None = CLAUDE) -> str:
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    monkeypatch.setattr(mac, "host_app", lambda: host)
    monkeypatch.setattr(mac, "accessibility_allowed", lambda: False)
    monkeypatch.setattr(mac, "screen_recording_allowed", lambda: False)
    monkeypatch.setattr(mac, "macos_version", lambda: (27, 0, 1))
    return build_system_prompt(Settings(workspace=tmp_path), all_tools())


def test_mac_prompt_names_the_host_app(monkeypatch, tmp_path: Path) -> None:
    prompt = _mac_prompt(monkeypatch, tmp_path)
    assert "Atlas runs under Claude (/Applications/Claude.app)" in prompt
    assert "not Terminal" in prompt
    assert "everything started from Claude" in prompt
    # The permissions as they stood when the conversation started.
    assert "Accessibility: off" in prompt
    assert "Screen & System Audio Recording: off" in prompt


def test_mac_prompt_does_not_say_not_terminal_when_terminal_is_the_host(monkeypatch, tmp_path: Path) -> None:
    terminal = HostApp("Terminal", "/System/Applications/Utilities/Terminal.app")
    prompt = _mac_prompt(monkeypatch, tmp_path, host=terminal)
    assert "Atlas runs under Terminal" in prompt
    assert "not Terminal" not in prompt
    assert "not Terminal" not in (permission_hint(OSA_1002, terminal) or "")


def test_mac_prompt_has_the_permission_rules(monkeypatch, tmp_path: Path) -> None:
    prompt = _mac_prompt(monkeypatch, tmp_path).lower()
    # Never casually: explain, and let the user decide.
    assert "only when a task needs it" in prompt
    assert "let the user decide" in prompt
    # 2: no "this session only" grant.
    assert "no “this session only” permission" in prompt
    assert "how to switch it off" in prompt
    # 3: no hand-made Settings links.
    assert "privacy_settings_open" in prompt
    assert "never write a system settings link yourself" in prompt


def test_mac_prompt_with_an_unknown_host_app(monkeypatch, tmp_path: Path) -> None:
    prompt = _mac_prompt(monkeypatch, tmp_path, host=None)
    assert "Atlas couldn't find an app it runs under" in prompt
    assert "macOS checks the Atlas program itself" in prompt
    assert "ask the user how they started atlas" in prompt.lower()
    assert "not Atlas itself" not in prompt


def test_prompt_off_macos_has_no_mac_permissions_section(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "linux")
    monkeypatch.setattr(mac, "host_app", lambda: CLAUDE)
    prompt = build_system_prompt(Settings(workspace=tmp_path), all_tools())
    assert "## macOS permissions" not in prompt


# --- The shell timeout unit ---------------------------------------------------

def test_shell_timeout_says_seconds_and_the_cap() -> None:
    timeout = get_tool("shell_run").parameters["properties"]["timeout"]
    assert timeout["description"] == "Seconds, at most 300."
