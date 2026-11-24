from __future__ import annotations

from pathlib import Path

import atlas.platform as platform


def test_current_defaults_to_host(monkeypatch) -> None:
    monkeypatch.delenv("ATLAS_PLATFORM", raising=False)
    assert platform.current().name == platform._host_name()


def test_override_selects_windows(monkeypatch) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    assert platform.current().name == "win32"


def test_unknown_override_falls_back_to_linux(monkeypatch) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "beos")
    assert platform.current().name == "linux"


def test_shell_argv_per_platform(monkeypatch) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    assert platform.current().shell_argv("ls")[:2] == ["/bin/zsh", "-c"]

    monkeypatch.setenv("ATLAS_PLATFORM", "linux")
    assert platform.current().shell_argv("ls")[:2] == ["/bin/sh", "-c"]

    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    assert platform.current().shell_argv("ls")[1:3] == ["-NoProfile", "-Command"]


def test_macos_deny_pack(monkeypatch) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    names = [str(p).replace("\\", "/") for p in platform.current().default_deny_paths()]
    assert any("Library/Messages" in n for n in names)
    assert any(".ssh" in n for n in names)
    assert any("openclaw" in n for n in names)


def test_windows_deny_pack(monkeypatch) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    names = [str(p) for p in platform.current().default_deny_paths()]
    assert any("Microsoft\\Credentials" in n for n in names)
    assert any("Chrome\\User Data" in n for n in names)
    assert any("System32\\config" in n for n in names)


def test_windows_pack_denies_representative_commands(monkeypatch) -> None:
    """Behaviour, not pattern presence: each representative command is denied (F19)."""
    import atlas.tools  # noqa: F401  (registers tools)
    from atlas.config import Settings
    from atlas.safety.policy import decide
    from atlas.tools import get_tool

    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    settings = Settings(workspace=Path("/tmp/atlas-win-ws"), state_dir=Path("/tmp/atlas-win-st"))
    for command in (
        "Remove-Item C:\\temp -Recurse",
        "vssadmin delete shadows /all",
        "Set-ExecutionPolicy Bypass",
        "powershell -EncodedCommand AA==",
        "reg delete HKCU\\X /f",
    ):
        decision, _ = decide(get_tool("shell_run"), {"command": command}, settings)
        assert decision == "deny", command


def test_common_patterns_on_every_platform(monkeypatch) -> None:
    import atlas.tools  # noqa: F401
    from atlas.config import Settings
    from atlas.safety.policy import decide
    from atlas.tools import get_tool

    settings = Settings(workspace=Path("/tmp/atlas-ws"), state_dir=Path("/tmp/atlas-st"))
    for name in ("darwin", "win32", "linux"):
        monkeypatch.setenv("ATLAS_PLATFORM", name)
        decision, _ = decide(get_tool("shell_run"), {"command": "sudo ls"}, settings)
        assert decision == "deny", name


def test_trash_uses_send2trash(monkeypatch, tmp_path: Path) -> None:
    import atlas.platform.base as base

    seen: list[str] = []
    monkeypatch.setattr(base, "send2trash", lambda p: seen.append(p))
    message = platform.current().trash(tmp_path / "x")
    assert seen == [str(tmp_path / "x")]
    assert "Trash" in message


def test_list_apps_uses_psutil(monkeypatch) -> None:
    import atlas.platform.base as base

    class _Proc:
        def __init__(self, name):
            self.info = {"name": name}

    monkeypatch.setattr(
        base.psutil,
        "process_iter",
        lambda attrs: [_Proc("Zed"), _Proc("Finder"), _Proc(None)],
    )
    assert platform.current().list_apps() == ["Finder", "Zed"]


def test_screenshot_uses_mss(monkeypatch, tmp_path: Path) -> None:
    import atlas.platform.base as base

    calls: dict = {}

    class _Sct:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def shot(self, mon=None, output=None):
            calls["mon"] = mon
            calls["output"] = output

    fake_mss = type("M", (), {"mss": staticmethod(lambda: _Sct())})
    monkeypatch.setattr(base, "mss", fake_mss)
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    out = platform.current().screenshot(tmp_path / "shot.png")
    assert calls["output"].endswith("shot.png")
    assert "screenshot" in out
