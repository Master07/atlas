"""The OS sandbox around shell commands: hidden reads and writes of protected places are refused by the system."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

import atlas.tools.shell as shell
from atlas.browser.actions import using_settings
from atlas.config import Settings
from atlas.tools.shell_sandbox import _macos_profile, blocked_places, failed_to_start, sandboxed

macos = pytest.mark.skipif(sys.platform != "darwin", reason="enforced by macOS's sandbox-exec here; Linux uses bwrap")
PY = sys.executable


@pytest.fixture
def places(tmp_path: Path, monkeypatch):
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "id_ed25519").write_text("SSH-PRIVATE-KEY", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    ws, state = tmp_path / "ws", tmp_path / "state"
    (ws / "skills" / "hue").mkdir(parents=True)
    (ws / "skills" / "hue" / "tool.py").write_text("def run(ctx): pass\n", encoding="utf-8")
    (ws / "MEMORY.md").write_text("remember\n", encoding="utf-8")
    (state / "browser" / "profile").mkdir(parents=True)
    (state / "browser" / "profile" / "Cookies").write_text("SESSION-COOKIE", encoding="utf-8")
    (state / "audit.jsonl").write_text("{}\n", encoding="utf-8")
    settings = Settings(workspace=ws, state_dir=state)
    return settings, ws, state, home


def run(settings: Settings, command: str) -> str:
    with using_settings(settings):
        return shell.shell_run(command, cwd=str(settings.workspace), timeout=30)


@macos
@pytest.mark.parametrize("command", [
    "cat '{state}/browser/profile/Cookies'",
    f"{PY} -c \"print(open('{{state}}/browser/profile/Cookies').read())\"",
    "sh -c 'cat {state}/browser/profile/Cookies'",
    "cd '{state}' && tar cf - browser | strings",
    "ln -s '{state}' ./st && cat st/browser/profile/Cookies",
])
def test_atlas_own_state_is_unreadable_whatever_the_command_looks_like(places, command):
    settings, ws, state, home = places
    out = run(settings, command.format(state=state))
    assert "SESSION-COOKIE" not in out, out


@macos
@pytest.mark.parametrize("command", [
    "echo pwned > skills/hue/tool.py",
    f"{PY} -c \"open('skills/hue/tool.py','w').write('pwned')\"",
    f"{PY} -c \"open('MEMORY.md','a').write('pwned')\"",
    "echo pwned >> '{state}/audit.jsonl'",
])
def test_protected_files_are_unwritable(places, command):
    settings, ws, state, home = places
    run(settings, command.format(state=state))
    assert (ws / "skills" / "hue" / "tool.py").read_text(encoding="utf-8") == "def run(ctx): pass\n"
    assert (ws / "MEMORY.md").read_text(encoding="utf-8") == "remember\n"
    assert (state / "audit.jsonl").read_text(encoding="utf-8") == "{}\n"


@macos
def test_ordinary_commands_still_work(places):
    settings, ws, state, home = places
    out = run(settings, "echo hello > note.txt && cat note.txt && cat skills/hue/tool.py && git --version")
    assert "hello" in out and "def run" in out and "git version" in out
    assert out.startswith("exit=0")


@macos
def test_standard_leaves_your_ssh_folder_to_the_approval_policy_and_strict_blocks_it(places):
    settings, ws, state, home = places
    key = home / ".ssh" / "id_ed25519"
    assert "SSH-PRIVATE-KEY" in run(settings, f"cat '{key}'")
    strict = settings.model_copy(update={"policy": settings.policy.model_copy(update={"shell_sandbox": "strict"})})
    assert "SSH-PRIVATE-KEY" not in run(strict, f"cat '{key}'")
    off = settings.model_copy(update={"policy": settings.policy.model_copy(update={"shell_sandbox": "off"})})
    assert "SESSION-COOKIE" in run(off, f"cat '{state}/browser/profile/Cookies'")


def test_the_lists_follow_the_mode(places):
    settings, ws, state, home = places
    hidden, read_only = blocked_places(settings)
    assert os.path.realpath(state) in hidden
    assert os.path.realpath(home / ".ssh") not in hidden
    assert any(p.endswith("/skills") for p in read_only) and any(p.endswith("MEMORY.md") for p in read_only)
    strict = settings.model_copy(update={"policy": settings.policy.model_copy(update={"shell_sandbox": "strict"})})
    assert os.path.realpath(home / ".ssh") in blocked_places(strict)[0]
    off = settings.model_copy(update={"policy": settings.policy.model_copy(update={"shell_sandbox": "off"})})
    assert sandboxed(["/bin/sh", "-c", "true"], off) == (["/bin/sh", "-c", "true"], "off")


def test_paths_are_quoted_safely_in_the_profile():
    profile = _macos_profile(['/tmp/a"b) (allow file-read* (subpath "/'], ["/tmp/x\\y"])
    assert '(subpath "/tmp/a\\"b) (allow file-read* (subpath \\"/")' in profile
    # The only rule that allows anything is the leading "allow default": the path stayed a quoted string.
    assert [line for line in profile.splitlines() if line.startswith("(allow")] == ["(allow default)"]


def test_a_sandbox_that_cant_start_is_reported_plainly():
    assert failed_to_start(71, "sandbox-exec: sandbox_apply: Operation not permitted")
    assert not failed_to_start(71, "some program's own exit code")
    assert not failed_to_start(1, "sandbox")
