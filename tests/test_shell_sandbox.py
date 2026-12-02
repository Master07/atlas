"""The OS sandbox around shell commands: hidden reads and writes of protected places are refused by the system."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

import atlas.tools.shell as shell
from atlas.browser.actions import using_settings
from atlas.config import Settings
import atlas.tools.shell_sandbox as shell_sandbox
from atlas.tools._cli import run_cli
from atlas.tools.shell_sandbox import (
    _BWRAP,
    _linux_args,
    _macos_profile,
    blocked_places,
    failed_to_start,
    refuses_without_sandbox,
    sandboxed,
)
from atlas.tools.streaming import CallStream, call_stream
from atlas.tools.voice import speak_argv

macos = pytest.mark.skipif(sys.platform != "darwin", reason="enforced by macOS's sandbox-exec here; Linux uses bwrap")
PY = sys.executable


@pytest.fixture
def places(tmp_path: Path, monkeypatch):
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "id_ed25519").write_text("SSH-PRIVATE-KEY", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))  # Windows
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
    posix = [p.replace("\\", "/") for p in read_only]
    assert any(p.endswith("/skills") for p in posix) and any(p.endswith("MEMORY.md") for p in posix)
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
    assert failed_to_start(1, "bwrap: setting up uid map: Permission denied")
    assert not failed_to_start(71, "some program's own exit code")
    assert not failed_to_start(1, "sandbox")
    # The sandbox started and the program wasn't there: that's "not installed", not a sandbox failure.
    assert not failed_to_start(71, "sandbox-exec: execvp() of 'imsg' failed: No such file or directory")


def _with(settings, **policy):
    return settings.model_copy(update={"policy": settings.policy.model_copy(update=policy)})


def _marker(settings) -> Path:
    marker = settings.state_dir / "marker"
    marker.write_text("STATE-MARKER", encoding="utf-8")
    return marker


@macos
def test_moving_a_folder_above_a_protected_place_is_refused(places):
    settings, ws, state, home = places
    _marker(settings)
    parent = state.parent
    out = run(settings, f"mv '{parent}' '{parent}-moved' && cat '{parent}-moved/state/marker'; "
                        f"mv '{parent}-moved' '{parent}' 2>/dev/null; true")
    assert "STATE-MARKER" not in out and parent.exists()
    out = run(settings, f"mv '{ws}' '{ws}-moved' && echo pwned >> '{ws}-moved/MEMORY.md'; mv '{ws}-moved' '{ws}' 2>/dev/null")
    assert (ws / "MEMORY.md").read_text(encoding="utf-8") == "remember\n"
    # Swapping a parent with another folder (renamex_np RENAME_SWAP) is refused too.
    (parent.parent / "other").mkdir()
    out = run(settings, f"{PY} -c \"import ctypes;l=ctypes.CDLL(None);print('rc', l.renamex_np(b'{parent}', "
                        f"b'{parent.parent / 'other'}', 2))\"")
    assert "rc -1" in out and (state / "marker").exists()
    # Ordinary moves and deletes inside the workspace still work.
    assert run(settings, "mkdir d && mv d e && rmdir e && echo x > a && mv a b && rm b && echo fine").endswith("fine")


@macos
def test_folders_with_letters_outside_ascii_are_protected(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    ws, state = tmp_path / "café" / "ws", tmp_path / "café" / "état"
    ws.mkdir(parents=True)
    state.mkdir(parents=True)
    (ws / "MEMORY.md").write_text("remember\n", encoding="utf-8")
    settings = Settings(workspace=ws, state_dir=state)
    _marker(settings)
    out = run(settings, f"cat '{state}/marker'; echo pwned >> MEMORY.md")
    assert "STATE-MARKER" not in out
    assert (ws / "MEMORY.md").read_text(encoding="utf-8") == "remember\n"


@macos
def test_a_symlinked_protected_file_or_state_folder_cant_be_replaced(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    real_ws, real_state = tmp_path / "real-ws", tmp_path / "real-state"
    real_ws.mkdir()
    real_state.mkdir()
    (real_ws / "MEMORY.md").write_text("remember\n", encoding="utf-8")
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "MEMORY.md").symlink_to(real_ws / "MEMORY.md")
    (tmp_path / "state").symlink_to(real_state)
    settings = Settings(workspace=ws, state_dir=tmp_path / "state")
    run(settings, "rm MEMORY.md; echo replaced > MEMORY.md")
    assert (ws / "MEMORY.md").is_symlink() and (ws / "MEMORY.md").read_text(encoding="utf-8") == "remember\n"
    run(settings, f"rm '{tmp_path}/state'; mkdir '{tmp_path}/state'")
    assert (tmp_path / "state").is_symlink()


@macos
def test_the_data_volume_spelling_of_a_path_is_protected_too(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    real = os.path.realpath(tmp_path)
    data = Path("/System/Volumes/Data" + real)
    if not data.exists():
        pytest.skip("no Data volume here")
    (Path(real) / "ws").mkdir()
    (Path(real) / "state").mkdir()
    settings = Settings(workspace=Path(real) / "ws", state_dir=data / "state")
    _marker(settings)
    assert "STATE-MARKER" not in run(settings, f"cat '{real}/state/marker'")


def test_this_machines_own_folders_are_hidden_whatever_platform_atlas_acts_as(places, monkeypatch):
    from atlas.platform import _FACTORIES, _host_name

    settings, ws, state, home = places
    host = [os.path.realpath(d) for d in _FACTORIES[_host_name()]().config_state_dirs()]
    other = next(name for name in _FACTORIES if name != _host_name())
    monkeypatch.setenv("ATLAS_PLATFORM", other)
    hidden = blocked_places(settings)[0]
    assert all(d in hidden for d in host)


@macos
def test_settings_and_key_files_atlas_loads_from_elsewhere_are_covered(places, monkeypatch):
    settings, ws, state, home = places
    (ws / ".env").write_text("OPENAI_API_KEY=ENV-FILE-MARKER\n", encoding="utf-8")
    (ws / "atlas.toml").write_text("# mine\n", encoding="utf-8")
    custom = ws / "custom.toml"
    custom.write_text("# custom\n", encoding="utf-8")
    monkeypatch.chdir(ws)
    monkeypatch.setenv("ATLAS_CONFIG", str(custom))
    out = run(settings, "cat .env; echo x >> atlas.toml; echo x >> custom.toml; cat atlas.toml custom.toml")
    assert "ENV-FILE-MARKER" not in out
    assert (ws / "atlas.toml").read_text(encoding="utf-8") == "# mine\n"
    assert custom.read_text(encoding="utf-8") == "# custom\n"


@macos
def test_the_heartbeat_instructions_are_protected(places):
    settings, ws, state, home = places
    run(settings, "echo 'do something else' > HEARTBEAT.md")
    assert not (ws / "HEARTBEAT.md").exists()


def test_commands_never_get_atlas_own_input(places):
    settings, ws, state, home = places
    # With Atlas's input inherited, `cat` would read it (or wait on it until the timeout).
    reads_input = "[Console]::In.ReadToEnd() | Out-Null; Write-Output done" if os.name == "nt" else "cat; echo done"
    out = run(settings, reads_input)
    assert out.startswith("exit=0") and out.endswith("done")


def test_the_audit_log_says_how_the_command_was_sandboxed(places):
    settings, ws, state, home = places
    stream = CallStream()
    with call_stream(stream):
        run(settings, "true")
    # "standard: macOS sandbox", "standard: Linux bubblewrap", or "unavailable: …" where there's none.
    assert stream.sandbox and stream.sandbox.split(":")[0] in ("standard", "unavailable")
    with call_stream(stream):
        run(_with(settings, shell_sandbox="off"), "true")
    assert stream.sandbox == "off"


def test_strict_never_runs_a_command_without_the_sandbox(places, monkeypatch):
    settings, ws, state, home = places
    strict = _with(settings, shell_sandbox="strict")
    assert refuses_without_sandbox(strict, "unavailable: no sandbox for this system")
    assert not refuses_without_sandbox(settings, "unavailable: no sandbox for this system")
    monkeypatch.setattr(shell_sandbox, "sandboxed", lambda argv, s: (argv, "unavailable: no sandbox for this system"))
    out = run(strict, "echo ran")
    assert out.startswith("ERROR") and "ran" not in out


@macos
def test_helper_tools_run_in_the_same_sandbox_without_atlas_keys(places, monkeypatch):
    settings, ws, state, home = places
    _marker(settings)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-HELPER-ENV-MARKER")
    with using_settings(settings):
        assert "STATE-MARKER" not in run_cli(["/bin/cat", str(state / "marker")])
        assert "HELPER-ENV-MARKER" not in run_cli(["/usr/bin/env"])
        assert run_cli(["no-such-program-atlas"]) == "ERROR 'no-such-program-atlas' is not installed"
        stream = CallStream()
        with call_stream(stream):
            run_cli(["/usr/bin/true"])
        assert stream.sandbox == "standard: macOS sandbox"


def test_text_to_speak_is_never_read_as_an_option():
    assert speak_argv("-o/tmp/x/MEMORY.md") == ["say", " -o/tmp/x/MEMORY.md"]
    assert speak_argv("hello", voice="-o/tmp/x") == ["say", "hello"]
    assert speak_argv("-o/tmp/x", backend="sag") == ["sag", "speak", " -o/tmp/x"]


def test_the_scan_wordlist_is_a_checked_path():
    from atlas.safety.policy import _PATH_ARG_KEYS

    assert _PATH_ARG_KEYS["security_ffuf"] == ("wordlist",)


def test_linux_sandbox_uses_only_the_system_bubblewrap_and_its_own_process_table(tmp_path):
    assert all(b.startswith(("/usr/bin/", "/bin/")) for b in _BWRAP)
    args = _linux_args("/usr/bin/bwrap", [str(tmp_path)], [])
    assert "--unshare-pid" in args and args[args.index("--proc") + 1] == "/proc"
    assert args[args.index("--tmpfs") + 1] == str(tmp_path)


def test_learned_tools_run_their_shell_commands_under_the_given_settings(places, monkeypatch):
    import atlas.skills.runner as runner
    from atlas.browser.actions import current_settings

    settings, ws, state, home = places
    seen = []
    monkeypatch.setattr(runner, "_run_tool", lambda *a, **k: seen.append(current_settings()) or "ok")
    runner.run_tool(settings, None, {}, confirm=lambda q: True, session_id="s")
    assert seen == [settings]
