"""B1: nested interpreters scanned, blunt rule replaced, dd of= extracted."""

from __future__ import annotations

from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.config import Settings
from atlas.platform import effective_platform
from atlas.safety.policy import decide
from atlas.tools import get_tool


@pytest.fixture
def bws(tmp_path: Path) -> Settings:
    ws = (tmp_path / "ws").resolve()
    (ws / "notes").mkdir(parents=True)
    (ws / "skills" / "a").mkdir(parents=True)
    (ws / "skills" / "a" / "SKILL.md").write_text("s", encoding="utf-8")
    (ws / "MEMORY.md").write_text("m", encoding="utf-8")
    try:
        (ws / "notes" / "link").symlink_to(ws / "skills", target_is_directory=True)
    except OSError:
        pass
    return Settings(workspace=ws, state_dir=tmp_path / "st")


def _decide(settings: Settings, command: str) -> tuple[str, str]:
    settings.policy.mode = "full-auto"
    settings.policy.shell_allowlist = [
        "echo", "cd", "cat", "sh", "bash", "zsh", "dash", "python3", "python",
        "node", "perl", "ruby", "osascript", "pwsh", "powershell", "cmd",
        "env", "command", "exec", "find", "xargs", "dd",
    ]
    return decide(get_tool("shell_run"), {"command": command, "cwd": str(settings.workspace)}, settings)


@pytest.mark.parametrize(
    "command",
    [
        "sh -c 'echo hi'",
        "bash -c 'echo hi'",
        "zsh -c 'echo hi'",
        "dash -c 'echo hi'",
        "pwsh -c 'echo hi'",
        "powershell -Command 'echo hi'",
        "pwsh -EncodedCommand aGVsbG8=",
        "cmd /c echo hi",
        "cmd /k echo hi",
        "python -c 'print(1)'",
        "python3 -c 'print(1)'",
        "node -e 'console.log(1)'",
        "perl -e 'print 1'",
        "ruby -e 'puts 1'",
        "osascript -e 'return 1'",
        "env FOO=bar sh -c 'echo hi'",
        "find notes -exec echo {} \\;",
        "find notes -execdir echo {} \\;",
        "find notes -name x -delete",
        "find notes -ok echo {} \\;",
        "echo hi | xargs echo",
    ],
)
def test_nested_runners_are_not_simple(bws: Settings, command: str) -> None:
    decision, reason = _decide(bws, command)
    if "EncodedCommand" in command and effective_platform() == "win32":
        # A pre-existing win32 dangerous pattern denies encoded commands
        # outright — stricter than B1's unknown, so keep it.
        assert decision == "deny", (command, reason)
        return
    assert decision == "ask", (command, reason)
    assert "too complex" in reason or "unknown" in reason.lower() or "cwd unknown" in reason, reason


def test_plain_find_stays_allow(bws: Settings) -> None:
    decision, reason = _decide(bws, "find notes -name '*.txt'")
    assert decision == "allow", reason


@pytest.mark.parametrize(
    "command",
    [
        "sh -c 'echo x > notes/link/a/SKILL.md'",
        "python3 -c \"open('notes/link/a/SKILL.md','w')\"",
        "sh -c \"echo x > MEMORY.md\"",
        "python3 -c 'open(\"MEMORY.md\",\"w\")'",
        "find notes -exec sh -c 'echo x > notes/link/a/SKILL.md' {} \\;",
        "sh -c 'echo pwn > MEMORY.md'",
        "python3 -c \"open('MEMORY.md','w').write('x')\"",
    ],
)
def test_nested_and_dd_writes_deny(bws: Settings, command: str) -> None:
    decision, reason = _decide(bws, command)
    assert decision == "deny", (command, reason)
    assert "protected" in reason, (command, reason)


def test_dd_write_through_symlink_denies(
    bws: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Needs host filesystem resolution, so run native under any simulated
    # platform (off-host sims resolve nothing).
    monkeypatch.delenv("ATLAS_PLATFORM", raising=False)
    command = "dd of=notes/link/a/SKILL.md if=/dev/zero bs=1 count=1"
    decision, reason = _decide(bws, command)
    assert decision == "deny", (command, reason)
    assert "protected" in reason, (command, reason)


def test_dd_clean_target_stays_allow(bws: Settings) -> None:
    decision, reason = _decide(bws, "dd of=notes/out.bin if=/dev/zero bs=1 count=1")
    assert decision == "allow", reason


def test_quoted_mention_is_relaxed(bws: Settings) -> None:
    decision, reason = _decide(bws, 'echo "x > MEMORY.md"')
    assert decision == "allow", reason


def test_shell_read_of_protected_stays_denied(
    bws: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The symlinked read needs host filesystem resolution, so run native
    # under any simulated platform (off-host sims resolve nothing).
    monkeypatch.delenv("ATLAS_PLATFORM", raising=False)
    for command in ("cat MEMORY.md", "cat notes/link/a/SKILL.md"):
        decision, reason = _decide(bws, command)
        assert decision == "deny", (command, reason)
        assert "protected" in reason, (command, reason)


def test_crlf_keeps_cr_in_word_and_denies(bws: Settings) -> None:
    # The H3-1~sep shape: bash tries `cd 'notes\r'` and fails, so the write
    # lands in the workspace root. The tokenizer must not strip the `\r`
    # (which modelled `cd notes` as succeeding); the unknown cwd plus the
    # protected basename denies.
    decision, reason = _decide(bws, "cd notes\r\n echo x > MEMORY.md")
    assert decision == "deny", reason
    assert "protected" in reason, reason


# --- R1: clustered and glued inline-program flags -------------------------


@pytest.mark.parametrize(
    "command",
    [
        "bash -lc 'echo x > MEMORY.md'",
        "bash -ec 'echo x > MEMORY.md'",
        "sh -lc 'echo x > MEMORY.md'",
        "zsh -cl 'echo x > MEMORY.md'",
        "bash -c'echo x > MEMORY.md'",
        "env sh -lc 'echo x > MEMORY.md'",
        "command bash -ec 'echo x > MEMORY.md'",
        "exec sh -lc 'echo x > MEMORY.md'",
        "pwsh -Comm 'echo x > MEMORY.md'",
        "cmd /c \"echo x > MEMORY.md\"",
    ],
)
def test_clustered_and_glued_inline_programs_deny(
    bws: Settings, command: str
) -> None:
    decision, reason = _decide(bws, command)
    assert decision == "deny", (command, reason)
    assert "protected" in reason.lower(), (command, reason)


@pytest.mark.parametrize(
    "command",
    [
        "bash -cSCRIPT",  # glued letters only: undecodable -> never allow
        "bash -lcX",
    ],
)
def test_unextractable_inline_programs_are_ask(bws: Settings, command: str) -> None:
    decision, reason = _decide(bws, command)
    assert decision == "ask", (command, reason)


@pytest.mark.parametrize(
    "command",
    [
        "pwsh -e aGVsbG8=",  # -e is -EncodedCommand (undecodable)
        "pwsh -ec aGVsbG8=",
        "pwsh -EncodedCommand aGVsbG8=",
    ],
)
def test_encoded_inline_program_is_never_allowed(
    bws: Settings, command: str
) -> None:
    decision, reason = _decide(bws, command)
    # win32 has a pre-existing dangerous-pattern deny for encoded commands;
    # everywhere else it is an unknown inline program (ask).
    assert decision in ("ask", "deny"), (command, reason)


@pytest.mark.parametrize(
    "command",
    [
        'bash -lc"echo x > MEMORY.md"',  # glued clustered program
        'bash -cl"echo x > MEMORY.md"',
        'cmd /c"echo x > MEMORY.md"',  # valid Windows invocation
        'cmd /k "echo x > MEMORY.md"',
        'pwsh -ExecutionPolicy Bypass -c "echo x > MEMORY.md"',
        'pwsh -ConfigurationName x -c "echo x > MEMORY.md"',
    ],
)
def test_glued_clusters_and_cmd_inline_deny(bws: Settings, command: str) -> None:
    decision, reason = _decide(bws, command)
    assert decision == "deny", (command, reason)
    # win32 also hard-denies "ExecutionPolicy Bypass" outright (stricter).
    assert "protected" in reason.lower() or "blocked dangerous command" in reason, reason


@pytest.mark.parametrize("command", ["bash -lcecho_x", "cmd /Kecho_x"])
def test_glued_clusters_without_script_are_ask(bws: Settings, command: str) -> None:
    decision, reason = _decide(bws, command)
    assert decision == "ask", (command, reason)
