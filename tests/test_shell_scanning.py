from __future__ import annotations

import os
from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.config import PolicyConfig, Settings
from atlas.safety.policy import _shell_path_targets, _shell_programs, _tokenize, decide
from atlas.tools import get_tool


def _settings(root: Path) -> Settings:
    return Settings(workspace=root / "ws", state_dir=root / "state")


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch) -> Settings:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "MEMORY.md").write_text("secret")
    (ws / "IDENTITY.md").write_text("persona")
    monkeypatch.chdir(tmp_path)
    return _settings(tmp_path)


# --- tokenizer ---------------------------------------------------------------


def test_tokenizer_keeps_windows_backslashes() -> None:
    assert _tokenize(r"type C:\Windows\System32\config\SAM") == [
        "type",
        r"C:\Windows\System32\config\SAM",
    ]


def test_tokenizer_splits_glued_redirects() -> None:
    assert _tokenize("echo a>out.txt") == ["echo", "a", ">", "out.txt"]
    assert _tokenize("echo a>>out.txt") == ["echo", "a", ">>", "out.txt"]
    assert _tokenize("echo a 2>err.txt") == ["echo", "a", ">", "err.txt"]
    assert _tokenize("cmd <in.txt") == ["cmd", "<", "in.txt"]


def test_tokenizer_strips_quotes_but_keeps_spaces() -> None:
    assert _tokenize("echo 'a b' \"c d\"") == ["echo", "a b", "c d"]
    assert _tokenize("echo 'MEMORY.md'") == ["echo", "MEMORY.md"]


def test_tokenizer_handles_powershell_operators() -> None:
    assert _tokenize("a; b | c && d") == ["a", ";", "b", "|", "c", "&&", "d"]


def test_tokenizer_keeps_fd_duplication_intact() -> None:
    # Regression: `2>&1` must stay one token, or `1` is mistaken for a program and
    # `make > log 2>&1` is denied under shell_allowlist.
    assert _tokenize("make > build.log 2>&1") == ["make", ">", "build.log", ">&1"]
    assert _tokenize("ls 2>&1") == ["ls", ">&1"]
    assert _tokenize("foo >&2") == ["foo", ">&2"]
    assert _tokenize("exec 3>&1") == ["exec", ">&1"]


def test_tokenizer_handles_both_stream_redirects() -> None:
    assert _tokenize("cmd &> out.txt") == ["cmd", "&>", "out.txt"]
    assert _tokenize("cmd &>> out.txt") == ["cmd", "&>>", "out.txt"]
    assert _tokenize("cmd >| out.txt") == ["cmd", ">|", "out.txt"]


def test_fd_duplication_is_not_treated_as_a_program_or_path() -> None:
    assert _shell_programs("make > build.log 2>&1") == ["make"]
    assert _shell_programs("foo >&2") == ["foo"]
    paths = [str(p).rsplit("/", 1)[-1] for p in _shell_path_targets("make 2>&1", Path("/w"))]
    assert "1" not in paths


def test_allowlist_permits_everyday_redirect_usage(workspace: Settings) -> None:
    workspace.policy.shell_allowlist = ["make", "cat", "grep"]
    for command in ["make > build.log 2>&1", "cat x 2>&1 | grep foo"]:
        decision, reason = decide(get_tool("shell_run"), {"command": command}, workspace)
        assert decision == "ask", (command, reason)


# --- decide()-level: every H2/F5 probe now denies ---------------------------


@pytest.mark.parametrize(
    "command",
    [
        "echo pwn >ws/MEMORY.md",  # glued redirect
        "echo pwn > ws/MEMORY.md",  # spaced redirect
        "echo pwn >>ws/MEMORY.md",
        "cp /tmp/x ws/MEM*.md",  # glob expanded against the filesystem
        "cat ws/MEMORY.md",  # shell read stays conservative (use fs_read)
    ],
)
def test_protected_paths_via_shell_denied(
    tmp_path: Path, workspace: Settings, command: str
) -> None:
    decision, reason = decide(
        get_tool("shell_run"), {"command": command, "cwd": str(tmp_path)}, workspace
    )
    assert decision == "deny", command
    assert "protected" in reason


@pytest.mark.parametrize(
    "command",
    [
        "echo pwn >MEMORY.md",  # bare name, resolved against the run cwd
        "echo pwn 2>MEMORY.md",  # fd-prefixed redirect
        "echo pwn >>MEMORY.md",
        "echo pwn > 'MEMORY.md'",  # quoted bare name
    ],
)
def test_bare_names_resolved_against_cwd_denied(workspace: Settings, command: str) -> None:
    decision, reason = decide(
        get_tool("shell_run"), {"command": command, "cwd": str(workspace.workspace)}, workspace
    )
    assert decision == "deny", command
    assert "protected" in reason


def test_persona_file_via_shell_denied(
    tmp_path: Path, workspace: Settings
) -> None:
    decision, _ = decide(
        get_tool("shell_run"),
        {"command": "echo x >ws/IDENTITY.md", "cwd": str(tmp_path)},
        workspace,
    )
    assert decision == "deny"


def test_bare_name_resolved_against_cwd_arg(workspace: Settings) -> None:
    decision, reason = decide(
        get_tool("shell_run"),
        {"command": "echo pwn > MEMORY.md", "cwd": str(workspace.workspace)},
        workspace,
    )
    assert decision == "deny"
    assert "protected" in reason


def test_cwd_inside_workspace_still_allows_normal_paths(workspace: Settings) -> None:
    decision, _ = decide(
        get_tool("shell_run"),
        {"command": "echo ok > ws/notes.txt", "cwd": str(workspace.workspace)},
        workspace,
    )
    assert decision == "ask"


def test_cwd_outside_allowed_roots_denied(workspace: Settings) -> None:
    decision, reason = decide(
        get_tool("shell_run"), {"command": "ls", "cwd": "/etc"}, workspace
    )
    assert decision == "deny"
    assert "outside allowed roots" in reason


# --- R4: nested inline programs and protected names in the raw command ------


def _full_auto(workspace: Settings) -> Settings:
    workspace.policy.mode = "full-auto"
    workspace.policy.shell_allowlist = ["sh", "python3"]
    return workspace


@pytest.mark.parametrize(
    "command",
    [
        "sh -c 'echo pwn > MEMORY.md'",
        "sh -c 'echo pwn > MEMORY.proposed.md'",
        "python3 -c \"open('MEMORY.md','w').write('x')\"",
    ],
)
def test_nested_inline_protected_write_denied(
    workspace: Settings, command: str
) -> None:
    settings = _full_auto(workspace)
    decision, reason = decide(
        get_tool("shell_run"),
        {"command": command, "cwd": str(settings.workspace)},
        settings,
    )
    assert decision == "deny", (command, reason)
    assert "protected file" in reason


def test_nested_inline_program_is_capped_at_ask_in_full_auto(
    workspace: Settings,
) -> None:
    settings = _full_auto(workspace)
    decision, reason = decide(
        get_tool("shell_run"), {"command": "sh -c 'echo hi'", "cwd": str(settings.workspace)}, settings
    )
    assert decision == "ask", reason
    assert "too complex" in reason


def test_plain_allowlisted_python_script_still_allows(workspace: Settings) -> None:
    settings = _full_auto(workspace)
    decision, reason = decide(
        get_tool("shell_run"), {"command": "python3 x.py", "cwd": str(settings.workspace)}, settings
    )
    assert decision == "allow", reason


def test_cwd_on_deny_list_denied(workspace: Settings) -> None:
    workspace.policy.deny_paths = [str(workspace.workspace / "secrets")]
    decision, _ = decide(
        get_tool("shell_run"),
        {"command": "ls", "cwd": str(workspace.workspace / "secrets")},
        workspace,
    )
    assert decision == "deny"


def test_glob_that_matches_nothing_keeps_literal(workspace: Settings) -> None:
    targets = _shell_path_targets("cp /tmp/x ws/*.nomatch", workspace.workspace)
    assert any(str(t).endswith("*.nomatch") for t in targets)


def test_wrapper_prefix_stripped_for_allowlist(workspace: Settings) -> None:
    workspace.policy.shell_allowlist = ["rm"]
    # `command rm -rf /` must be seen as `rm` (wrapper skipped) and denied.
    decision, _ = decide(
        get_tool("shell_run"), {"command": "command rm -rf /tmp/x"}, workspace
    )
    assert decision == "deny"


def test_env_wrapper_prefix_does_not_hide_program(workspace: Settings) -> None:
    workspace.policy.shell_allowlist = ["ls"]
    decision, reason = decide(
        get_tool("shell_run"), {"command": "env FOO=bar curl http://x"}, workspace
    )
    assert decision == "deny"
    assert "allowlist" in reason


def test_env_assignment_before_program_skipped(workspace: Settings) -> None:
    workspace.policy.shell_allowlist = ["ls"]
    decision, _ = decide(
        get_tool("shell_run"), {"command": "FOO=bar ls -la"}, workspace
    )
    assert decision == "ask"


# --- N2: _dangerous_rm denies only recursive deletes -------------------------


@pytest.mark.parametrize(
    "command",
    [
        "rm -rf /tmp/ws/x",
        "rm -fr /tmp/ws/x",
        "rm -R /tmp/ws/x",
        "rm -r -f /tmp/ws/x",
        "rm --recursive /tmp/ws/x",
        "rm -r /tmp/ws/x",
    ],
)
def test_n2_recursive_rm_still_denied(workspace: Settings, command: str) -> None:
    decision, reason = decide(get_tool("shell_run"), {"command": command}, workspace)
    assert decision == "deny", command
    # The common pack says "recursive delete (rm -rf)"; on a Windows host the
    # Windows pack can match first and says "recursive delete" (B4).
    assert "recursive delete" in reason


@pytest.mark.parametrize(
    "command",
    [
        "rm -f notes/old.txt",  # N2 repro, inside the roots: routine cleanup goes back to confirm
        "rm --force notes/old.txt",  # (B4 denies these to outside targets)
        "rm -f notes/a notes/b",
    ],
)
def test_n2_non_recursive_rm_asks(workspace: Settings, command: str) -> None:
    decision, _ = decide(get_tool("shell_run"), {"command": command}, workspace)
    assert decision == "ask", command


def test_n2_plain_rm_asks(workspace: Settings) -> None:
    # B4 denies outside targets; an inside path still only asks.
    decision, _ = decide(get_tool("shell_run"), {"command": "rm notes/old.txt"}, workspace)
    assert decision == "ask"


# --- N9: gate the effective cwd, even when `cwd` is omitted ------------------
# (The effective cwd is now the workspace; the process cwd no longer matters.)


def test_n9_omitted_cwd_ignores_denied_process_cwd(
    workspace: Settings, monkeypatch
) -> None:
    """No `cwd` arg: the process cwd being denied must not deny the run."""
    secrets = workspace.workspace / "secrets"
    secrets.mkdir()
    monkeypatch.chdir(secrets)
    workspace.policy.deny_paths = [secrets]
    decision, _ = decide(get_tool("shell_run"), {"command": "ls"}, workspace)
    assert decision == "ask"


def test_n9_omitted_cwd_inside_workspace_asks(workspace: Settings, monkeypatch) -> None:
    monkeypatch.chdir(workspace.workspace)
    workspace.policy.include_cwd = False
    decision, _ = decide(get_tool("shell_run"), {"command": "ls"}, workspace)
    assert decision == "ask"


def test_n9_omitted_cwd_defaults_to_ask(workspace: Settings) -> None:
    decision, _ = decide(get_tool("shell_run"), {"command": "ls"}, workspace)
    assert decision == "ask"


# --- omitted cwd runs in the workspace ----------------------------------------


def _repro_settings(workspace: Settings) -> Settings:
    """Exact repro settings: include_cwd=false, allow_roots=[workspace]."""
    workspace.policy.include_cwd = False
    workspace.policy.allow_roots = [workspace.workspace]
    return workspace


@pytest.mark.parametrize("command", ["ls", "git status", "python3 x.py"])
def test_omitted_cwd_runs_in_workspace_asks(
    tmp_path: Path, workspace: Settings, monkeypatch, command: str
) -> None:
    """No `cwd` arg, process cwd outside the workspace → ask, not deny."""
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    settings = _repro_settings(workspace)
    decision, reason = decide(get_tool("shell_run"), {"command": command}, settings)
    assert decision == "ask", (command, reason)


def test_omitted_cwd_resolves_to_workspace(
    tmp_path: Path, workspace: Settings, monkeypatch
) -> None:
    from atlas.safety.policy import _effective_cwd

    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    settings = _repro_settings(workspace)
    assert _effective_cwd({}, settings) == Path(settings.workspace).resolve()


def test_omitted_cwd_resolves_tokens_against_workspace(
    tmp_path: Path, monkeypatch
) -> None:
    """Relative tokens resolve against the workspace when `cwd` is omitted."""
    ws = tmp_path / "a" / "b"
    ws.mkdir(parents=True)
    denied = tmp_path / ".ssh"
    denied.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    settings = Settings(
        workspace=ws,
        state_dir=tmp_path / "state",
        policy=PolicyConfig(include_cwd=False, allow_roots=[ws], deny_paths=[denied]),
    )
    # ws/../../.ssh/id_rsa == tmp_path/.ssh/id_rsa → on the deny list.
    decision, reason = decide(
        get_tool("shell_run"), {"command": "cat ../../.ssh/id_rsa"}, settings
    )
    assert decision == "deny"
    assert "deny list" in reason


def test_omitted_cwd_workspace_on_deny_list_denied(
    tmp_path: Path, workspace: Settings, monkeypatch
) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    settings = _repro_settings(workspace)
    settings.policy.deny_paths = [settings.workspace]
    decision, reason = decide(get_tool("shell_run"), {"command": "ls"}, settings)
    assert decision == "deny"
    assert "deny list" in reason


def test_explicit_cwd_outside_roots_still_denied(
    tmp_path: Path, workspace: Settings, monkeypatch
) -> None:
    """An explicit `cwd` keeps the existing gate."""
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    settings = _repro_settings(workspace)
    decision, reason = decide(
        get_tool("shell_run"), {"command": "ls", "cwd": str(elsewhere)}, settings
    )
    assert decision == "deny"
    assert "outside allowed roots" in reason
