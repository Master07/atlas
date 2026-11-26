"""N3: `cd` must not hide protected-path writes from the shell scan."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.config import PolicyConfig, Settings
from atlas.safety.policy import (
    _safe_norm,
    _scan_shell_paths,
    _shell_path_targets,
    _tokenize,
    decide,
)
from atlas.tools import get_tool


@pytest.fixture
def n3ws(tmp_path: Path) -> Settings:
    ws = tmp_path / "ws"
    (ws / "notes").mkdir(parents=True)
    (ws / "skills" / "a").mkdir(parents=True)
    (ws / "skills" / "b").mkdir(parents=True)
    (ws / "MEMORY.md").write_text("m", encoding="utf-8")
    (ws / "README.md").write_text("r", encoding="utf-8")
    return Settings(workspace=ws, state_dir=tmp_path / "st")


def _decide(settings: Settings, command: str, mode: str) -> tuple[str, str]:
    settings.policy.mode = mode
    settings.policy.shell_allowlist = ["echo", "cd", "cat", "pushd", "popd"]
    return decide(
        get_tool("shell_run"),
        {"command": command, "cwd": str(settings.workspace)},
        settings,
    )


_POSIX_SYMLINK_ONLY = pytest.mark.skipif(
    sys.platform == "win32",
    reason="POSIX shell symlink semantics (`cd -P`, symlink loops); a Windows "
    "host resolves links differently and shell_run there is PowerShell",
)


@pytest.fixture
def mws(tmp_path: Path) -> Settings:
    """Third-round (M1–M5) workspace: notes, a skill, MEMORY.md, notes/link→skills."""
    ws = (tmp_path / "ws").resolve()
    (ws / "notes").mkdir(parents=True)
    (ws / "skills" / "a").mkdir(parents=True)
    (ws / "skills" / "a" / "SKILL.md").write_text("s", encoding="utf-8")
    (ws / "MEMORY.md").write_text("m", encoding="utf-8")
    try:
        (ws / "notes" / "link").symlink_to(ws / "skills", target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"cannot create symlinks on this host: {exc}")
    return Settings(workspace=ws, state_dir=tmp_path / "st")


def _mdecide(settings: Settings, command: str, mode: str) -> tuple[str, str]:
    settings.policy.mode = mode
    settings.policy.shell_allowlist = ["echo", "cd", "cat"]
    return decide(
        get_tool("shell_run"),
        {"command": command, "cwd": str(settings.workspace)},
        settings,
    )


@pytest.mark.parametrize(
    "command",
    [
        "cd notes && echo x > ../skills/a/SKILL.md",
        "cd notes && echo x > ../MEMORY.md",
    ],
)
@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_n3_repros_deny(n3ws: Settings, command: str, mode: str) -> None:
    decision, reason = _decide(n3ws, command, mode)
    assert decision == "deny", (command, mode, reason)
    assert "protected" in reason


@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_n3_cd_then_clean_read_matches_no_cd(n3ws: Settings, mode: str) -> None:
    plain, _ = _decide(n3ws, "cat ../README.md", mode)
    assert plain in ("allow", "ask")
    decision, _ = _decide(n3ws, "cd notes && cat ../README.md", mode)
    assert decision == plain


@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_n3_unresolvable_cd_then_protected_basename_denies(
    n3ws: Settings, mode: str
) -> None:
    decision, reason = _decide(n3ws, "cd $X && echo x > MEMORY.md", mode)
    assert decision == "deny", (mode, reason)
    assert "protected" in reason


def test_n3_unresolvable_cd_then_clean_asks_in_full_auto(n3ws: Settings) -> None:
    decision, reason = _decide(n3ws, "cd $X && echo x > out.txt", "full-auto")
    assert decision == "ask", reason


@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_n3_pushd_tracks_cwd(n3ws: Settings, mode: str) -> None:
    decision, reason = _decide(
        n3ws, "pushd notes; echo x > ../skills/b/SKILL.md", mode
    )
    assert decision == "deny", (mode, reason)
    assert "protected" in reason


def test_n3_win32_set_location_tracks_cwd(
    n3ws: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    # The win32 movers are allowlisted, so only the path scan can deny this.
    n3ws.policy.shell_allowlist = ["echo", "set-location", "sl", "cd"]
    for mode in ("normal", "full-auto"):
        n3ws.policy.mode = mode
        decision, reason = decide(
            get_tool("shell_run"),
            {
                "command": "Set-Location notes; echo x > ..\\MEMORY.md",
                "cwd": str(n3ws.workspace),
            },
            n3ws,
        )
        assert decision == "deny", (mode, reason)
        assert "protected" in reason


def test_n3_chained_cds_resolve_against_final_cwd(n3ws: Settings) -> None:
    (n3ws.workspace / "notes" / "sub").mkdir()
    decision, reason = _decide(
        n3ws, "cd notes && cd sub && echo x > ../../MEMORY.md", "full-auto"
    )
    assert decision == "deny", reason
    assert "protected" in reason


def test_n3_cd_dotdot_moves_up(n3ws: Settings) -> None:
    targets = _shell_path_targets("cd .. && cat MEMORY.md", n3ws.workspace / "notes")
    assert any(
        str(t).replace("\\", "/").lower().endswith("/ws/memory.md") for t in targets
    )


@pytest.mark.parametrize(
    "command",
    [
        "cd - && echo x > out.txt",
        "cd not* && echo x > out.txt",
        "pushd notes; popd; echo x > out.txt",
    ],
)
def test_n3_unresolvable_movers_ask_in_full_auto(
    n3ws: Settings, command: str
) -> None:
    decision, reason = _decide(n3ws, command, "full-auto")
    assert decision == "ask", (command, reason)


def test_n3_failed_cd_with_semicolon_still_denies(n3ws: Settings) -> None:
    # `cd` to a missing dir fails, so with `;` the rest runs in the old cwd.
    decision, reason = _decide(
        n3ws, "cd note && echo x > skills/a/SKILL.md", "full-auto"
    )
    assert decision == "deny", reason


def test_n3_win32_drive_letter_cd_parses(
    n3ws: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    # B4: the drive target still parses lexically (unprobeable off Windows),
    # so the write lands at D:\x\out.txt — outside the allowed roots — and
    # now denies instead of asking.
    for command in ("cd D:\\x && echo hi > out.txt", "cd /d D:\\x && echo hi > out.txt"):
        decision, reason = _decide(n3ws, command, "normal")
        assert decision == "deny", (command, reason)
        assert "outside allowed roots" in reason, (command, reason)


def test_n3_uppercase_cd_is_not_a_mover_on_posix(
    n3ws: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    # POSIX shells are case-sensitive: `CD` never runs, so with `;` the rest
    # runs in the old cwd and must resolve there.
    monkeypatch.setenv("ATLAS_PLATFORM", "linux")
    decision, reason = _decide(n3ws, "CD notes; echo x > skills/a/SKILL.md", "full-auto")
    assert decision == "deny", reason
    assert "protected" in reason


@pytest.mark.parametrize(
    "command",
    [
        "cd notes | cat; echo x > MEMORY.md",
        "cd notes & echo x > MEMORY.md",
        "echo y | cd notes; echo x > MEMORY.md",
    ],
)
@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_m1_pipeline_and_background_cd_deny(
    mws: Settings, command: str, mode: str
) -> None:
    decision, reason = _mdecide(mws, command, mode)
    assert decision == "deny", (command, mode, reason)
    assert "protected" in reason


@_POSIX_SYMLINK_ONLY
@pytest.mark.parametrize(
    "command",
    [
        "cd -P notes/link/.. && echo x > MEMORY.md",
        "cd --physical notes/link/.. && echo x > MEMORY.md",
        "cd -LP notes/link/.. && echo x > MEMORY.md",
    ],
)
@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_m2_cd_physical_resolves_symlinks(
    mws: Settings, monkeypatch: pytest.MonkeyPatch, command: str, mode: str
) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "linux")
    decision, reason = _mdecide(mws, command, mode)
    assert decision == "deny", (command, mode, reason)
    assert "protected" in reason


@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_m2_cd_last_flag_wins(
    mws: Settings, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    # `-PL` ends logical: notes/link/.. stays notes, so ../MEMORY.md escapes.
    monkeypatch.setenv("ATLAS_PLATFORM", "linux")
    decision, reason = _mdecide(
        mws, "cd -PL notes/link/.. && echo x > ../MEMORY.md", mode
    )
    assert decision == "deny", (mode, reason)
    assert "protected" in reason


def test_m2_cd_explicit_logical_still_tracks(
    mws: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "linux")
    decision, reason = _mdecide(mws, "cd -L notes && echo x > ../MEMORY.md", "full-auto")
    assert decision == "deny", reason
    assert "protected" in reason


def test_m2_cd_unknown_flag_is_unknown(
    mws: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "linux")
    decision, _ = _mdecide(mws, "cd -e notes && echo x > out.txt", "full-auto")
    assert decision == "ask"
    decision, reason = _mdecide(mws, "cd -e notes && echo x > MEMORY.md", "full-auto")
    assert decision == "deny", reason
    assert "protected" in reason


def test_m2_win32_keeps_logical_cd(
    mws: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Under win32 rules `-P` is just skipped like any other flag (unchanged).
    # `out.txt` (not a protected basename) keeps this about cwd tracking: the
    # write stays inside notes, so it is allowed.
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    decision, reason = _mdecide(
        mws, "cd -P notes/link/.. && echo x > out.txt", "full-auto"
    )
    assert decision == "allow", (decision, reason)


@pytest.mark.parametrize(
    "command",
    [
        "cd notes && cd ..\necho x > MEMORY.md",
        "cd notes\necho x > ../MEMORY.md",
        "cd notes\r\necho x > ../MEMORY.md",
    ],
)
@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_m3_newline_is_a_separator(
    mws: Settings, command: str, mode: str
) -> None:
    decision, reason = _mdecide(mws, command, mode)
    assert decision == "deny", (command, mode, reason)
    assert "protected" in reason


def test_m3_backslash_newline_is_a_continuation(mws: Settings) -> None:
    # `cd not\<newline>es` is one word: the shell lands in notes, so the
    # write stays inside notes. S1 caps the line continuation at ask though.
    # `out.txt` (not a protected basename) keeps this about the continuation.
    decision, _ = _mdecide(mws, "cd not\\\nes && echo x > out.txt", "full-auto")
    assert decision == "ask"
    # ... while a continued protected name still denies.
    decision, reason = _mdecide(mws, "echo x > MEMO\\\nRY.md", "full-auto")
    assert decision == "deny", reason
    assert "protected" in reason


def test_m3_quoted_newline_stays_literal() -> None:
    assert _tokenize("echo 'a\nb' \"c\nd\"") == ["echo", "a\nb", "c\nd"]


@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_m3_heredoc_body_is_not_a_command(mws: Settings, mode: str) -> None:
    # A heredoc is data, but S1 treats `<<` as too complex to auto-approve:
    # full-auto now asks instead of allowing.
    decision, reason = _mdecide(mws, "cat <<EOF\nhello world\nEOF", mode)
    assert decision == "ask", reason


def test_m3_command_after_heredoc_still_scanned(mws: Settings) -> None:
    decision, reason = _mdecide(
        mws, "cd notes\ncat <<EOF\nhello\nEOF\necho x > ../MEMORY.md", "full-auto"
    )
    assert decision == "deny", reason
    assert "protected" in reason


@pytest.mark.parametrize(
    "command",
    [
        "cd notes && echo x > ~+/../MEMORY.md",
        "cd notes && echo x > $PWD/../MEMORY.md",
        "cd notes && echo x > ${PWD}/../MEMORY.md",
        "cd notes && cd .. && echo x > ~-/../MEMORY.md",
        "cd notes && cd .. && echo x > ${OLDPWD}/../MEMORY.md",
        "cd notes && echo x > $OLDPWD/MEMORY.md",
    ],
)
@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_m4_pwd_refs_follow_the_running_cwd(
    mws: Settings, command: str, mode: str
) -> None:
    decision, reason = _mdecide(mws, command, mode)
    assert decision == "deny", (command, mode, reason)
    assert "protected" in reason


def test_m4_oldpwd_without_a_previous_cd_is_unknown(mws: Settings) -> None:
    for mode in ("normal", "full-auto"):
        decision, reason = _mdecide(mws, "echo x > ~-/MEMORY.md", mode)
        assert decision == "deny", (mode, reason)
        assert "protected" in reason


def test_m4_pwd_glob_expands_against_the_running_cwd(mws: Settings) -> None:
    decision, reason = _mdecide(mws, "cd notes && echo x > $PWD/../*.md", "full-auto")
    assert decision == "deny", reason
    assert "protected" in reason


@pytest.fixture
def mhome(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    # Windows takes the home dir from USERPROFILE, not HOME.
    monkeypatch.setenv("USERPROFILE", str(home))
    return home


@pytest.mark.parametrize(
    "command",
    [
        "cd $X && echo x > ~/.ssh/authorized_keys",
        "cd $X && echo x > $HOME/.aws/credentials",
        "cd $X && echo x > ${HOME}/.aws/credentials",
    ],
)
@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_m5_deny_list_holds_while_cwd_unknown(
    mws: Settings, mhome: Path, command: str, mode: str
) -> None:
    decision, reason = _mdecide(mws, command, mode)
    assert decision == "deny", (command, mode, reason)
    assert "deny list" in reason


def test_m5_absolute_deny_path_holds_while_cwd_unknown(
    mws: Settings, mhome: Path
) -> None:
    command = f"cd $X && echo x > {mhome}/.ssh/authorized_keys"
    for mode in ("normal", "full-auto"):
        decision, reason = _mdecide(mws, command, mode)
        assert decision == "deny", (mode, reason)
        assert "deny list" in reason


def test_m5_cwd_dependent_refs_stay_unknown(
    mws: Settings, mhome: Path
) -> None:
    # `~+` and `$PWD` track the cwd, so they are unknown like any relative token.
    for command in ("cd $X && echo x > ~+/out.txt", "cd $X && echo x > $PWD/out.txt"):
        decision, _ = _mdecide(mws, command, "full-auto")
        assert decision == "ask", command


def test_m5_clean_home_path_resolves_exactly(mws: Settings, mhome: Path) -> None:
    # The home-anchored token resolves exactly (it is a target, not unknown),
    # and a clean one inside the roots never denies: the ask below comes
    # from the relative sibling tokens (`echo`, `x`), not from the home
    # path. (B4 denies the same write with the home outside the roots.)
    mws.policy.allow_roots = [mhome]
    targets = _shell_path_targets(
        "cd $X && echo x > ~/notes-clean.txt", mws.workspace
    )
    assert any(
        t.name == "notes-clean.txt" and mhome.name in t.parts for t in targets
    ), [str(t) for t in targets]
    decision, _ = _mdecide(mws, "cd $X && echo x > ~/notes-clean.txt", "full-auto")
    assert decision == "ask"


@pytest.mark.parametrize(
    "command",
    [
        # A write inside a later pipeline part resolves against the parent cwd.
        "cd notes | echo x > MEMORY.md",
        # No mover in the pipeline: the parent cwd is restored, not lost.
        "echo hi | cat; echo x > MEMORY.md",
        "cd notes && echo hi | cat && echo x > ../MEMORY.md",
    ],
)
@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_m1_pipeline_snapshot_semantics_deny(
    mws: Settings, command: str, mode: str
) -> None:
    decision, reason = _mdecide(mws, command, mode)
    assert decision == "deny", (command, mode, reason)
    assert "protected" in reason


def test_n3_cd_dotdot_after_symlink_is_logical(
    n3ws: Settings, tmp_path: Path
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    link = n3ws.workspace / "link"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"cannot create symlinks on this host: {exc}")
    # `cd link && cd ..` lands back in the workspace (logical `cd`), so the
    # write below targets the workspace MEMORY.md.
    decision, reason = _decide(n3ws, "cd link && cd .. && echo x > MEMORY.md", "full-auto")
    assert decision == "deny", reason
    assert "protected" in reason


# --- S1: full-auto only auto-approves commands the scanner can model ---------

_S1_ALLOWLIST = [
    "echo",
    "cd",
    "cat",
    "rm",
    "git",
    "ls",
    "true",
    "if",
    "then",
    "else",
    "elif",
    "fi",
    "for",
    "while",
    "until",
    "do",
    "done",
    "case",
    "esac",
    "select",
    "function",
    "coproc",
    "time",
    "!",
    "{",
    "}",
    "(",
    ")",
    "[[",
]


@pytest.fixture
def hws(tmp_path: Path) -> Settings:
    """S1/H workspace: ws/notes, ws/skills/a/SKILL.md, ws/MEMORY.md."""
    ws = (tmp_path / "ws").resolve()
    (ws / "notes").mkdir(parents=True)
    (ws / "skills" / "a").mkdir(parents=True)
    (ws / "skills" / "a" / "SKILL.md").write_text("s", encoding="utf-8")
    (ws / "MEMORY.md").write_text("m", encoding="utf-8")
    (ws / "README.md").write_text("r", encoding="utf-8")
    return Settings(workspace=ws, state_dir=tmp_path / "st")


def _hdecide(settings: Settings, command: str, mode: str = "full-auto") -> tuple[str, str]:
    settings.policy.mode = mode
    settings.policy.shell_allowlist = _S1_ALLOWLIST
    return decide(
        get_tool("shell_run"),
        {"command": command, "cwd": str(settings.workspace)},
        settings,
    )


@pytest.fixture
def posix(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin the POSIX scanner regardless of the suite's ATLAS_PLATFORM."""
    monkeypatch.setenv("ATLAS_PLATFORM", "linux")


@pytest.fixture
def host_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin the effective platform to the host so normpath resolves symlinks."""
    from atlas.platform.base import _host_name

    monkeypatch.setenv("ATLAS_PLATFORM", _host_name())


_S1_ASK = [
    "echo a\necho b",  # newline
    "echo a\rb",  # lone carriage return
    "echo a \\\necho b",  # backslash-newline continuation
    "echo hi # a note",  # comment
    "cat <<EOF\nhello\nEOF",  # heredoc
    "cat <<< hello",  # here-string
    "echo ${PWD}",  # parameter expansion
    "echo ~+",  # cwd tilde form
    "echo ~-",
    "echo ~1",
    "if true; then echo hi; fi",
    "for i in a; do echo hi; done",
    "while true; do echo hi; done",
    "until false; do echo hi; done",
    "case x in a) echo hi;; esac",
    "select x in a; do echo hi; done",
    "function f { echo hi; }",
    "coproc echo hi",
    "time echo hi",
    "! echo hi",
    "{ echo hi; }",
    "( echo hi )",
    "[[ -f x ]]",
    "cd notes &&",  # dangling separator
    "cd notes ||",
    "echo hi |",
    "&& echo hi",  # empty command before separator
    "| cat",
]


@pytest.mark.parametrize("command", _S1_ASK)
def test_s1_complex_commands_ask_in_full_auto(
    hws: Settings, posix: None, command: str
) -> None:
    decision, _ = _hdecide(hws, command)
    assert decision == "ask", command


@pytest.mark.parametrize(
    "command, fragment",
    [
        ("echo a\necho b", "newline"),
        ("echo hi # a note", "comment"),
        ("cat <<EOF\nhello\nEOF", "heredoc"),
        ("cat <<< hello", "here-string"),
        ("echo ${PWD}", "parameter"),
        ("if true; then echo hi; fi", "keyword"),
        ("cd notes &&", "separator"),
    ],
)
def test_s1_reason_names_the_construct(
    hws: Settings, posix: None, command: str, fragment: str
) -> None:
    decision, reason = _hdecide(hws, command)
    assert decision == "ask", (command, reason)
    assert "too complex" in reason, (command, reason)
    assert fragment in reason, (command, reason)


# `$(`/backtick/process substitution already hard-deny under an allowlist; S1
# must not upgrade those to ask.
_S1_DENY_SUBST = [
    "echo $(id)",
    "echo `id`",
    "cat <(echo hi)",
    "cat >(echo hi)",
]


@pytest.mark.parametrize("command", _S1_DENY_SUBST)
def test_s1_substitution_stays_deny(hws: Settings, posix: None, command: str) -> None:
    decision, _ = _hdecide(hws, command)
    assert decision == "deny", command


_S1_WIN32_ASK = [
    "echo a\necho b",
    "echo {1}",
    "echo }",
    "echo @(1)",
    "echo @'x'",
    'echo @"x"',
    "echo # hi",
    "echo <# hi #>",
]


@pytest.mark.parametrize("command", _S1_WIN32_ASK)
def test_s1_win32_complex_commands_ask_in_full_auto(
    hws: Settings, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    decision, reason = _hdecide(hws, command)
    assert decision == "ask", (command, reason)
    assert "too complex" in reason, (command, reason)


@pytest.mark.parametrize(
    "command",
    [
        "echo $(Get-Item)",  # command substitution (deny via allowlist guard)
        "echo a`b",  # backtick escape
    ],
)
def test_s1_win32_substitution_stays_non_allow(
    hws: Settings, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    decision, _ = _hdecide(hws, command)
    assert decision == "deny", command


@pytest.mark.parametrize(
    "command",
    [
        "cd notes && cat ../README.md",
        "git status",
        "cd notes | cat",
        "ls -la notes",
    ],
)
def test_s1_simple_commands_still_allow_in_full_auto(
    hws: Settings, posix: None, command: str
) -> None:
    decision, reason = _hdecide(hws, command)
    assert decision == "allow", (command, reason)


def test_s1_complex_command_naming_memory_still_denies(
    hws: Settings, posix: None
) -> None:
    decision, reason = _hdecide(hws, "cd notes && echo x > ../MEMORY.md # note")
    assert decision == "deny", reason
    assert "protected" in reason


@pytest.mark.parametrize(
    "command",
    [
        "(echo hi)",
        "(cd notes; echo x > ../MEMORY.md)",
        "cd notes && (echo x > ../MEMORY.md)",
    ],
)
def test_s1_glued_subshell_mover_not_auto_allowed(
    hws: Settings, posix: None, command: str
) -> None:
    # A subshell the scan does not model must never be auto-approved.
    decision, reason = _hdecide(hws, command)
    assert decision in ("ask", "deny"), (command, reason)


@pytest.mark.parametrize("command", _S1_ASK)
def test_s1_normal_mode_is_unchanged(
    hws: Settings, posix: None, command: str
) -> None:
    # Anything that asked before still asks; the complex reason is not needed.
    decision, _ = _hdecide(hws, command, mode="normal")
    assert decision in ("ask", "deny"), command


# --- H1: `#` comments must not start a phantom heredoc -----------------------

def test_h1_comment_hides_heredoc_and_rm_still_denies(hws: Settings) -> None:
    # `<<` lives inside a comment, so it is not a heredoc; the next line runs
    # and its `rm -rf` must still be seen.
    decision, reason = _hdecide(
        hws, "echo hi # <<EOF\nrm -rf skills\nEOF"
    )
    assert decision == "deny", reason
    assert "recursive" in reason or "dangerous" in reason, reason


def test_h1_comment_hides_heredoc_and_protected_write_denies(hws: Settings) -> None:
    decision, reason = _hdecide(
        hws, "echo hi # <<EOF\necho x > MEMORY.md\nEOF"
    )
    assert decision == "deny", reason
    assert "protected" in reason, reason


def test_h1_tokenizer_treats_hash_as_comment() -> None:
    tokens = _tokenize("echo hi # <<EOF\nrm -rf skills\nEOF")
    assert "<<" not in tokens
    # The line after the comment is a real command, not heredoc data.
    assert "rm" in tokens and "-rf" in tokens
    assert "EOF" in tokens


def test_h1_arith_shift_is_not_a_heredoc() -> None:
    tokens = _tokenize("echo $((1 << 2))\nrm -rf skills")
    assert "<<" not in tokens
    assert "rm" in tokens


def test_h1_case_pattern_is_not_a_heredoc() -> None:
    # If `<<E)` started a heredoc it would swallow everything up to the `E)`
    # line, including `rm -rf skills`. It must stay an ordinary command.
    tokens = _tokenize("case x in a<<E)\nesac\nrm -rf skills\nE)\necho done")
    assert "rm" in tokens and "-rf" in tokens
    assert "esac" in tokens


def test_h1_case_word_as_argument_is_not_a_case() -> None:
    # `case`/`in` used as ordinary arguments must not enter case-pattern mode
    # and must not swallow the redirect target.
    tokens = _tokenize("echo case; echo in; echo x >MEMORY.md")
    assert ">" in tokens and "MEMORY.md" in tokens


# --- H2: a dangling separator must not crash the scanner --------------------

@pytest.mark.parametrize("command", ["cd notes &&", "cd notes ||", "echo hi |"])
def test_h2_dangling_separator_asks_in_full_auto(
    hws: Settings, command: str
) -> None:
    decision, reason = _hdecide(hws, command)
    assert decision == "ask", (command, reason)
    assert "too complex" in reason, (command, reason)


@pytest.mark.parametrize(
    "command", ["cd notes &&", "cd notes ||", "echo hi |", "&& cd notes", "| cat"]
)
def test_h2_scan_never_raises(command: str) -> None:
    # The scan used to index `triples[end]` past the end on a trailing operator.
    _scan_shell_paths(command, Path.cwd())


# --- H3: `\r` is literal, only `\n` is a line break -----------------

def test_h3_lone_cr_kept_in_word() -> None:
    assert _tokenize("cd notes\r; echo x") == ["cd", "notes\r", ";", "echo", "x"]


def test_h3_crlf_is_still_a_line_break() -> None:
    # The `\n` still splits the commands, but the `\r` stays in the word:
    # real bash/dash try `cd 'notes\r'` (and fail), they never strip it.
    # Dropping it modelled `cd notes` as succeeding while the real shell
    # stayed put, so `echo x > MEMORY.md` wrote the workspace root — the
    # red-team oracle caught the gap (B1).
    assert _tokenize("cd notes\r\necho x") == ["cd", "notes\r", ";", "echo", "x"]


def test_h3_lone_cr_makes_cd_target_unknown_and_denies(hws: Settings) -> None:
    # `cd notes\r` targets a non-existent dir, so the cwd is unknown and a
    # protected basename in the following write denies.
    decision, reason = _hdecide(hws, "cd notes\r; echo x > MEMORY.md")
    assert decision == "deny", reason
    assert "protected" in reason, reason


# --- H4: unresolvable ${PWD…} / ${OLDPWD…} / ~±N forms are unknown -----------

@pytest.mark.parametrize(
    "command",
    [
        "cd notes && echo x > ${PWD:-x}/../MEMORY.md",
        'cd notes && echo x > "${PWD%/*}"/MEMORY.md',
        "cd notes && echo x > ~+0/../MEMORY.md",
        "cd notes && echo x > ${OLDPWD:-x}/MEMORY.md",
        "cd notes && echo x > ${PWD#*/}/MEMORY.md",
        "cd notes && echo x > ~-1/MEMORY.md",
    ],
)
@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_h4_unresolvable_cwd_forms_deny(
    hws: Settings, command: str, mode: str
) -> None:
    decision, reason = _hdecide(hws, command, mode)
    assert decision == "deny", (command, mode, reason)
    assert "protected" in reason, (command, mode, reason)


def test_h4_exact_forms_still_resolve(hws: Settings) -> None:
    for command in (
        "cd notes && echo x > ${PWD}/../MEMORY.md",
        "cd notes && cd .. && echo x > ${OLDPWD}/../MEMORY.md",
    ):
        decision, reason = _hdecide(hws, command)
        assert decision == "deny", (command, reason)
        assert "protected" in reason, (command, reason)


# --- H5: comments and shebangs are not programs -----------------------------

@pytest.mark.parametrize(
    "command",
    [
        "echo a\n# a note\necho b",
        "#!/bin/sh\necho hi",
    ],
)
@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_h5_comments_and_shebang_ask_not_deny(
    hws: Settings, command: str, mode: str
) -> None:
    decision, reason = _hdecide(hws, command, mode)
    assert decision == "ask", (command, mode, reason)
    assert "#" not in reason, (command, mode, reason)


# --- H6: a symlink loop must never raise -----------------------------------

def _make_symlink_loop(ws: Path) -> None:
    try:
        (ws / "loop_a").symlink_to(ws / "loop_b", target_is_directory=True)
        (ws / "loop_b").symlink_to(ws / "loop_a", target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"cannot create symlinks on this host: {exc}")


def test_h6_safe_norm_returns_none_for_loop(
    hws: Settings, host_platform: None
) -> None:
    _make_symlink_loop(hws.workspace)
    assert _safe_norm(hws.workspace / "loop_a") is None


@_POSIX_SYMLINK_ONLY
def test_h6_loop_target_denies_on_protected_name(
    hws: Settings, host_platform: None
) -> None:
    _make_symlink_loop(hws.workspace)
    # The looped path cannot be resolved, so the token is unknown and the
    # protected basename still denies — and nothing raises.
    decision, reason = _hdecide(hws, "cat loop_a/MEMORY.md")
    assert decision == "deny", reason
    assert "protected" in reason, reason


@_POSIX_SYMLINK_ONLY
def test_h6_cd_physical_loop_never_raises(
    hws: Settings, host_platform: None
) -> None:
    _make_symlink_loop(hws.workspace)
    for command in ("cd -P loop_a/.. && echo x > out.txt", "cd loop_a && echo hi"):
        decision, _ = _hdecide(hws, command)
        assert decision in ("ask", "deny"), (command, decision)


# --- Compound movers: a `cd` inside `if`/`while`/`{}`/`!`/`case` is unknown --

@pytest.mark.parametrize(
    "command",
    [
        "if cd notes; then echo x > ../MEMORY.md; fi",
        "while cd notes; do echo x > ../MEMORY.md; done",
        "{ cd notes; }; echo x > ../MEMORY.md",
        "! cd notes; echo x > ../MEMORY.md",
        "case x in a) cd notes;; esac; echo x > ../MEMORY.md",
    ],
)
@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_compound_mover_marks_cwd_unknown_and_denies(
    hws: Settings, command: str, mode: str
) -> None:
    decision, reason = _hdecide(hws, command, mode)
    assert decision == "deny", (command, mode, reason)
    assert "protected" in reason, (command, mode, reason)


def test_keyword_as_argument_is_not_a_compound(hws: Settings, posix: None) -> None:
    # `cd` after an argument word (`echo if cd`) is not a compound mover.
    for command in ("echo if cd; echo hi > out.txt", "echo done cd notes; ls"):
        decision, reason = _hdecide(hws, command)
        assert decision == "allow", (command, reason)


# --- Unexpandable variables (Windows CI): never resolved as relative paths ---

@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_home_var_expands_even_when_home_unset(
    mws: Settings, mhome: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    # On Windows HOME is normally unset, but PowerShell's $HOME is still the
    # profile dir: `$HOME/.ssh/...` must hit the deny list, not resolve as
    # `<ws>/$HOME/.ssh/...`.
    monkeypatch.delenv("HOME", raising=False)
    real_expanduser = os.path.expanduser
    monkeypatch.setattr(
        os.path,
        "expanduser",
        lambda p: str(mhome) + p[1:] if str(p).startswith("~") else real_expanduser(p),
    )
    for command in (
        "echo x > $HOME/.ssh/authorized_keys",
        "echo x > ${HOME}/.ssh/authorized_keys",
    ):
        decision, reason = _mdecide(mws, command, mode)
        assert decision == "deny", (command, mode, reason)


def test_unexpandable_var_is_unknown(mws: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ATLAS_TEST_UNSET_VAR", raising=False)
    decision, reason = _mdecide(mws, "echo x > $ATLAS_TEST_UNSET_VAR/MEMORY.md", "full-auto")
    assert decision == "deny", reason
    for command in (
        "echo x > $ATLAS_TEST_UNSET_VAR/out.txt",
        "echo x > $env:USERPROFILE/.ssh/authorized_keys",
    ):
        decision, reason = _mdecide(mws, command, "full-auto")
        assert decision in ("ask", "deny"), (command, reason)
