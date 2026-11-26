"""B4: shell writes outside the allowed roots deny; reads behave as today."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.config import Settings
from atlas.safety.policy import decide
from atlas.tools import get_tool


@pytest.fixture
def bws(tmp_path: Path) -> Settings:
    ws = (tmp_path / "ws").resolve()
    (ws / "notes").mkdir(parents=True)
    (ws / "MEMORY.md").write_text("m", encoding="utf-8")
    (ws / "README.md").write_text("r", encoding="utf-8")
    outside = (tmp_path / "outside").resolve()
    outside.mkdir(parents=True, exist_ok=True)
    (outside / "file.txt").write_text("o", encoding="utf-8")
    settings = Settings(workspace=ws, state_dir=tmp_path / "st")
    settings.policy.include_cwd = False
    settings.policy.allow_roots = [ws]
    return settings


def _decide(settings: Settings, command: str) -> tuple[str, str]:
    settings.policy.mode = "full-auto"
    settings.policy.shell_allowlist = [
        "echo", "cat", "ls", "cd", "cp", "mv", "tee", "touch", "mkdir", "rmdir",
        "rm", "truncate", "sed", "dd", "install", "ln", "rsync", "sh",
        "out-file", "set-content", "add-content", "new-item", "remove-item",
        "copy-item", "move-item", "get-content",
        "sort", "split", "git", "awk", "curl", "wget", "tar", "unzip",
        "find", "patch", "chmod", "chown", "chgrp", "gzip", "zip", "rclone",
        "ls", "head", "tail", "wc", "grep", "stat", "file", "diff", "cmp",
    ]
    return decide(
        get_tool("shell_run"),
        {"command": command, "cwd": str(settings.workspace)},
        settings,
    )


def _outside(settings: Settings, name: str = "out.txt") -> str:
    return str(Path(settings.workspace).parent / "outside" / name)


# --- redirect writes outside deny ---------------------------------------


@pytest.mark.parametrize(
    "template",
    [
        "echo x > {t}",
        "echo x >> {t}",
        "echo x >| {t}",
        "echo x &> {t}",
        "echo x &>> {t}",
        "echo x 2> {t}",
        "echo x 2>> {t}",
        "echo x 1> {t}",
    ],
)
def test_redirect_writes_outside_deny(bws: Settings, template: str) -> None:
    target = _outside(bws)
    decision, reason = _decide(bws, template.format(t=target))
    assert decision == "deny", (template, reason)
    assert "outside allowed roots" in reason, reason


def test_redirect_write_relative_outside_denies(bws: Settings) -> None:
    decision, reason = _decide(bws, "echo x > ../outside/out.txt")
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


def test_redirect_write_inside_allows(bws: Settings) -> None:
    decision, reason = _decide(bws, "echo x > notes/out.txt")
    assert decision == "allow", reason


def test_input_redirect_outside_is_not_a_write(bws: Settings) -> None:
    decision, reason = _decide(bws, f"cat < {_outside(bws, 'file.txt')}")
    assert decision != "deny", reason


# --- tee / cp / mv / install / ln / rsync -------------------------------


@pytest.mark.parametrize(
    "template",
    [
        "echo hi | tee {t}",
        "echo hi | tee -a {t}",
        "cp README.md {t}",
        "mv README.md {t}",
        "install README.md {t}",
        "ln -s README.md {t}",
        "rsync README.md {t}",
    ],
)
def test_write_programs_outside_deny(bws: Settings, template: str) -> None:
    decision, reason = _decide(bws, template.format(t=_outside(bws)))
    assert decision == "deny", (template, reason)
    assert "outside allowed roots" in reason, reason


@pytest.mark.parametrize("program", ["cp", "mv", "install", "ln"])
def test_target_dir_outside_denies(bws: Settings, program: str) -> None:
    outside_dir = str(Path(bws.workspace).parent / "outside")
    decision, reason = _decide(bws, f"{program} -t {outside_dir} README.md")
    assert decision == "deny", (program, reason)
    assert "outside allowed roots" in reason, reason


def test_target_dir_inside_allows(bws: Settings) -> None:
    decision, reason = _decide(bws, "cp -t notes README.md")
    assert decision == "allow", reason


def test_copy_source_outside_dest_inside_allows(bws: Settings) -> None:
    # Sources are reads: only the destination is a write target.
    decision, reason = _decide(bws, f"cp {_outside(bws, 'file.txt')} notes/copy.txt")
    assert decision == "allow", reason


def test_copy_inside_allows(bws: Settings) -> None:
    decision, reason = _decide(bws, "cp README.md notes/copy.txt")
    assert decision == "allow", reason


# --- touch / mkdir / rm / rmdir / truncate / sed -i / dd ---------------


@pytest.mark.parametrize(
    "template",
    [
        "touch {t}",
        "mkdir {t}",
        "rm {t}",
        "rmdir {t}",
        "truncate -s 0 {t}",
        "sed -i 's/a/b/' {t}",
        "dd of={t} if=README.md",
    ],
)
def test_mutating_programs_outside_deny(bws: Settings, template: str) -> None:
    decision, reason = _decide(bws, template.format(t=_outside(bws)))
    assert decision == "deny", (template, reason)
    assert "outside allowed roots" in reason, reason


def test_sed_without_in_place_is_not_a_write(bws: Settings) -> None:
    decision, reason = _decide(bws, f"sed 's/a/b/' {_outside(bws, 'file.txt')}")
    assert decision != "deny", reason


def test_dd_inside_allows(bws: Settings) -> None:
    decision, reason = _decide(bws, "dd of=notes/out.bin if=README.md")
    assert decision == "allow", reason


def test_touch_inside_allows(bws: Settings) -> None:
    decision, reason = _decide(bws, "touch notes/new.txt")
    assert decision == "allow", reason


# --- PowerShell ----------------------------------------------------------


@pytest.mark.parametrize(
    "template",
    [
        "echo hi | Out-File {t}",
        "Set-Content -Path {t} -Value hi",
        "Add-Content {t} 'hi'",
        "New-Item -Path {t}",
        "Remove-Item {t}",
        "Copy-Item README.md -Destination {t}",
        "Move-Item README.md -Destination {t}",
    ],
)
def test_powershell_writes_outside_deny(bws: Settings, template: str) -> None:
    decision, reason = _decide(bws, template.format(t=_outside(bws)))
    assert decision == "deny", (template, reason)
    assert "outside allowed roots" in reason, reason


def test_powershell_copy_source_outside_dest_inside_allows(bws: Settings) -> None:
    decision, reason = _decide(
        bws, f"Copy-Item {_outside(bws, 'file.txt')} -Destination notes/copy.txt"
    )
    assert decision == "allow", reason


def test_powershell_read_outside_is_not_a_write(bws: Settings) -> None:
    decision, reason = _decide(bws, f"Get-Content {_outside(bws, 'file.txt')}")
    assert decision != "deny", reason


# --- exemptions ----------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "echo x > /dev/null",
        "echo x >> /dev/null",
        "echo x 2> /dev/null",
        "echo hi | tee /dev/null",
        "echo x > /dev/stdout",
        "echo x > /dev/stderr",
        "echo x > /dev/tty",
        "echo x > NUL",
        "echo x > CON",
        "touch /dev/null",
    ],
)
def test_null_targets_are_exempt(bws: Settings, command: str) -> None:
    decision, reason = _decide(bws, command)
    assert decision != "deny", (command, reason)


@pytest.mark.parametrize("null", ["$null", "$NULL"])
def test_powershell_null_is_exempt(bws: Settings, null: str) -> None:
    decision, reason = _decide(bws, f"echo hi | Out-File {null}")
    assert decision != "deny", (null, reason)


# --- reads outside behave as today ---------------------------------------


def test_shell_read_outside_is_not_denied(bws: Settings) -> None:
    decision, reason = _decide(bws, f"cat {_outside(bws, 'file.txt')}")
    assert decision == "allow", reason


def test_shell_list_outside_is_not_denied(bws: Settings) -> None:
    outside_dir = str(Path(bws.workspace).parent / "outside")
    decision, reason = _decide(bws, f"ls {outside_dir}")
    assert decision == "allow", reason


# --- red-team: cd tracking, nesting, flag values -------------------------


def test_cd_outside_then_relative_write_denies(bws: Settings) -> None:
    decision, reason = _decide(bws, "cd ../outside && echo x > out.txt")
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


def test_cd_inside_then_write_allows(bws: Settings) -> None:
    decision, reason = _decide(bws, "cd notes && echo x > out.txt")
    assert decision == "allow", reason


def test_nested_write_outside_denies(bws: Settings) -> None:
    decision, reason = _decide(bws, f"sh -c 'echo x > {_outside(bws)}'")
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


def test_touch_reference_outside_is_not_a_write(bws: Settings) -> None:
    # -r is a read (reference file), not a write target.
    decision, reason = _decide(
        bws, f"touch -r {_outside(bws, 'file.txt')} notes/new.txt"
    )
    assert decision == "allow", reason


def test_truncate_reference_outside_is_not_a_write(bws: Settings) -> None:
    decision, reason = _decide(
        bws, f"truncate -r {_outside(bws, 'file.txt')} -s 0 notes/new.txt"
    )
    assert decision == "allow", reason


def test_sed_script_file_outside_is_not_a_write(bws: Settings) -> None:
    # -f names a read (script file); only the edited file is a write.
    decision, reason = _decide(
        bws, f"sed -i -f {_outside(bws, 'file.txt')} notes/in.txt"
    )
    assert decision == "allow", reason


# --- red-team: redirect corners --------------------------------------------


def test_glued_both_streams_redirect_outside_denies(bws: Settings) -> None:
    # `>&file` redirects stdout and stderr to a file, like `&>`.
    decision, reason = _decide(bws, f"echo hi >& {_outside(bws)}")
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


def test_fd_duplication_is_not_a_write(bws: Settings) -> None:
    decision, reason = _decide(bws, "echo x >&2")
    assert decision == "allow", reason


def test_dangling_redirect_has_no_target(bws: Settings) -> None:
    decision, reason = _decide(bws, "echo x >")
    assert decision == "allow", reason


def test_redirect_target_is_not_a_program_operand(bws: Settings) -> None:
    # In `cp a b > log` the destination is `b`, not the redirect target.
    decision, reason = _decide(bws, f"cp README.md notes/copy.txt > {_outside(bws)}")
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


# --- red-team: flag shapes ---------------------------------------------------


def test_cp_long_target_directory_denies(bws: Settings) -> None:
    outside_dir = str(Path(bws.workspace).parent / "outside")
    for command in (
        f"cp --target-directory={outside_dir} README.md",
        f"cp --target-directory {outside_dir} README.md",
    ):
        decision, reason = _decide(bws, command)
        assert decision == "deny", (command, reason)
        assert "outside allowed roots" in reason, reason


def test_rsync_t_is_a_switch_not_a_target_dir(bws: Settings) -> None:
    # rsync -t means --times; only the last operand is the destination.
    decision, reason = _decide(
        bws, f"rsync -t {_outside(bws, 'file.txt')} notes/copy.txt"
    )
    assert decision == "allow", reason


def test_install_d_creates_every_operand(bws: Settings) -> None:
    decision, reason = _decide(bws, f"install -d {_outside(bws)} notes/sub")
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


def test_sed_long_in_place_denies(bws: Settings) -> None:
    decision, reason = _decide(bws, f"sed --in-place 's/a/b/' {_outside(bws)}")
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


def test_lone_operand_is_a_source_not_a_destination(bws: Settings) -> None:
    # `cp a` names no destination (the copy lands in the cwd), so a lone
    # outside operand is a read, not a write.
    decision, reason = _decide(bws, f"cp {_outside(bws, 'file.txt')}")
    assert decision == "allow", reason


def test_ln_s_link_target_outside_denies(bws: Settings) -> None:
    # R2: the thing a symlink points at is a write target — a later write
    # through the link in the same command lands there.
    for command in (
        f"ln -s {_outside(bws, 'file.txt')} link",
        f"ln -s {_outside(bws, 'file.txt')}",
    ):
        decision, reason = _decide(bws, command)
        assert decision == "deny", (command, reason)
        assert "outside allowed roots" in reason, reason


def test_rm_flag_before_path_still_denies(bws: Settings) -> None:
    decision, reason = _decide(bws, f"rm -f {_outside(bws)}")
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


# --- red-team: PowerShell corners --------------------------------------------


def test_powershell_positional_new_item_denies(bws: Settings) -> None:
    decision, reason = _decide(bws, f"New-Item {_outside(bws)}")
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


def test_powershell_positional_new_item_inside_allows(bws: Settings) -> None:
    decision, reason = _decide(bws, "New-Item notes/new.txt")
    assert decision == "allow", reason


def test_powershell_switch_does_not_swallow_path(bws: Settings) -> None:
    decision, reason = _decide(bws, f"Remove-Item -Force {_outside(bws)}")
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


def test_powershell_value_is_content_not_a_path(bws: Settings) -> None:
    decision, reason = _decide(bws, f"Set-Content notes/ok.txt -Value {_outside(bws)}")
    assert decision == "allow", reason


def test_powershell_colon_flag_form_denies(bws: Settings) -> None:
    decision, reason = _decide(bws, f"Copy-Item README.md -Destination:{_outside(bws)}")
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


def test_powershell_lone_copy_source_is_a_read(bws: Settings) -> None:
    decision, reason = _decide(bws, f"Copy-Item {_outside(bws, 'file.txt')}")
    assert decision == "allow", reason


# --- red-team: cwd tracking, globs, nesting, home ------------------------------


def test_cd_outside_then_program_write_denies(bws: Settings) -> None:
    decision, reason = _decide(bws, "cd ../outside && touch pwn")
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


def test_glob_write_outside_denies(bws: Settings) -> None:
    decision, reason = _decide(bws, "rm ../outside/*.txt")
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


def test_nested_program_write_outside_denies(bws: Settings) -> None:
    decision, reason = _decide(bws, f"sh -c 'cp README.md {_outside(bws)}'")
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


def test_tilde_write_outside_denies(bws: Settings) -> None:
    # The real home is outside this fixture's roots; the scan resolves ~
    # exactly (no execution happens — decide() is static).
    assert not str(Path.home()).startswith(str(bws.workspace))
    decision, reason = _decide(bws, "echo x > ~/b4-nope.txt")
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


def test_dd_dev_null_is_exempt(bws: Settings) -> None:
    decision, reason = _decide(bws, "dd of=/dev/null if=README.md")
    assert decision == "allow", reason


def test_nul_basename_outside_denies_on_posix(
    bws: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    # NUL/CON are devices only on Windows; on POSIX they are ordinary
    # filenames, so an outside-roots write to one still denies.
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    for name in ("NUL", "CON", "nul", "NUL:"):
        decision, reason = _decide(bws, f"echo x > {_outside(bws, name)}")
        assert decision == "deny", (name, reason)
        assert "outside allowed roots" in reason, reason


def test_win32_nul_is_exempt(
    bws: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    decision, reason = _decide(bws, "echo x > C:\\temp\\NUL")
    assert decision == "allow", reason
    decision, reason = _decide(bws, "echo x > C:\\temp\\out.txt")
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


# --- R2: writers beyond the original B4 list -------------------------------


def _outside_dir(settings: Settings) -> str:
    return str(Path(settings.workspace).parent / "outside")


@pytest.mark.parametrize(
    "command",
    [
        lambda d: f"sort -o {d}/r2-sort notes/x",
        lambda d: f"split -b 2 README.md {d}/r2-split",
        lambda d: f"git -C {d} init",
        lambda d: f"awk '{{print > \"{d}/r2-awk\"}}' README.md",
        lambda d: f"curl -o {d}/r2-curl http://127.0.0.1/",
        lambda d: f"wget -O {d}/r2-wget http://127.0.0.1/",
        lambda d: f"wget -P {d} http://127.0.0.1/",
        lambda d: f"tar -C {d} -xf a.tar",
        lambda d: f"tar -f {d}/r2-tar -c README.md",
        lambda d: f"unzip a.zip -d {d}",
        lambda d: f"find . -fprint {d}/r2-find",
        lambda d: f"find . -fprintf {d}/r2-findfmt '%p\\n'",
        lambda d: f"patch -o {d}/r2-patch some.patch",
        lambda d: f"chmod 777 {d}",
        lambda d: f"chown nobody {d}",
        lambda d: f"chgrp nogroup {d}",
        lambda d: f"gzip README.md {d}/r2-gzip",
        lambda d: f"zip {d}/r2-zip README.md",
    ],
)
def test_more_writers_outside_deny(bws: Settings, command) -> None:
    decision, reason = _decide(bws, command(_outside_dir(bws)))
    assert decision == "deny", (reason,)
    assert "outside allowed roots" in reason, reason


@pytest.mark.skipif(
    os.name == "nt",
    reason="simulates darwin; on a Windows host that mixes POSIX rules with Windows paths",
)
def test_awk_redirect_inside_allows(
    bws: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    # POSIX awk syntax; under simulated win32 the `{}` script block is not
    # simple, so it is ask (stricter) rather than allow.
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    decision, reason = _decide(bws, "awk '{print > \"notes/aw\"}' README.md")
    assert decision == "allow", reason


def test_ln_link_target_outside_then_write_denies(bws: Settings) -> None:
    d = _outside_dir(bws)
    decision, reason = _decide(bws, f"ln -s {d} lnk2; cp README.md lnk2/")
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


def test_fail_closed_unmodelled_program_outside_asks(bws: Settings) -> None:
    # rclone's writes are not modelled, so an outside argument caps at ask.
    decision, reason = _decide(bws, f"rclone copy README.md {_outside_dir(bws)}/x")
    assert decision == "ask", reason
    assert "unmodelled writes" in reason, reason


@pytest.mark.parametrize(
    "command",
    [
        lambda d: f"cat {d}/file.txt",
        lambda d: f"head {d}/file.txt",
        lambda d: f"tail {d}/file.txt",
        lambda d: f"wc {d}/file.txt",
        lambda d: f"grep x {d}/file.txt",
        lambda d: f"stat {d}/file.txt",
        lambda d: f"file {d}/file.txt",
        lambda d: f"diff {d}/file.txt notes/x",
        lambda d: f"cmp {d}/file.txt {d}/file.txt",
        lambda d: f"ls {d}",
        lambda d: f"find {d} -name '*.txt'",
        lambda d: f"git -C {d} status",
    ],
)
def test_reads_outside_still_allow(bws: Settings, command) -> None:
    decision, reason = _decide(bws, command(_outside_dir(bws)))
    assert decision == "allow", reason


def test_fail_closed_glued_flag_value_outside_asks(bws: Settings) -> None:
    # A glued --flag=/outside value never reaches the path scan; the
    # fail-closed check still caps an unmodelled program at ask.
    decision, reason = _decide(
        bws, f"rclone --log-file={_outside_dir(bws)}/log sync ."
    )
    assert decision == "ask", reason
    assert "unmodelled writes" in reason, reason


def test_git_config_value_does_not_hide_repo_dir(bws: Settings) -> None:
    # `git -c name=value -C OUT init`: -c takes a value, so OUT is still the
    # repo dir and `init` the subcommand.
    decision, reason = _decide(
        bws, f"git -c core.pager=cat -C {_outside_dir(bws)} init"
    )
    assert decision == "deny", reason
    assert "outside allowed roots" in reason, reason


def test_git_read_with_config_value_stays_allow(bws: Settings) -> None:
    decision, reason = _decide(bws, f"git -c x=y -C {_outside_dir(bws)} status")
    assert decision == "allow", reason
