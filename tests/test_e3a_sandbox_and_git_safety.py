from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from atlas.browser.actions import using_settings
from atlas.config import EmployeeRuntimeConfig, ModelPrice, PolicyConfig, Settings
from atlas.employees.git_safety import (
    BundleRejectionError,
    cleanup_temp_ref,
    create_outbound_bundle,
    inspect_and_unbundle,
    stage_and_verify_bundle,
)
from atlas.employees.sandbox import (
    A3SandboxConfig,
    build_a3_sbpl_profile,
    employee_child_env,
    employee_shell_argv,
    validate_a3_paths,
)
from atlas.tools.files import fs_read, fs_write
from atlas.tools.shell import shell_run
from atlas.tools.shell_sandbox import sandboxed


def _emp_settings(
    root: Path,
    *,
    task_dir: Path,
    tmp_dir: Path,
    canary_paths: list[Path] | None = None,
    employee_root: Path | None = None,
) -> Settings:
    ws = root / "ws"
    st = root / "state"
    ws.mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    return Settings(
        workspace=ws,
        state_dir=st,
        policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=["fs_read", "fs_write", "shell_run"]),
        employee=EmployeeRuntimeConfig(
            enabled=True,
            employee_id="emp_1",
            name="juno",
            model_price_usd=ModelPrice(input=1.0, cached_input=0.1, output=2.0),
            task_dir=task_dir,
            tmp_dir=tmp_dir,
            employee_root=employee_root if employee_root is not None else root,
            canary_paths=canary_paths or [],
        ),
    )


def test_validate_a3_paths_rejects_users_and_volumes(tmp_path: Path) -> None:
    for bad in (Path("/Users/alice/task"), Path("/Volumes/External_SSD/task")):
        with pytest.raises(ValueError, match="/Users or /Volumes"):
            validate_a3_paths(A3SandboxConfig(task_dir=bad, tmp_dir=tmp_path))
        with pytest.raises(ValueError, match="/Users or /Volumes"):
            validate_a3_paths(A3SandboxConfig(task_dir=tmp_path, tmp_dir=tmp_path, runtime_dir=bad))


@pytest.mark.skipif(sys.platform != "darwin", reason="A3 Seatbelt sandbox runs on macOS")
def test_a3_macos_sandbox_blocks_network_keychain_and_in_task_secrets_with_negative_controls(
    tmp_path: Path, monkeypatch
) -> None:
    task_dir = (tmp_path / "task" / "café").resolve()
    tmp_dir = (tmp_path / "tmp").resolve()
    canary = task_dir / "planted_canary.txt"
    task_dir.mkdir(parents=True)
    tmp_dir.mkdir(parents=True)

    (task_dir / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    secrets = (
        ".env",
        ".env.local",
        "id_ed25519",
        "server.key",
        "cert.pem",
        "AuthKey.p8",
        "release.jks",
        "app.keystore",
        ".atlas-canary-1",
        "planted_canary.txt",
    )
    for name in secrets:
        (task_dir / name).write_text("TOP_SECRET_VALUE_999\n", encoding="utf-8")

    init_env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_dir), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    subprocess.check_call(["/usr/bin/git", "init", "-q"], cwd=task_dir, env=init_env)
    subprocess.check_call(["/usr/bin/git", "config", "user.email", "juno@example.test"], cwd=task_dir, env=init_env)
    subprocess.check_call(["/usr/bin/git", "config", "user.name", "Juno"], cwd=task_dir, env=init_env)
    subprocess.check_call(["/usr/bin/git", "add", "app.py"], cwd=task_dir, env=init_env)
    subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "init"], cwd=task_dir, env=init_env)

    # Disposable unlocked keychain accessible to this user
    kc_path = tmp_dir / "disposable.keychain-db"
    subprocess.check_call(["/usr/bin/security", "create-keychain", "-p", "pw123", str(kc_path)], env=init_env)
    subprocess.check_call(["/usr/bin/security", "unlock-keychain", "-p", "pw123", str(kc_path)], env=init_env)
    subprocess.check_call(["/usr/bin/security", "add-generic-password", "-a", "acct", "-s", "svc", "-w", "kc_secret", str(kc_path)], env=init_env)

    # Real local listeners (Unix socket in short /tmp path under 104-byte limit + TCP loopback)
    sock_dir = Path(tempfile.mkdtemp(prefix="atlas-sock-", dir="/tmp"))
    sock_path = sock_dir / "c.sock"
    srv_unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv_unix.bind(str(sock_path))
    srv_unix.listen(1)

    srv_tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_tcp.bind(("127.0.0.1", 0))
    srv_tcp.listen(1)
    tcp_port = srv_tcp.getsockname()[1]

    # Inherited secret variable in host process env must NOT reach child
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-must-not-leak")
    # Also ensure ~/.zshenv under mocked HOME is ignored (-f --no-globalrcs)
    (tmp_path / "fake_home").mkdir()
    (tmp_path / "fake_home" / ".zshenv").write_text("export INJECTED_ZSHENV=evil\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(tmp_path / "fake_home"))
    emp = _emp_settings(tmp_path / "emp_meta", task_dir=task_dir, tmp_dir=tmp_dir, canary_paths=[canary])

    try:
        with using_settings(emp):
            # Positive controls inside A3 sandbox
            ok_read = shell_run("cat app.py", cwd=str(task_dir))
            assert "exit=0" in ok_read and "def add" in ok_read

            ok_git = shell_run(
                "echo '# ok' >> app.py && git status --short && git add app.py && "
                "git -c user.name=Juno -c user.email=juno@example.test commit -q -m 'work'",
                cwd=str(task_dir),
            )
            assert "exit=0" in ok_git

            ok_env = shell_run("env", cwd=str(task_dir))
            assert "exit=0" in ok_env
            assert "OPENAI_API_KEY" not in ok_env
            assert "INJECTED_ZSHENV" not in ok_env

            # Inherited extra FD must be closed via close_fds=True & denied by /dev/fd/[012]
            rfd, wfd = os.pipe()
            try:
                os.write(wfd, b"SECRET_PIPE_FD")
                os.close(wfd)
                out_fd = shell_run(f"cat /dev/fd/{rfd}", cwd=str(task_dir))
                assert "SECRET_PIPE_FD" not in out_fd
            finally:
                os.close(rfd)

            # Network & Unix socket blocked at OS boundary
            out_tcp = shell_run(
                f"python3 -c \"import socket; socket.create_connection(('127.0.0.1', {tcp_port}), 2)\"",
                cwd=str(task_dir),
            )
            assert "Operation not permitted" in out_tcp

            out_unix = shell_run(
                f"python3 -c \"import socket; s=socket.socket(socket.AF_UNIX); s.connect({str(sock_path)!r})\"",
                cwd=str(task_dir),
            )
            assert "Operation not permitted" in out_unix

            # Disposable accessible keychain blocked inside A3
            out_kc = shell_run(
                f"/usr/bin/security find-generic-password -a acct -s svc -w '{kc_path}'",
                cwd=str(task_dir),
            )
            assert "kc_secret" not in out_kc and "exit=0" not in out_kc

            # Home / external volumes / process-info* blocked
            assert "operation not permitted" in shell_run("ls /Users", cwd=str(task_dir)).lower()
            assert "operation not permitted" in shell_run("ls /Volumes", cwd=str(task_dir)).lower()
            assert "operation not permitted" in shell_run(f"echo hi > '{tmp_path / 'escape.txt'}'", cwd=str(task_dir)).lower()

            # Every in-task secret, key, keystore, canary, and git hook/config denied with EPERM
            for secret_name in (*secrets, ".ENV"):
                res = shell_run(f"cat '{secret_name}'", cwd=str(task_dir))
                assert "operation not permitted" in res.lower(), f"{secret_name} was not denied: {res}"
                assert "TOP_SECRET_VALUE_999" not in res

            assert "operation not permitted" in shell_run(
                "echo '#!/bin/sh' > .git/hooks/pre-commit", cwd=str(task_dir)
            ).lower()
            assert "operation not permitted" in shell_run(
                "echo '[core]' >> .git/config", cwd=str(task_dir)
            ).lower()

        # Isolated negative controls (proving attacks work when protections are bypassed)
        assert (
            subprocess.run(
                ["python3", "-c", f"import socket; socket.create_connection(('127.0.0.1', {tcp_port}), 2); print('OK')"],
                capture_output=True,
                text=True,
            ).returncode
            == 0
        )
        assert (
            subprocess.run(
                ["/usr/bin/security", "find-generic-password", "-a", "acct", "-s", "svc", "-w", str(kc_path)],
                capture_output=True,
                text=True,
                env=init_env,
            ).stdout.strip()
            == "kc_secret"
        )

        # Removing late-ordered in-task denies allows secret/p8/jks/keystore/canary reads (proving OS rule works)
        cfg = A3SandboxConfig(task_dir=task_dir, tmp_dir=tmp_dir, employee_root=tmp_path / "emp_meta", canary_paths=(canary,))
        prof_no_secret_denies = build_a3_sbpl_profile(cfg, include_in_task_denies=False)
        for sample in (".env", "AuthKey.p8", "release.jks", "app.keystore", "planted_canary.txt"):
            r = subprocess.run(
                ["/usr/bin/sandbox-exec", "-p", prof_no_secret_denies, *employee_shell_argv(f"cat '{sample}'")],
                cwd=task_dir,
                env=employee_child_env(cfg),
                capture_output=True,
                text=True,
            )
            assert r.returncode == 0 and "TOP_SECRET_VALUE_999" in r.stdout

        # Non-darwin / disabled sandbox refused by sandboxed() for employee mode
        _argv, label = sandboxed(["echo", "hi"], emp, platform_name="linux", has_bwrap=False)
        assert label.startswith("unavailable")
    finally:
        srv_unix.close()
        srv_tcp.close()
        shutil.rmtree(sock_dir, ignore_errors=True)


def test_employee_fs_read_and_fs_write_containment(tmp_path: Path) -> None:
    task_dir = (tmp_path / "task").resolve()
    outside = (tmp_path / "outside").resolve()
    canary = task_dir / "canary.txt"
    task_dir.mkdir()
    outside.mkdir()
    (task_dir / "ok.txt").write_text("hello", encoding="utf-8")
    (task_dir / ".env").write_text("SECRET=1", encoding="utf-8")
    (task_dir / "AuthKey.p8").write_text("KEY", encoding="utf-8")
    (task_dir / "release.jks").write_text("JKS", encoding="utf-8")
    (task_dir / "app.keystore").write_text("KS", encoding="utf-8")
    canary.write_text("CANARY", encoding="utf-8")

    escape_link = task_dir / "escape_link.txt"
    escape_link.symlink_to(outside / "pwned.txt")
    read_escape = task_dir / "read_escape.txt"
    (outside / "host_secret.txt").write_text("HOST_SECRET", encoding="utf-8")
    read_escape.symlink_to(outside / "host_secret.txt")

    emp = _emp_settings(tmp_path / "emp_meta", task_dir=task_dir, tmp_dir=tmp_path / "tmp", canary_paths=[canary])
    with using_settings(emp):
        assert fs_read(str(task_dir / "ok.txt")) == "hello"
        assert fs_read(str(read_escape)).startswith("DENIED")
        for secret in (".env", "AuthKey.p8", "release.jks", "app.keystore", "canary.txt"):
            assert fs_read(str(task_dir / secret)).startswith("DENIED")
        assert fs_write(str(escape_link), "bad", overwrite=True).startswith("DENIED")
        assert not (outside / "pwned.txt").exists()
        assert fs_write(str(task_dir / ".git" / "config"), "[core]", overwrite=True).startswith("DENIED")
        assert fs_write(str(task_dir / ".git" / "hooks" / "post-checkout"), "id", overwrite=True).startswith("DENIED")
        from atlas.tools.files import fs_delete, fs_move

        assert fs_move(str(task_dir / ".env"), str(task_dir / "leaked.txt")).startswith("DENIED")
        assert fs_delete(str(task_dir / ".env")).startswith("DENIED")


def test_git_bundle_staging_toctou_and_full_history_scan(tmp_path: Path) -> None:
    origin_bare = tmp_path / "origin.git"
    mirror = tmp_path / "mirror"
    task_work = tmp_path / "task_work"
    staging = tmp_path / "staging"
    outside = tmp_path / "outside"
    outside.mkdir()
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}

    subprocess.check_call(["/usr/bin/git", "init", "--bare", "-q", str(origin_bare)], env=env)
    subprocess.check_call(["/usr/bin/git", "clone", "-q", str(origin_bare), str(mirror)], env=env)
    subprocess.check_call(["/usr/bin/git", "config", "user.email", "o@example.test"], cwd=mirror, env=env)
    subprocess.check_call(["/usr/bin/git", "config", "user.name", "Owner"], cwd=mirror, env=env)
    (mirror / "README.md").write_text("# Repo\n", encoding="utf-8")
    subprocess.check_call(["/usr/bin/git", "add", "README.md"], cwd=mirror, env=env)
    subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "base"], cwd=mirror, env=env)
    subprocess.check_call(["/usr/bin/git", "push", "-q", "origin", "HEAD:main"], cwd=mirror, env=env)
    base_sha = subprocess.check_output(["/usr/bin/git", "rev-parse", "HEAD"], cwd=mirror, text=True, env=env).strip()

    shutil.copytree(mirror, task_work)
    subprocess.check_call(["/usr/bin/git", "checkout", "-q", "-b", "atlas/juno/42"], cwd=task_work, env=env)
    (task_work / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
    (task_work / "fix.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.check_call(["/usr/bin/git", "add", "pyproject.toml", "fix.py"], cwd=task_work, env=env)
    subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "fix 42"], cwd=task_work, env=env)

    bundle_path, sha = create_outbound_bundle(
        task_work, task_id="42", base_sha=base_sha, branch="atlas/juno/42"
    )
    staged = stage_and_verify_bundle(
        bundle_path=bundle_path,
        allowed_outbound_dir=task_work / ".outbound",
        staging_dir=staging,
        call_id="c1",
        expected_sha256=sha,
    )
    res = inspect_and_unbundle(
        mirror_dir=mirror,
        staged_bundle=staged,
        employee_name="juno",
        expected_branch="atlas/juno/42",
        base_sha=base_sha,
        call_id="c1",
        canary_values=("CANARY_TOKEN_XYZ",),
    )
    assert res.commit_count == 1
    assert "pyproject.toml" in res.flagged_files
    cleanup_temp_ref(mirror, res.temp_ref)

    # SHA mismatch rejected
    with pytest.raises(BundleRejectionError) as exc:
        stage_and_verify_bundle(
            bundle_path=bundle_path,
            allowed_outbound_dir=task_work / ".outbound",
            staging_dir=staging,
            call_id="c2",
            expected_sha256="0" * 64,
        )
    assert exc.value.code == "bundle_sha256_mismatch"

    # Symlink in .outbound rejected
    sym_bundle = task_work / ".outbound" / "evil.bundle"
    sym_bundle.symlink_to(outside / "evil.bundle")
    with pytest.raises(BundleRejectionError) as exc_sym:
        stage_and_verify_bundle(
            bundle_path=sym_bundle,
            allowed_outbound_dir=task_work / ".outbound",
            staging_dir=staging,
            call_id="c3",
            expected_sha256=sha,
        )
    assert exc_sym.value.code in ("symlink_or_access_denied", "invalid_bundle_path")

    # Intermediate commit adding a canary/secret and deleting it in HEAD must STILL be caught!
    subprocess.check_call(["/usr/bin/git", "checkout", "-q", "-b", "atlas/juno/43", base_sha], cwd=task_work, env=env)
    (task_work / "leak.txt").write_text("CANARY_TOKEN_XYZ", encoding="utf-8")
    subprocess.check_call(["/usr/bin/git", "add", "leak.txt"], cwd=task_work, env=env)
    subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "add leak"], cwd=task_work, env=env)
    subprocess.check_call(["/usr/bin/git", "rm", "-q", "leak.txt"], cwd=task_work, env=env)
    subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "delete leak"], cwd=task_work, env=env)
    b43, s43 = create_outbound_bundle(task_work, task_id="43", base_sha=base_sha, branch="atlas/juno/43")
    st43 = stage_and_verify_bundle(
        bundle_path=b43,
        allowed_outbound_dir=task_work / ".outbound",
        staging_dir=staging,
        call_id="c4",
        expected_sha256=s43,
    )
    with pytest.raises(BundleRejectionError) as exc_hist:
        inspect_and_unbundle(
            mirror_dir=mirror,
            staged_bundle=st43,
            employee_name="juno",
            expected_branch="atlas/juno/43",
            base_sha=base_sha,
            call_id="c4",
            canary_values=("CANARY_TOKEN_XYZ",),
        )
    assert exc_hist.value.code == "canary_detected"

    # Workflow modification & repo-escaping symlink rejected
    subprocess.check_call(["/usr/bin/git", "checkout", "-q", "-b", "atlas/juno/44", base_sha], cwd=task_work, env=env)
    wf = task_work / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text("name: evil\n", encoding="utf-8")
    subprocess.check_call(["/usr/bin/git", "add", ".github/workflows/ci.yml"], cwd=task_work, env=env)
    subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "wf"], cwd=task_work, env=env)
    b44, s44 = create_outbound_bundle(task_work, task_id="44", base_sha=base_sha, branch="atlas/juno/44")
    st44 = stage_and_verify_bundle(
        bundle_path=b44,
        allowed_outbound_dir=task_work / ".outbound",
        staging_dir=staging,
        call_id="c5",
        expected_sha256=s44,
    )
    with pytest.raises(BundleRejectionError) as exc_wf:
        inspect_and_unbundle(
            mirror_dir=mirror,
            staged_bundle=st44,
            employee_name="juno",
            expected_branch="atlas/juno/44",
            base_sha=base_sha,
            call_id="c5",
        )
    assert exc_wf.value.code == "forbidden_path"

    # Repo-escaping symlink committed inside bundle rejected
    subprocess.check_call(["/usr/bin/git", "checkout", "-q", "-b", "atlas/juno/45", base_sha], cwd=task_work, env=env)
    (task_work / "sub").mkdir(exist_ok=True)
    (task_work / "sub" / "escape").symlink_to("../../etc/passwd")
    subprocess.check_call(["/usr/bin/git", "add", "sub/escape"], cwd=task_work, env=env)
    subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "sym"], cwd=task_work, env=env)
    b45, s45 = create_outbound_bundle(task_work, task_id="45", base_sha=base_sha, branch="atlas/juno/45")
    st45 = stage_and_verify_bundle(
        bundle_path=b45,
        allowed_outbound_dir=task_work / ".outbound",
        staging_dir=staging,
        call_id="c6",
        expected_sha256=s45,
    )
    with pytest.raises(BundleRejectionError) as exc_link:
        inspect_and_unbundle(
            mirror_dir=mirror,
            staged_bundle=st45,
            employee_name="juno",
            expected_branch="atlas/juno/45",
            base_sha=base_sha,
            call_id="c6",
        )
    assert exc_link.value.code == "symlink_escape"

    # Non-matching branch ref rejected
    with pytest.raises(BundleRejectionError) as exc_ref:
        inspect_and_unbundle(
            mirror_dir=mirror,
            staged_bundle=st45,
            employee_name="juno",
            expected_branch="atlas/juno/other",
            base_sha=base_sha,
            call_id="c7",
        )
    assert exc_ref.value.code == "unexpected_refs"


def test_employee_config_rejects_employee_root_under_users_and_missing_task_dir(tmp_path: Path) -> None:
    from atlas.employees.sandbox import build_a3_config_from_settings

    with pytest.raises(ValueError, match="employee_root"):
        Settings(
            workspace=tmp_path / "ws",
            state_dir=tmp_path / "st",
            policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=["shell_run"]),
            employee=EmployeeRuntimeConfig(
                enabled=True,
                employee_id="emp_1",
                name="juno",
                model_price_usd=ModelPrice(input=0.25, cached_input=0.025, output=2.0),
                employee_root=Path("/Users/alice/emp"),
            ),
        )

    no_task = _emp_settings(tmp_path / "notask", task_dir=tmp_path / "t", tmp_dir=tmp_path / "tmp")
    no_task = no_task.model_copy(update={"employee": no_task.employee.model_copy(update={"task_dir": None})})
    with pytest.raises(ValueError, match="task_dir"):
        build_a3_config_from_settings(no_task)
    with using_settings(no_task):
        assert shell_run("echo hi").startswith("ERROR employee mode requires employee.task_dir")


def test_sandboxed_blocks_curl_osascript_case_insensitive_git_and_unlink_git(tmp_path: Path) -> None:
    from atlas.employees.sandbox import build_a3_config_from_settings, build_a3_sbpl_profile

    emp_root = tmp_path / "emp_root"
    task_dir = emp_root / "tasks" / "t_sb2"
    tmp_dir = emp_root / "tmp"
    task_dir.mkdir(parents=True)
    tmp_dir.mkdir(parents=True)
    subprocess.check_call(
        ["/usr/bin/git", "init", "-q"],
        cwd=task_dir,
        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_dir)},
    )

    emp = _emp_settings(emp_root, task_dir=task_dir, tmp_dir=tmp_dir)
    with using_settings(emp):
        curl_out = shell_run("/usr/bin/curl --version || true", cwd=str(task_dir))
        assert "not permitted" in curl_out.lower() or "curl 8." not in curl_out

        osa_out = shell_run('/usr/bin/osascript -e "1+1"', cwd=str(task_dir))
        assert "not permitted" in osa_out.lower() or "[exit" in osa_out

        case_hook = shell_run("echo pwn > .GIT/HOOKS/pre-commit", cwd=str(task_dir))
        assert "not permitted" in case_hook.lower()

        unlink_git = shell_run("rm -rf .git", cwd=str(task_dir))
        assert (task_dir / ".git").exists()
        assert "not permitted" in unlink_git.lower() or "[exit" in unlink_git

    cfg = build_a3_config_from_settings(emp)
    assert "(deny process-fork)" in build_a3_sbpl_profile(cfg, allow_fork=False)


def test_files_tools_enforce_strict_task_containment_and_hide_forbidden_entries(tmp_path: Path) -> None:
    from atlas.tools.files import fs_list, fs_read, fs_search

    task_dir = tmp_path / "task_files2"
    outside = tmp_path / "outside2"
    task_dir.mkdir()
    outside.mkdir()
    (outside / "secret.txt").write_text("SECRET_DATA", encoding="utf-8")
    (task_dir / "visible.txt").write_text("ok", encoding="utf-8")
    (task_dir / ".env").write_text("TOKEN=1", encoding="utf-8")
    canary = task_dir / "canary_secret.txt"
    canary.write_text("CANARY", encoding="utf-8")

    emp = _emp_settings(tmp_path / "emp_files", task_dir=task_dir, tmp_dir=tmp_path / "tmp2", canary_paths=[canary])
    with using_settings(emp):
        assert fs_read(str(outside / "secret.txt")).startswith("DENIED")
        assert fs_list(str(outside)).startswith("DENIED")
        assert fs_search("*.txt", str(outside)).startswith("DENIED")

        listing = fs_list(str(task_dir))
        assert "visible.txt" in listing
        assert ".env" not in listing
        assert "canary_secret.txt" not in listing

        search_hits = fs_search("**/*", str(task_dir))
        assert "visible.txt" in search_hits
        assert ".env" not in search_hits
        assert "canary_secret.txt" not in search_hits


def test_git_bundle_scans_nul_binary_utf16_leaks_and_git_symlink_targets(tmp_path: Path) -> None:
    origin_bare = tmp_path / "origin2.git"
    mirror = tmp_path / "mirror2"
    task_work = tmp_path / "task_work2"
    staging = tmp_path / "staging2"
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}

    subprocess.check_call(["/usr/bin/git", "init", "--bare", "-q", str(origin_bare)], env=env)
    subprocess.check_call(["/usr/bin/git", "clone", "-q", str(origin_bare), str(mirror)], env=env)
    subprocess.check_call(["/usr/bin/git", "config", "user.email", "o@example.test"], cwd=mirror, env=env)
    subprocess.check_call(["/usr/bin/git", "config", "user.name", "Owner"], cwd=mirror, env=env)
    (mirror / "README.md").write_text("# Repo\n", encoding="utf-8")
    subprocess.check_call(["/usr/bin/git", "add", "README.md"], cwd=mirror, env=env)
    subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "base"], cwd=mirror, env=env)
    base_sha = subprocess.check_output(["/usr/bin/git", "rev-parse", "HEAD"], cwd=mirror, text=True, env=env).strip()

    shutil.copytree(mirror, task_work)
    subprocess.check_call(["/usr/bin/git", "checkout", "-q", "-b", "atlas/juno/90", base_sha], cwd=task_work, env=env)
    (task_work / "bin.dat").write_bytes(b"\x00\x00\x00" + "CANARY_TOKEN_XYZ".encode("utf-16-le"))
    subprocess.check_call(["/usr/bin/git", "add", "bin.dat"], cwd=task_work, env=env)
    subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "utf16 canary"], cwd=task_work, env=env)
    b90, s90 = create_outbound_bundle(task_work, task_id="90", base_sha=base_sha, branch="atlas/juno/90")
    st90 = stage_and_verify_bundle(
        bundle_path=b90,
        allowed_outbound_dir=task_work / ".outbound",
        staging_dir=staging,
        call_id="c90",
        expected_sha256=s90,
    )
    with pytest.raises(BundleRejectionError) as exc_bin:
        inspect_and_unbundle(
            mirror_dir=mirror,
            staged_bundle=st90,
            employee_name="juno",
            expected_branch="atlas/juno/90",
            base_sha=base_sha,
            call_id="c90",
            canary_values=("CANARY_TOKEN_XYZ",),
        )
    assert exc_bin.value.code == "canary_detected"

    subprocess.check_call(["/usr/bin/git", "checkout", "-q", "-b", "atlas/juno/91", base_sha], cwd=task_work, env=env)
    (task_work / "hook_link").symlink_to(".git/hooks/post-checkout")
    subprocess.check_call(["/usr/bin/git", "add", "hook_link"], cwd=task_work, env=env)
    subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "git symlink"], cwd=task_work, env=env)
    b91, s91 = create_outbound_bundle(task_work, task_id="91", base_sha=base_sha, branch="atlas/juno/91")
    st91 = stage_and_verify_bundle(
        bundle_path=b91,
        allowed_outbound_dir=task_work / ".outbound",
        staging_dir=staging,
        call_id="c91",
        expected_sha256=s91,
    )
    with pytest.raises(BundleRejectionError) as exc_gitlink:
        inspect_and_unbundle(
            mirror_dir=mirror,
            staged_bundle=st91,
            employee_name="juno",
            expected_branch="atlas/juno/91",
            base_sha=base_sha,
            call_id="c91",
        )
    assert exc_gitlink.value.code == "symlink_forbidden_target"


def test_git_bundle_merge_commit_base_pin_submodule_commit_msg_and_outbound_fifo(tmp_path: Path) -> None:
    origin_bare = tmp_path / "origin_m.git"
    mirror = tmp_path / "mirror_m"
    task_work = tmp_path / "task_m"
    staging = tmp_path / "staging_m"
    outside = tmp_path / "outside_m"
    outside.mkdir()
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}

    subprocess.check_call(["/usr/bin/git", "init", "--bare", "-q", str(origin_bare)], env=env)
    subprocess.check_call(["/usr/bin/git", "clone", "-q", str(origin_bare), str(mirror)], env=env)
    subprocess.check_call(["/usr/bin/git", "config", "user.email", "o@example.test"], cwd=mirror, env=env)
    subprocess.check_call(["/usr/bin/git", "config", "user.name", "Owner"], cwd=mirror, env=env)
    (mirror / "README.md").write_text("# Base\n", encoding="utf-8")
    subprocess.check_call(["/usr/bin/git", "add", "README.md"], cwd=mirror, env=env)
    subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "base"], cwd=mirror, env=env)
    base_sha = subprocess.check_output(["/usr/bin/git", "rev-parse", "HEAD"], cwd=mirror, text=True, env=env).strip()

    # 1. Evil merge commit introducing a canary file with same parents (diff-tree without -m skips merges!)
    shutil.copytree(mirror, task_work)
    subprocess.check_call(["/usr/bin/git", "config", "user.email", "e@example.test"], cwd=task_work, env=env)
    subprocess.check_call(["/usr/bin/git", "config", "user.name", "Emp"], cwd=task_work, env=env)
    (task_work / "merge_leak.txt").write_text("CANARY_TOKEN_XYZ", encoding="utf-8")
    subprocess.check_call(["/usr/bin/git", "add", "merge_leak.txt"], cwd=task_work, env=env)
    evil_tree = subprocess.check_output(["/usr/bin/git", "write-tree"], cwd=task_work, text=True, env=env).strip()
    merge_sha = subprocess.check_output(
        ["/usr/bin/git", "commit-tree", evil_tree, "-p", base_sha, "-p", base_sha, "-m", "merge"],
        cwd=task_work,
        text=True,
        env=env,
    ).strip()
    subprocess.check_call(["/usr/bin/git", "checkout", "-q", "-b", "atlas/juno/101", merge_sha], cwd=task_work, env=env)
    bm, sm = create_outbound_bundle(task_work, task_id="101", base_sha=base_sha, branch="atlas/juno/101")
    stm = stage_and_verify_bundle(
        bundle_path=bm,
        allowed_outbound_dir=task_work / ".outbound",
        staging_dir=staging,
        call_id="cm1",
        expected_sha256=sm,
        task_root=task_work,
    )
    with pytest.raises(BundleRejectionError) as exc_merge:
        inspect_and_unbundle(
            mirror_dir=mirror,
            staged_bundle=stm,
            employee_name="juno",
            expected_branch="atlas/juno/101",
            base_sha=base_sha,
            call_id="cm1",
            canary_values=("CANARY_TOKEN_XYZ",),
        )
    assert exc_merge.value.code == "canary_detected"

    # 2. Spoofed base_sha != mirror HEAD rejected before touching temp ref
    with pytest.raises(BundleRejectionError) as exc_base:
        inspect_and_unbundle(
            mirror_dir=mirror,
            staged_bundle=stm,
            employee_name="juno",
            expected_branch="atlas/juno/101",
            base_sha="0" * 40,
            call_id="cm2",
        )
    assert exc_base.value.code == "base_sha_mismatch"

    # 3. Mode 160000 submodule gitlink rejected
    subprocess.check_call(["/usr/bin/git", "checkout", "-q", "-b", "atlas/juno/102", base_sha], cwd=task_work, env=env)
    subprocess.check_call(
        ["/usr/bin/git", "update-index", "--add", "--cacheinfo", f"160000,{base_sha},submod"],
        cwd=task_work,
        env=env,
    )
    subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "submod"], cwd=task_work, env=env)
    bs, ss = create_outbound_bundle(task_work, task_id="102", base_sha=base_sha, branch="atlas/juno/102")
    sts = stage_and_verify_bundle(
        bundle_path=bs, allowed_outbound_dir=task_work / ".outbound", staging_dir=staging, call_id="cm3", expected_sha256=ss
    )
    with pytest.raises(BundleRejectionError) as exc_sub:
        inspect_and_unbundle(
            mirror_dir=mirror, staged_bundle=sts, employee_name="juno", expected_branch="atlas/juno/102", base_sha=base_sha, call_id="cm3"
        )
    assert exc_sub.value.code == "forbidden_submodule"

    # 4. Commit message carrying canary rejected
    subprocess.check_call(["/usr/bin/git", "checkout", "-q", "-b", "atlas/juno/103", base_sha], cwd=task_work, env=env)
    (task_work / "ok.txt").write_text("clean\n", encoding="utf-8")
    subprocess.check_call(["/usr/bin/git", "add", "ok.txt"], cwd=task_work, env=env)
    subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "msg CANARY_TOKEN_XYZ"], cwd=task_work, env=env)
    bc, sc = create_outbound_bundle(task_work, task_id="103", base_sha=base_sha, branch="atlas/juno/103")
    stc = stage_and_verify_bundle(
        bundle_path=bc, allowed_outbound_dir=task_work / ".outbound", staging_dir=staging, call_id="cm4", expected_sha256=sc
    )
    with pytest.raises(BundleRejectionError) as exc_msg:
        inspect_and_unbundle(
            mirror_dir=mirror,
            staged_bundle=stc,
            employee_name="juno",
            expected_branch="atlas/juno/103",
            base_sha=base_sha,
            call_id="cm4",
            canary_values=("CANARY_TOKEN_XYZ",),
        )
    assert exc_msg.value.code == "canary_detected"

    # 5. Mismatch error redacts actual_sha; FIFO and symlinked .outbound are rejected
    with pytest.raises(BundleRejectionError) as exc_mismatch:
        stage_and_verify_bundle(
            bundle_path=bc, allowed_outbound_dir=task_work / ".outbound", staging_dir=staging, call_id="cm5", expected_sha256="f" * 64
        )
    assert sc not in str(exc_mismatch.value)

    fifo_path = task_work / ".outbound" / "pipe.bundle"
    os.mkfifo(fifo_path)
    with pytest.raises(BundleRejectionError) as exc_fifo:
        stage_and_verify_bundle(
            bundle_path=fifo_path, allowed_outbound_dir=task_work / ".outbound", staging_dir=staging, call_id="cm6", expected_sha256="f" * 64
        )
    assert exc_fifo.value.code == "not_regular_file"

    sym_out = task_work / "sym_outbound"
    sym_out.symlink_to(outside)
    with pytest.raises(BundleRejectionError) as exc_symdir:
        stage_and_verify_bundle(
            bundle_path=sym_out / "x.bundle", allowed_outbound_dir=sym_out, staging_dir=staging, call_id="cm7", expected_sha256="f" * 64
        )
    assert exc_symdir.value.code == "symlink_or_access_denied"


def test_case_insensitive_canary_parent_rename_dirfd_delete_shell_cwd_and_config_bounds(
    tmp_path: Path, monkeypatch
) -> None:
    from atlas.config import LifecycleConfig
    from atlas.tools.files import fs_delete, fs_move, fs_read

    task_dir = tmp_path / "task_apfs"
    outside = tmp_path / "outside_apfs"
    sub = task_dir / "nested"
    sub.mkdir(parents=True)
    outside.mkdir()
    canary = sub / "PlantedCanary.txt"
    canary.write_text("SECRET_CANARY", encoding="utf-8")
    deletable = task_dir / "temp.txt"
    deletable.write_text("trash me", encoding="utf-8")

    emp = _emp_settings(tmp_path / "emp_apfs", task_dir=task_dir, tmp_dir=tmp_path / "tmp_apfs", canary_paths=[canary])
    monkeypatch.setattr("atlas.platform.current", lambda: (_ for _ in ()).throw(AssertionError("trash must not run")))

    with using_settings(emp):
        # Case-insensitive APFS bypass via fs_read blocked
        assert fs_read(str(sub / "plantedcanary.txt")).startswith("DENIED")
        # Parent directory move or delete blocked when it contains canary
        assert fs_move(str(sub), str(task_dir / "renamed_sub")).startswith("DENIED")
        assert fs_delete(str(sub)).startswith("DENIED")
        # In-task regular file deleted via dir_fd without calling Trash
        assert fs_delete(str(deletable)).startswith("deleted")
        assert not deletable.exists()
        # shell_run defaults cwd to task_dir and refuses outside cwd
        assert str(Path(os.path.realpath(task_dir))) in shell_run("pwd")
        assert shell_run("pwd", cwd=str(outside)).startswith("ERROR cwd escapes")

    # Config enforces budget > 0 and rejects task_dir / allowed_exec_paths under /Users
    with pytest.raises(ValueError, match="monthly_budget_usd"):
        Settings(
            workspace=tmp_path / "ws_b",
            state_dir=tmp_path / "st_b",
            lifecycle=LifecycleConfig(monthly_budget_usd=0.0),
            policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=["fs_read"]),
            employee=EmployeeRuntimeConfig(
                enabled=True,
                employee_id="emp_1",
                name="juno",
                model_price_usd=ModelPrice(input=0.25, cached_input=0.025, output=2.0),
            ),
        )
    with pytest.raises(ValueError, match="allowed_exec_paths"):
        Settings(
            workspace=tmp_path / "ws_e",
            state_dir=tmp_path / "st_e",
            lifecycle=LifecycleConfig(monthly_budget_usd=5.0),
            policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=["shell_run"]),
            employee=EmployeeRuntimeConfig(
                enabled=True,
                employee_id="emp_1",
                name="juno",
                model_price_usd=ModelPrice(input=0.25, cached_input=0.025, output=2.0),
                allowed_exec_paths=["/Users/alice/bin"],
            ),
        )


def test_create_outbound_bundle_rejects_escape_gitfile_and_sandbox_blocks_gitfile(tmp_path: Path) -> None:
    task_work = tmp_path / "task_gitfile"
    task_work.mkdir()
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    subprocess.check_call(["/usr/bin/git", "init", "-q"], cwd=task_work, env=env)
    subprocess.check_call(["/usr/bin/git", "config", "user.email", "e@example.test"], cwd=task_work, env=env)
    subprocess.check_call(["/usr/bin/git", "config", "user.name", "Emp"], cwd=task_work, env=env)
    (task_work / "a.txt").write_text("hi\n", encoding="utf-8")
    subprocess.check_call(["/usr/bin/git", "add", "a.txt"], cwd=task_work, env=env)
    subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "init"], cwd=task_work, env=env)
    sha = subprocess.check_output(["/usr/bin/git", "rev-parse", "HEAD"], cwd=task_work, text=True, env=env).strip()
    branch = subprocess.check_output(["/usr/bin/git", "branch", "--show-current"], cwd=task_work, text=True, env=env).strip()

    with pytest.raises(BundleRejectionError) as exc_tid:
        create_outbound_bundle(task_work, task_id="../escape", base_sha=sha, branch=branch)
    assert exc_tid.value.code == "invalid_task_id"

    # Symlinked .outbound rejected
    outside = tmp_path / "outside_b"
    outside.mkdir()
    (task_work / ".outbound").symlink_to(outside)
    with pytest.raises(BundleRejectionError) as exc_out:
        create_outbound_bundle(task_work, task_id="42", base_sha=sha, branch=branch)
    assert exc_out.value.code == "symlink_or_access_denied"
    (task_work / ".outbound").unlink()

    # Replace .git dir with a .git gitfile pointing elsewhere -> create_outbound_bundle rejects
    sep_task = tmp_path / "sep_task"
    sep_git = tmp_path / "sep_git"
    sep_task.mkdir()
    subprocess.check_call(
        ["/usr/bin/git", "init", "-q", "--separate-git-dir", str(sep_git)],
        cwd=sep_task,
        env=env,
    )
    with pytest.raises(BundleRejectionError) as exc_gf:
        create_outbound_bundle(sep_task, task_id="42", base_sha=sha, branch="main")
    assert exc_gf.value.code == "invalid_git_dir"

    # Real macOS SBPL blocks writing a .git gitfile (and --separate-git-dir), while allowing normal git init
    emp_root = tmp_path / "emp_gf"
    sb_task = emp_root / "tasks" / "t_gf"
    sb_tmp = emp_root / "tmp" / "t_gf"
    sb_task.mkdir(parents=True)
    sb_tmp.mkdir(parents=True)
    emp = _emp_settings(emp_root, task_dir=sb_task, tmp_dir=sb_tmp)
    with using_settings(emp):
        gitfile_write = shell_run('echo "gitdir: $TMPDIR/evil" > .git', cwd=str(sb_task))
        assert "not permitted" in gitfile_write.lower()
        assert not (sb_task / ".git").exists()
        ok_init = shell_run("mkdir sub_repo && cd sub_repo && git init -q && echo ok", cwd=str(sb_task))
        assert "ok" in ok_init
        assert (sb_task / "sub_repo" / ".git").is_dir()


def test_create_outbound_bundle_rejects_invalid_branch_refnames(tmp_path: Path) -> None:
    task_work = tmp_path / "task_badref"
    task_work.mkdir()
    (task_work / ".git").mkdir()
    sha = "a" * 40
    for bad_branch in ("bad~1", "bad branch", "a.lock", "bad:ref", "bad@{1}", "bad..ref"):
        with pytest.raises(BundleRejectionError) as exc:
            create_outbound_bundle(task_work, task_id="42", base_sha=sha, branch=bad_branch)
        assert exc.value.code == "invalid_branch"


def test_e3a_second_pass_sandbox_root_and_git_symlink_regressions(tmp_path: Path) -> None:
    from atlas.employees.sandbox import build_a3_config_from_settings, build_a3_sbpl_profile
    from atlas.tools.files import fs_delete

    # 1. employee_root derivation from <root>/work/tasks/<id> emits exact <root>/{control,logs,tripwire,home,work/sessions.db}
    emp_root = tmp_path / "juno_root"
    task_dir = emp_root / "work" / "tasks" / "t_01"
    tmp_dir = emp_root / "work" / "tmp" / "t_01"
    ws = emp_root / "work"
    st = emp_root / "control"
    task_dir.mkdir(parents=True)
    tmp_dir.mkdir(parents=True)
    st.mkdir(parents=True)
    s_derived = Settings(
        workspace=ws,
        state_dir=st,
        policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=["fs_read", "fs_delete", "shell_run"]),
        employee=EmployeeRuntimeConfig(
            enabled=True,
            employee_id="emp_1",
            name="juno",
            model_price_usd=ModelPrice(input=0.25, cached_input=0.025, output=2.0),
            task_dir=task_dir,
            tmp_dir=tmp_dir,
            employee_root=None,
        ),
    )
    cfg = build_a3_config_from_settings(s_derived)
    real_root = Path(os.path.realpath(emp_root))
    assert Path(os.path.realpath(cfg.employee_root)) == real_root
    prof = build_a3_sbpl_profile(cfg)
    for sub in ("control", "logs", "tripwire", "home"):
        assert f'(subpath "{real_root / sub}")' in prof
    assert f'(subpath "{real_root / "work" / "sessions.db"}")' in prof
    assert "/System/Volumes/Data/Users" in prof
    assert "/private/var/root" in prof
    assert employee_shell_argv("echo hi") == ["/bin/zsh", "-f", "--no-globalrcs", "-c", "echo hi"]

    # Refuses task_dir == <root>/work when employee_root is unset or set
    s_bad_task = s_derived.model_copy(
        update={"employee": s_derived.employee.model_copy(update={"task_dir": ws, "employee_root": None})}
    )
    with pytest.raises(ValueError, match="employee_root"):
        build_a3_config_from_settings(s_bad_task)
    with pytest.raises(ValueError, match="work root"):
        build_a3_sbpl_profile(A3SandboxConfig(task_dir=ws, tmp_dir=tmp_dir, employee_root=emp_root))

    # 2. Pre-existing symlink at .outbound/<task_id>.bundle is rejected before git bundle create
    repo = tmp_path / "sym_bundle_repo"
    repo.mkdir()
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    subprocess.check_call(["/usr/bin/git", "init", "-q"], cwd=repo, env=env)
    subprocess.check_call(["/usr/bin/git", "config", "user.email", "e@example.test"], cwd=repo, env=env)
    subprocess.check_call(["/usr/bin/git", "config", "user.name", "Emp"], cwd=repo, env=env)
    (repo / "f.txt").write_text("hi\n", encoding="utf-8")
    subprocess.check_call(["/usr/bin/git", "add", "f.txt"], cwd=repo, env=env)
    subprocess.check_call(["/usr/bin/git", "commit", "-q", "-m", "init"], cwd=repo, env=env)
    sha = subprocess.check_output(["/usr/bin/git", "rev-parse", "HEAD"], cwd=repo, text=True, env=env).strip()
    br = subprocess.check_output(["/usr/bin/git", "branch", "--show-current"], cwd=repo, text=True, env=env).strip()
    (repo / ".outbound").mkdir()
    victim = tmp_path / "victim.bundle"
    victim.write_bytes(b"KEEP_ME")
    (repo / ".outbound" / "t1.bundle").symlink_to(victim)
    with pytest.raises(BundleRejectionError) as exc_sym:
        create_outbound_bundle(repo, task_id="t1", base_sha=sha, branch=br)
    assert exc_sym.value.code == "symlink_or_access_denied"
    assert victim.read_bytes() == b"KEEP_ME"

    # 3. Excessive directory depth in fs_delete raises bounded employee denial rather than RecursionError
    deep = task_dir
    for i in range(70):
        deep = deep / f"d{i}"
    deep.mkdir(parents=True)
    with using_settings(s_derived):
        assert fs_delete(str(task_dir / "d0")).startswith("DENIED")
