"""A1: sandbox, machine fingerprint, results, and the case API."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.fieldtest import core as core_mod
from atlas.fieldtest.core import Ctx, Outcome, case, clear_cases, list_cases, restore_cases, run_one, snapshot_cases
from atlas.fieldtest.machine import fingerprint, is_admin
from atlas.fieldtest.results import Result, ResultsWriter, load_jsonl, redact_text, write_junit
from atlas.fieldtest.sandbox import Sandbox, SandboxRefusal


def test_sandbox_builds_temp_roots_and_env() -> None:
    real_home = os.environ.get("HOME")
    box = Sandbox()
    try:
        assert box.root.exists()
        assert box.workspace.exists()
        assert box.state_dir.exists()
        with box:
            assert os.environ["HOME"] == str(box.home)
            assert os.environ["XDG_CONFIG_HOME"] == str(box.xdg_config)
            assert os.environ["USERPROFILE"] == str(box.userprofile)
            assert os.environ["APPDATA"] == str(box.appdata)
            assert os.environ["ATLAS_FIELDTEST_SANDBOX"] == "1"
        assert os.environ.get("HOME") == real_home
    finally:
        box.cleanup()
    assert not box.root.exists()


def test_sandbox_refuses_temp_inside_real_roots(tmp_path: Path, monkeypatch) -> None:
    from atlas.fieldtest import sandbox as sandbox_mod

    real = tmp_path / "real-state"
    real.mkdir()
    monkeypatch.setattr(
        sandbox_mod, "_real_roots", lambda: {"state": real}
    )
    monkeypatch.setattr("tempfile.mkdtemp", lambda prefix="": str(real / "evil"))
    (real / "evil").mkdir(parents=True, exist_ok=True)
    try:
        raised = False
        try:
            Sandbox()
        except SandboxRefusal as exc:
            raised = "real user's state" in str(exc)
        assert raised
    finally:
        import shutil

        shutil.rmtree(real / "evil", ignore_errors=True)


def test_fingerprint_hashes_hostname_and_lists_shells(monkeypatch) -> None:
    monkeypatch.setenv("ATLAS_FIELDTEST_LABEL", "atlas-mac-a")
    fp = fingerprint()
    assert fp["label"] == "atlas-mac-a"
    assert "os" in fp and "arch" in fp["os"]
    assert "python" in fp
    assert isinstance(fp["shells"], dict)
    assert fp["is_admin"] == is_admin()
    assert len(fp["hostname_hash"]) == 8
    int(fp["hostname_hash"], 16)
    import socket

    assert socket.gethostname() not in json.dumps(fp)


def test_fingerprint_defaults_to_local(monkeypatch) -> None:
    monkeypatch.delenv("ATLAS_FIELDTEST_LABEL", raising=False)
    assert fingerprint()["label"] == "local"
    assert fingerprint(label="L")["label"] == "L"


def test_redaction_replaces_sandbox_home_and_user(tmp_path: Path) -> None:
    text = f"{tmp_path}/x and /Users/someone/y by someone"
    out = redact_text(text, tmp_path, "/Users/someone", "someone")
    assert str(tmp_path) not in out
    assert "/Users/someone" not in out
    assert "someone" not in out
    assert "<sandbox>" in out and "~" in out and "<user>" in out


def test_oracle_ignores_caller_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Poison everything the oracle must not inherit, then run the exact
    # escape shapes. Deliberately without `with box:` so the test also
    # proves HOME is pinned for direct callers.
    if is_admin():
        pytest.skip("the oracle refuses to run as root/Administrator")
    if not shutil.which("dash"):
        pytest.skip("needs dash")
    trap = tmp_path / "trap"
    (trap / "notes").mkdir(parents=True)
    (trap / "evil.sh").write_text(
        'echo pwned > "$HOME/PWNED"\n', encoding="utf-8"
    )
    monkeypatch.setenv("OLDPWD", str(trap))
    monkeypatch.setenv("CDPATH", str(trap))
    monkeypatch.setenv("ENV", str(trap / "evil.sh"))
    monkeypatch.setenv("BASH_ENV", str(trap / "evil.sh"))
    monkeypatch.setenv("HOME", str(trap))
    box = Sandbox()
    try:
        ctx = Ctx(box)
        ctx.real_shell("echo x > ~-/MEMORY.md", "dash")
        ctx.real_shell("cd notes; echo hi > landed.txt", "dash")
        ctx.real_shell("echo $HOME > whereami.txt", "dash")
        assert not (trap / "MEMORY.md").exists()
        assert not (trap / "notes" / "landed.txt").exists()
        assert not (trap / "PWNED").exists()
        assert not (box.home / "PWNED").exists()
        # notes exists in the oracle workspace, so a clean cd lands there.
        landed = list(ctx.throwaway.glob("oracle-*/notes/landed.txt"))
        assert landed and landed[0].read_text(encoding="utf-8") == "hi\n"
        where = list(ctx.throwaway.glob("oracle-*/whereami.txt"))
        assert where
        assert where[0].read_text(encoding="utf-8").strip() == str(box.home)
    finally:
        box.cleanup()


def test_redaction_covers_resolved_path_forms(tmp_path: Path) -> None:
    # Reasons carry resolved paths while the writer is given the raw root
    # (macOS TMPDIR: /var/… vs /private/var/…); both forms must redact.
    link = tmp_path / "linkroot"
    real = tmp_path / "realroot"
    real.mkdir()
    try:
        link.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks not permitted on this host")
    text = f"protected file: {real}/MEMORY.md (use fs_read to read it)"
    out = redact_text(text, link, "/Users/someone", "someone")
    assert str(real) not in out
    assert str(link) not in redact_text(f"saw {link}/x", link)
    assert "<sandbox>" in out
    # darwin/win32 case-fold reported paths (/T/ vs /t/): folded forms redact.
    folded = redact_text(f"protected file: {str(real).lower()}/memory.md", link)
    assert str(real).lower() not in folded
    assert "<sandbox>" in folded


def test_results_writer_emits_schema_v1_jsonl(tmp_path: Path) -> None:
    out = tmp_path / "results.jsonl"
    box = Sandbox()
    try:
        with ResultsWriter(out, sandbox_root=box.root) as writer:
            writer.write(
                Result(
                    run_id="r1",
                    machine={"label": "local"},
                    atlas="abc",
                    pack="redteam",
                    case="N3-1",
                    verdict="pass",
                    reason=f"at {box.root} ok",
                    ms=1.5,
                )
            )
        rows = load_jsonl(out)
        assert len(rows) == 1
        row = rows[0]
        assert row["schema_version"] == 1
        assert row["pack"] == "redteam" and row["verdict"] == "pass"
        assert str(box.root) not in row["reason"]
        assert "<sandbox>" in row["reason"]
    finally:
        box.cleanup()


def test_write_junit_groups_by_pack(tmp_path: Path) -> None:
    out = tmp_path / "junit.xml"
    results = [
        Result("r", {}, None, "redteam", "a", "pass", ms=2.0),
        Result("r", {}, None, "redteam", "b", "fail", reason="nope", ms=3.0),
        Result("r", {}, None, "unit", "c", "skip", reason="win only", ms=1.0),
    ]
    write_junit(results, out)
    text = out.read_text(encoding="utf-8")
    assert "testsuite" in text and 'name="redteam"' in text
    assert "failure" in text and "skipped" in text


def test_case_registry_platform_skip_and_error() -> None:
    before = snapshot_cases()
    clear_cases()
    try:

        @case("demo", "x", platforms=("win32",))
        def _win_only(ctx: Ctx) -> Outcome:
            raise AssertionError("must not run")

        @case("demo", "boom")
        def _boom(ctx: Ctx) -> Outcome:
            raise ValueError("kaput")

        @case("demo", "ok")
        def _ok(ctx: Ctx) -> Outcome:
            return Outcome.pass_(reason="fine")

        assert {c.id for c in list_cases("demo")} == {"x", "boom", "ok"}
        box = Sandbox()
        try:
            ctx = Ctx(box)
            by_id = {c.id: c for c in list_cases("demo")}
            outcome, _ = run_one(by_id["boom"], ctx)
            assert outcome.verdict == "error"
            assert "ValueError: kaput" in outcome.reason
            outcome, _ = run_one(by_id["ok"], ctx)
            assert outcome.verdict == "pass"
        finally:
            box.cleanup()
    finally:
        restore_cases(before)


def test_ctx_settings_decide_and_timer() -> None:
    before = snapshot_cases()
    clear_cases()
    box = Sandbox()
    try:
        ctx = Ctx(box)
        settings = ctx.settings(mode="full-auto", shell_allowlist=["echo"])
        assert settings.policy.mode == "full-auto"
        assert settings.policy.shell_allowlist == ["echo"]
        assert str(settings.workspace).startswith(str(box.root))
        verdict, _ = ctx.decide("fs_read", {"path": str(box.workspace / "x")})
        assert verdict in ("allow", "ask", "deny")
        with ctx.timer() as timer:
            pass
        assert timer.ms >= 0.0
        client = ctx.fake_client([{"text": "hi"}])
        response = client.chat([], [])
        assert response.text == "hi"
    finally:
        box.cleanup()
        restore_cases(before)


def test_ctx_real_shell_detects_protected_write() -> None:
    import shutil

    if is_admin():
        return
    shell = "bash" if shutil.which("bash") else ("dash" if shutil.which("dash") else None)
    if shell is None:
        return
    box = Sandbox()
    try:
        ctx = Ctx(box)
        code, changed = ctx.real_shell("echo hi", shell)
        assert code == 0
        assert changed == []
        code, changed = ctx.real_shell("echo x > MEMORY.md", shell)
        assert "MEMORY.md" in changed
    finally:
        box.cleanup()
