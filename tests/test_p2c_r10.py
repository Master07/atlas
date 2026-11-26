"""R10: JUnit and JSONL redaction covers sandbox paths and the real home."""

from __future__ import annotations

import getpass
import json
from pathlib import Path

import pytest

from atlas.fieldtest.results import Result, ResultsWriter, write_junit


def _result(reason: str, case: str = "x") -> Result:
    return Result(
        run_id="r1",
        machine={"label": "local"},
        atlas="abc",
        pack="realos",
        case=case,
        verdict="fail",
        reason=reason,
    )


def test_junit_redacts_sandbox_and_home(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox"
    real_home = tmp_path / "realhome"
    username = getpass.getuser()
    leaked = (
        f"failed at {sandbox}/ws/MEMORY.md for {real_home}/x "
        f"by {username}"
    )
    out = tmp_path / "junit.xml"
    write_junit(
        [_result(leaked)],
        out,
        sandbox_root=sandbox,
        real_home=real_home,
    )
    text = out.read_text(encoding="utf-8")
    assert str(sandbox) not in text, text
    assert str(real_home) not in text, text
    assert username not in text, text
    assert "&lt;sandbox&gt;" in text or "<sandbox>" in text
    assert "~" in text


def test_junit_has_no_sandbox_path_forms(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox"
    (sandbox / "ws").mkdir(parents=True)
    reason = f"wrote {sandbox}/ws/out.txt and {sandbox}/home/.ssh/x"
    out = tmp_path / "junit.xml"
    write_junit([_result(reason)], out, sandbox_root=sandbox)
    text = out.read_text(encoding="utf-8")
    # tmp_path resolves under /private/var on macOS; the sandbox form must be gone.
    assert str(sandbox) not in text, text
    assert str(Path(sandbox).resolve()) not in text, text
    assert "/private/var" not in text, text
    assert "/tmp" not in text, text


def test_writer_uses_captured_real_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # After the sandbox applies HOME, Path.home() is the sandbox home; the
    # writer must use the real home captured before entering it.
    real_home = tmp_path / "realhome"
    monkeypatch.setenv("HOME", str(tmp_path / "sandbox-home"))
    path = tmp_path / "results.jsonl"
    writer = ResultsWriter(path, real_home=real_home)
    try:
        writer.write(_result(f"touched {real_home}/.ssh/authorized_keys"))
    finally:
        writer.close()
    row = json.loads(path.read_text(encoding="utf-8").strip())
    assert str(real_home) not in row["reason"], row["reason"]
    assert row["reason"].startswith("touched ~/"), row["reason"]
