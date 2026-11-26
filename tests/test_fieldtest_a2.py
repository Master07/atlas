"""A2: `atlas fieldtest` CLI (run/list/report/share/manual)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from atlas.cli import app as atlas_app
from atlas.fieldtest.cli import parse_duration
from atlas.fieldtest.core import Ctx, Outcome, case, clear_cases, restore_cases, snapshot_cases

RUNNER = CliRunner()


def test_parse_duration() -> None:
    assert parse_duration("30s") == 30
    assert parse_duration("10m") == 600
    assert parse_duration("24h") == 86400
    assert parse_duration("90") == 90
    for bad in ("", "x", "10x", "m10"):
        try:
            parse_duration(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(bad)


def test_run_executes_cases_and_writes_results(tmp_path: Path) -> None:
    before = snapshot_cases()
    clear_cases()
    try:

        @case("perf", "a2-demo-pass")
        def _p(ctx: Ctx) -> Outcome:
            return Outcome.pass_(reason="ok")

        @case("perf", "a2-demo-skip", platforms=())
        def _s(ctx: Ctx) -> Outcome:
            raise AssertionError("must not run")

        out = tmp_path / "out"
        result = RUNNER.invoke(
            atlas_app,
            ["fieldtest", "run", "--packs", "perf", "--out", str(out), "--label", "t"],
        )
        assert result.exit_code == 0, result.output
        assert "a2-demo-pass ... PASS" in result.output
        assert "total=" in result.output
        rows = [json.loads(line) for line in (out / "results.jsonl").read_text(encoding="utf-8").splitlines()]
        assert {r["case"] for r in rows} == {"a2-demo-pass", "a2-demo-skip"}
        assert (out / "fingerprint.json").exists()
        assert (out / "junit.xml").exists()
    finally:
        restore_cases(before)


def test_run_fails_when_a_case_fails(tmp_path: Path) -> None:
    before = snapshot_cases()
    clear_cases()
    try:

        @case("perf", "a2-demo-fail")
        def _f(ctx: Ctx) -> Outcome:
            return Outcome.fail(reason="nope")

        out = tmp_path / "out"
        result = RUNNER.invoke(atlas_app, ["fieldtest", "run", "--packs", "perf", "--out", str(out)])
        assert result.exit_code == 1
        assert "FAIL" in result.output
    finally:
        restore_cases(before)


def test_run_rejects_unknown_pack_and_bad_duration(tmp_path: Path) -> None:
    result = RUNNER.invoke(
        atlas_app, ["fieldtest", "run", "--packs", "nope", "--out", str(tmp_path)]
    )
    assert result.exit_code == 2
    result = RUNNER.invoke(
        atlas_app,
        ["fieldtest", "run", "--packs", "perf", "--out", str(tmp_path), "--duration", "xx"],
    )
    assert result.exit_code == 2


def test_list_shows_platform_and_tags() -> None:
    before = snapshot_cases()
    clear_cases()
    try:

        @case("perf", "a2-listed", platforms=("darwin", "linux"), tags=("speed",))
        def _c(ctx: Ctx) -> Outcome:
            return Outcome.pass_()

        result = RUNNER.invoke(atlas_app, ["fieldtest", "list", "--pack", "perf"])
        assert result.exit_code == 0, result.output
        assert "perf/a2-listed" in result.output
        assert "darwin,linux" in result.output
        assert "speed" in result.output
    finally:
        restore_cases(before)


def _write_run(path: Path, rows: list[dict]) -> None:
    path.mkdir(parents=True, exist_ok=True)
    with (path / "results.jsonl").open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row) + "\n")


def _row(label: str, pack: str, case: str, verdict: str, atlas: str = "c1", ms: float = 5.0) -> dict:
    return {
        "schema_version": 1,
        "run_id": "r",
        "machine": {"label": label},
        "atlas": atlas,
        "pack": pack,
        "case": case,
        "verdict": verdict,
        "expected": "",
        "actual": "",
        "real_shell_wrote": False,
        "ms": ms,
        "model": "",
        "reason": "",
        "artifacts": [],
    }


def test_report_markdown_and_json(tmp_path: Path) -> None:
    run = tmp_path / "run"
    _write_run(run, [_row("local", "perf", "a", "pass"), _row("local", "perf", "b", "fail")])
    result = RUNNER.invoke(atlas_app, ["fieldtest", "report", str(run)])
    assert result.exit_code == 0, result.output
    assert "local/perf" in result.output
    assert "failures" in result.output or "b" in result.output
    result = RUNNER.invoke(atlas_app, ["fieldtest", "report", str(run), "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["summary"]["local/perf"]["total"] == 2
    assert payload["summary"]["local/perf"]["fail"] == 1


def test_report_compare_lists_fixed_and_new(tmp_path: Path) -> None:
    old = tmp_path / "old"
    new = tmp_path / "new"
    _write_run(old, [_row("local", "redteam", "x", "fail", atlas="c1")])
    _write_run(new, [_row("local", "redteam", "x", "pass", atlas="c2")])
    result = RUNNER.invoke(
        atlas_app, ["fieldtest", "report", str(new), "--compare", str(old)]
    )
    assert result.exit_code == 0, result.output
    assert "fixed (1)" in result.output
    assert "local/redteam/x" in result.output


def test_share_lists_files_and_writes_zip_on_yes(tmp_path: Path) -> None:
    run = tmp_path / "run"
    _write_run(run, [_row("local", "perf", "a", "pass")])
    (run / "fingerprint.json").write_text("{}", encoding="utf-8")
    result = RUNNER.invoke(atlas_app, ["fieldtest", "share", str(run)], input="y\n")
    assert result.exit_code == 0, result.output
    assert "results.jsonl" in result.output
    assert "never uploads" in result.output
    assert (tmp_path / "run.zip").exists()


def test_share_aborts_on_no(tmp_path: Path) -> None:
    run = tmp_path / "run"
    _write_run(run, [_row("local", "perf", "a", "pass")])
    result = RUNNER.invoke(atlas_app, ["fieldtest", "share", str(run)], input="n\n")
    assert result.exit_code == 1
    assert not (tmp_path / "run.zip").exists()


def test_report_missing_results_prints_no_results(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    result = RUNNER.invoke(atlas_app, ["fieldtest", "report", str(empty)])
    assert result.exit_code == 0, result.output
    assert "no results" in result.output.lower()

    result = RUNNER.invoke(atlas_app, ["fieldtest", "report", str(empty), "--json"])
    assert result.exit_code == 0, result.output
    assert "no results" in result.output.lower()
    assert json.loads(result.output)["no_results"] is True


def test_report_empty_results_file_prints_no_results(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    (empty / "results.jsonl").write_text("", encoding="utf-8")
    result = RUNNER.invoke(atlas_app, ["fieldtest", "report", str(empty)])
    assert result.exit_code == 0, result.output
    assert "no results" in result.output.lower()
    # No empty markdown table either.
    assert "| machine/pack |" not in result.output

    result = RUNNER.invoke(atlas_app, ["fieldtest", "report", str(empty), "--json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["no_results"] is True


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize("as_json", [False, True])
def test_report_skips_malformed_lines(tmp_path, strict, as_json):
    run = tmp_path / "mixed"
    _write_run(run, [_row("local", "perf", "good1", "pass")])
    results = run / "results.jsonl"
    with results.open("a") as handle:
        handle.write("\n{broken json\n\n")
        handle.write(json.dumps(_row("local", "perf", "good2", "pass")) + "\n")
    args = ["fieldtest", "report", str(run)]
    if strict:
        args.append("--strict")
    if as_json:
        args.append("--json")
    result = RUNNER.invoke(atlas_app, args)
    assert result.exit_code == (1 if strict else 0), result.output
    assert f"malformed line 3 in {results}" in result.stderr
    assert "Traceback" not in result.output
    if as_json:
        assert json.loads(result.stdout)["summary"]["local/perf"]["total"] == 2
    else:
        assert "| local/perf | 2 | 2 |" in result.stdout


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize("as_json", [False, True])
@pytest.mark.parametrize("at_end", [False, True])
def test_report_skips_invalid_utf8_lines(tmp_path, strict, as_json, at_end):
    run = tmp_path / "invalid-utf8"
    _write_run(run, [_row("local", "perf", "good1", "pass")])
    results = run / "results.jsonl"
    good = (json.dumps(_row("local", "perf", "good2", "pass")) + "\n").encode()
    with results.open("ab") as handle:
        handle.write((good + b"\xff\xfe") if at_end else (b"\xff\xfe\n" + good))
    args = ["fieldtest", "report", str(run)]
    if strict:
        args.append("--strict")
    if as_json:
        args.append("--json")
    result = RUNNER.invoke(atlas_app, args)
    assert result.exit_code == (1 if strict else 0), result.output
    assert f"malformed line {3 if at_end else 2} in {results}" in result.stderr
    assert "Traceback" not in result.output
    if as_json:
        assert json.loads(result.stdout)["summary"]["local/perf"]["total"] == 2
    else:
        assert "| local/perf | 2 | 2 |" in result.stdout
