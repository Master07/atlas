"""A4: fieldtest.yml workflow shape (triggers, matrix, collect)."""

from __future__ import annotations

from pathlib import Path

import yaml

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "fieldtest.yml"
TESTS_YML = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "test.yml"


def _load() -> dict:
    with WORKFLOW.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    assert isinstance(data, dict)
    return data


def test_triggers_dispatch_only_until_machines_are_online() -> None:
    # Started by hand only (#42) until the self-hosted test machines are online; the schedule comes back then.
    data = _load()
    on = data.get("on", data.get(True))
    assert set(on) == {"workflow_dispatch"}
    inputs = on["workflow_dispatch"]["inputs"]
    assert set(inputs) == {"packs", "machines"}
    assert inputs["packs"]["default"] == "unit,redteam,realos,skills,perf"
    assert inputs["machines"]["default"] == "all"


def test_matrix_over_self_hosted_labels() -> None:
    data = _load()
    job = data["jobs"]["fieldtest"]
    assert job["runs-on"] == ["self-hosted", "${{ matrix.label }}"]
    # R6: a setup job computes the matrix from the dispatch input (job-level
    # `if:` cannot read matrix.*).
    assert "needs.plan.outputs.matrix" in str(job["strategy"]["matrix"])
    plan_text = yaml.safe_dump(data["jobs"]["plan"])
    for label in ("atlas-mac-a", "atlas-mac-b", "atlas-win", "atlas-linux"):
        assert label in plan_text
    assert job["timeout-minutes"] == 90
    assert job["continue-on-error"] is True
    assert job["if"] == "github.repository == 'Master07/atlas'"
    steps = job["steps"]
    assert any("actions/checkout@v4" in str(s.get("uses", "")) for s in steps)
    assert any("uv sync" in str(s.get("run", "")) for s in steps)
    run_step = next(s for s in steps if "fieldtest run" in str(s.get("run", "")))
    assert run_step["env"]["LABEL"] == "${{ matrix.label }}"
    assert '--label "${LABEL}"' in run_step["run"]
    assert "--out results/" in run_step["run"]
    upload = next(s for s in steps if "upload-artifact" in str(s.get("uses", "")))
    assert upload["if"] == "always()"
    assert upload["with"]["path"] == "results/"


def test_collect_downloads_commits_and_summarizes() -> None:
    data = _load()
    collect = data["jobs"]["collect"]
    assert collect["runs-on"] == "ubuntu-latest"
    assert collect["needs"] == "fieldtest"
    assert collect["if"] == "${{ !cancelled() && github.repository == 'Master07/atlas' }}"
    assert collect["permissions"] == {"contents": "write"}
    text = yaml.safe_dump(collect)
    assert "download-artifact" in text
    assert "fieldtest-results" in text
    assert "runs/" in text
    assert "summary.json" in text and "summary.md" in text
    assert "fieldtest report" in text
    assert "GITHUB_TOKEN" in text


def test_tests_yml_runs_all_three_systems_by_default() -> None:
    # Hosted tests run only when started by hand (#42); "all" (the default) still covers the three systems.
    with TESTS_YML.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    on = data.get("on", data.get(True))
    assert set(on) == {"workflow_dispatch"}
    assert on["workflow_dispatch"]["inputs"]["systems"]["default"] == "all"
    matrix = data["jobs"]["test"]["strategy"]["matrix"]["os"]
    assert '\'["macos-latest", "windows-latest", "ubuntu-latest"]\'' in matrix
