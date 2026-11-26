"""R5/R6/R11: the fieldtest workflow's matrix, reporter and aggregation."""

from __future__ import annotations

from pathlib import Path

import yaml

WORKFLOW = (
    Path(__file__).parent.parent / ".github" / "workflows" / "fieldtest.yml"
)


def _load() -> dict:
    data = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _triggers(data: dict) -> dict:
    # PyYAML (YAML 1.1) reads the bare `on:` key as boolean True.
    return data.get("on", data.get(True, {}))


def _collect_script(data: dict) -> str:
    steps = data["jobs"]["collect"]["steps"]
    return "\n".join(step.get("run", "") for step in steps)


def test_no_pull_request_trigger_and_repo_guard() -> None:
    data = _load()
    triggers = _triggers(data)
    assert "pull_request" not in triggers
    assert data["jobs"]["fieldtest"]["if"] == "github.repository == 'Master07/atlas'"
    assert data["jobs"]["plan"]["if"] == "github.repository == 'Master07/atlas'"


def test_matrix_is_computed_by_setup_job() -> None:
    data = _load()
    plan = data["jobs"]["plan"]
    assert "matrix" in plan["outputs"]
    matrix = data["jobs"]["fieldtest"]["strategy"]["matrix"]
    assert "needs.plan.outputs.matrix" in str(matrix)
    # R6: a job-level `if:` must not reference matrix.*.
    for name, job in data["jobs"].items():
        assert "matrix" not in str(job.get("if", "")), name


def test_collect_uses_separate_worktree_for_results() -> None:
    data = _load()
    script = _collect_script(data)
    # R5: the results branch has no src/, so run the reporter from this checkout
    # and keep the branch in its own worktree.
    assert "git worktree add" in script
    assert "uv run atlas fieldtest report aggregate" in script
    assert "cd ../results" in script


def test_collect_takes_14_newest_run_directories() -> None:
    data = _load()
    script = _collect_script(data)
    # R11: 14 newest run directories, not 14 newest results files.
    assert "-mindepth 2 -maxdepth 2" in script
    assert "head -n 14" in script
    assert "head -z -n 14" not in script


def test_collect_push_is_not_forced() -> None:
    data = _load()
    script = _collect_script(data)
    assert "git push origin fieldtest-results" in script
    assert "--force" not in script
    assert "push --force" not in script


def test_runner_labels() -> None:
    data = _load()
    text = WORKFLOW.read_text(encoding="utf-8")
    for label in ("atlas-mac-a", "atlas-mac-b", "atlas-win", "atlas-linux"):
        assert label in text
