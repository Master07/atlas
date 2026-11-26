"""R5/R6/R11: the fieldtest workflow's matrix, reporter and aggregation."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

WORKFLOW = (
    Path(__file__).parent.parent / ".github" / "workflows" / "fieldtest.yml"
)


def _bash() -> str:
    """A real bash for running workflow steps, as GitHub's `shell: bash` does.

    On Windows, plain `bash` on PATH is usually the WSL launcher in System32,
    which fails without a distro; the runners use Git Bash. Skip when there
    is no usable bash rather than testing the wrong shell.
    """
    import os
    import shutil

    if os.name != "nt":
        found = shutil.which("bash")
        if not found:
            pytest.skip("bash not installed")
        return found
    candidates = []
    git = shutil.which("git")
    if git:
        root = Path(git).resolve().parent.parent  # <Git>/cmd/git.exe -> <Git>
        candidates += [root / "bin" / "bash.exe", root / "usr" / "bin" / "bash.exe"]
    for base in (os.environ.get("ProgramFiles"), os.environ.get("ProgramW6432")):
        if base:
            candidates.append(Path(base) / "Git" / "bin" / "bash.exe")
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    pytest.skip("no Git Bash found (plain bash here is the WSL launcher)")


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


# --- P2c.1 hardening -------------------------------------------------------


def _run_blocks(data: dict):
    for job_name, job in data["jobs"].items():
        for step in job.get("steps", []):
            script = step.get("run")
            if script:
                yield job_name, step.get("name", ""), script


def test_collect_skips_cancelled_runs() -> None:
    data = _load()
    assert data["jobs"]["collect"]["if"] == (
        "${{ !cancelled() && github.repository == 'Master07/atlas' }}"
    )


def test_no_dispatch_inputs_interpolated_into_run() -> None:
    data = _load()
    for job_name, step_name, script in _run_blocks(data):
        assert "${{ inputs." not in script, (job_name, step_name)
        assert "${{ github.event.inputs." not in script, (job_name, step_name)


def test_dispatch_inputs_are_validated() -> None:
    data = _load()
    plan_steps = data["jobs"]["plan"]["steps"]
    plan_text = "\n".join(step.get("run", "") for step in plan_steps)
    for label in ("atlas-mac-a", "atlas-mac-b", "atlas-win", "atlas-linux"):
        assert label in plan_text
    assert "all" in plan_text
    assert any("machine" in step.get("name", "").lower() for step in plan_steps)

    field_steps = data["jobs"]["fieldtest"]["steps"]
    field_text = "\n".join(step.get("run", "") for step in field_steps)
    assert "^[a-z]+(,[a-z]+)*$" in field_text
    for pack in ("unit", "redteam", "realos", "skills", "perf", "soak", "model", "manual", "browser"):
        assert pack in field_text
    assert any("packs" in step.get("name", "").lower() for step in field_steps)


def test_plan_builds_matrix_with_jq() -> None:
    data = _load()
    plan_text = "\n".join(step.get("run", "") for step in data["jobs"]["plan"]["steps"])
    assert "jq" in plan_text


def test_collect_skips_push_without_results() -> None:
    data = _load()
    script = _collect_script(data)
    assert "results.jsonl" in script
    assert "exit 0" in script
    assert "no results" in script.lower()


def test_machine_validation_rejects_multiple_labels(tmp_path) -> None:
    import os
    import subprocess

    script = _load()["jobs"]["plan"]["steps"][0]["run"]
    for value, expected in [("all", 0), ("atlas-win", 0),
                            ("atlas-mac-a atlas-mac-b", 1),
                            ("atlas-win\nMALICIOUS=yes", 1), ("$(touch BAD)", 1)]:
        result = subprocess.run([_bash(), "-c", script], cwd=tmp_path,
                                env={**os.environ, "MACHINES": value,
                                     "GITHUB_OUTPUT": str(tmp_path / "output")},
                                capture_output=True, text=True)
        assert result.returncode == expected, result.stdout
    assert not (tmp_path / "BAD").exists()


def test_pack_validation_executes(tmp_path) -> None:
    import os
    import subprocess

    script = next(s["run"] for s in _load()["jobs"]["fieldtest"]["steps"]
                  if s.get("id") == "packs")
    for value, expected in [("unit,perf", 0), ("", 0), ("unit,unknown", 1),
                            ("unit,,perf", 1), ("unit;touch BAD", 1),
                            ("unit\nperf", 1)]:
        result = subprocess.run([_bash(), "-c", script], cwd=tmp_path,
                                env={**os.environ, "PACKS": value,
                                     "GITHUB_OUTPUT": str(tmp_path / "output")},
                                capture_output=True, text=True)
        assert result.returncode == expected, result.stdout
    assert not (tmp_path / "BAD").exists()
