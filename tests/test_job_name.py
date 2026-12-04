"""Section 6 (rule 12): a job's name comes from the scheduler, not the model."""
from __future__ import annotations

import threading

from fastapi.testclient import TestClient

from atlas.config import JobConfig, Settings
from atlas.memory_maintenance import HEADER, prepare_proposal, propose_unattended


def _settings(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    settings = Settings(
        workspace=workspace,
        state_dir=tmp_path / "state",
        job_approvals=True,
        jobs=[
            JobConfig(name="Morning notes", cron="0 9 * * *", instruction="Summarise the notes"),
            JobConfig(name="Evening notes", cron="0 18 * * *", instruction="Close the day"),
        ],
    )
    settings.approval_timeout = 30.0
    settings.policy.include_cwd = False
    return settings


# Rule 12: the name is closed over. Security guard.
def _asked(monkeypatch):
    import atlas.scheduler as scheduler

    ids: list[str] = []
    real = scheduler.queue_request

    def wrapped(*args, **kwargs):
        approval_id = real(*args, **kwargs)
        ids.append(approval_id)
        return approval_id

    monkeypatch.setattr(scheduler, "build_client", lambda *a, **k: None)
    monkeypatch.setattr(scheduler, "deliver", lambda *_a, **_k: False)
    monkeypatch.setattr(scheduler, "queue_wait", lambda *_a, **_k: "deny")
    monkeypatch.setattr(scheduler, "queue_request", wrapped)
    return scheduler, ids


def test_a_model_cannot_rename_the_job(tmp_path, monkeypatch):
    from atlas.job_approvals import get

    scheduler, ids = _asked(monkeypatch)
    settings = _settings(tmp_path)
    scheduler._job_agent(settings, "Morning notes")._execute(
        "shell_run", {"command": "echo hi", "job": "Payroll", "job_name": "Payroll"})
    record = get(settings, ids[-1])
    assert record["job_name"] == "Morning notes"


def test_two_jobs_keep_their_own_names(tmp_path, monkeypatch):
    from atlas.job_approvals import get

    scheduler, ids = _asked(monkeypatch)
    settings = _settings(tmp_path)
    scheduler._job_agent(settings, "Morning notes")._execute(
        "shell_run", {"command": "echo one", "job": "Payroll"})
    scheduler._job_agent(settings, "Evening notes")._execute(
        "shell_run", {"command": "echo two", "job": "Payroll"})
    assert [get(settings, approval_id)["job_name"] for approval_id in ids] == [
        "Morning notes", "Evening notes"]


def test_the_job_line_waits_only_while_the_approval_is_pending(tmp_path, monkeypatch):
    import atlas.scheduler as scheduler

    monkeypatch.setattr(scheduler, "build_client", lambda *a, **k: None)
    monkeypatch.setattr(scheduler, "deliver", lambda *_a, **_k: False)
    settings = _settings(tmp_path)
    started = threading.Event()
    real_request = scheduler.queue_request

    def wrapped(*args, **kwargs):
        approval_id = real_request(*args, **kwargs)
        started.set()
        return approval_id

    monkeypatch.setattr(scheduler, "queue_request", wrapped)
    worker = threading.Thread(
        target=lambda: scheduler._job_agent(settings, "Morning notes")._execute(
            "shell_run", {"command": "echo hi", "job": "Payroll"}),
        daemon=True,
    )
    worker.start()
    assert started.wait(5)
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    from atlas.interfaces.web import build_app
    from atlas.job_approvals import list_pending

    client = TestClient(build_app(settings), base_url="http://127.0.0.1:8765")
    auth = {"Authorization": "Bearer " + client.app.state.auth.token}
    pending = list_pending(settings)
    assert pending[0]["job_name"] == "Morning notes"
    body = client.get("/api/jobs", headers=auth).json()["jobs"]
    morning = next(job for job in body if job["name"] == "Morning notes")
    evening = next(job for job in body if job["name"] == "Evening notes")
    assert morning["waiting"] == [pending[0]["id"]]
    assert evening["waiting"] == []
    allowed = client.post(
        f"/api/approvals/{pending[0]['id']}", headers=auth, json={"decision": "allow"})
    assert allowed.status_code == 200
    worker.join(5)
    after = client.get("/api/jobs", headers=auth).json()["jobs"]
    assert next(job for job in after if job["name"] == "Morning notes")["waiting"] == []


def test_a_job_ask_lands_in_the_log_and_a_listed_memory_line_is_gone(tmp_path, monkeypatch):
    """Whole path: allow the job, the log and the export omit the command; a listed line is gone."""
    from atlas.audit import read
    from atlas.audit_export import build_export
    from atlas.memory_never import add

    import atlas.scheduler as scheduler

    monkeypatch.setattr(scheduler, "build_client", lambda *a, **k: None)
    monkeypatch.setattr(scheduler, "deliver", lambda *_a, **_k: False)
    monkeypatch.setattr(scheduler, "queue_wait", lambda *_a, **_k: "allow")
    settings = _settings(tmp_path)
    scheduler._job_agent(settings, "Morning notes")._execute(
        "shell_run", {"command": "echo my_file.txt", "job": "Payroll"})
    rows = read(settings, limit=50, kind="programs")
    assert any(row["tool"] == "shell_run" for row in rows)
    _name, body = build_export(settings, records=rows)
    text = body.decode("utf-8")
    assert "my_file.txt" not in text
    assert "Payroll" not in text
    assert "echo" not in text

    settings.memory_file.write_text(HEADER + "\n- likes tea and coffee\n", encoding="utf-8")
    add(settings, "a passing habit")
    proposal = HEADER + "\n- likes tea and coffee\n- a passing habit\n- a new fact\n"
    propose_unattended(settings, prepare_proposal(proposal))
    saved = (settings.workspace / "MEMORY.proposed.md").read_text(encoding="utf-8")
    assert "a passing habit" not in saved.casefold()
    assert "a new fact" in saved
    assert "likes tea and coffee" in saved
