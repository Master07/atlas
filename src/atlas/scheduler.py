from __future__ import annotations
from .providers.errors import redact_secrets

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from .agent import Agent
from .agent.runner import AgentRunner
from .agent.session import SessionStore
from .approvals import Confirmation
from .config import JobConfig, Settings
from .job_approvals import request as queue_request
from .job_approvals import wait as queue_wait
from .logs import append_log
from .platform.base import effective_platform
from .providers import build_client
from .secrets import get_secret
from .skills.model import SkillError, SkillNotFound
from .skills.runtime import coerce_inputs
from .skills.store import SkillStore

HEARTBEAT_OK = "HEARTBEAT_OK"
HEARTBEAT_CARD_NAME = "Atlas's regular check-in"
DEFAULT_HEARTBEAT_PROMPT = (
    "Read workspace/HEARTBEAT.md if it exists and follow it. Do not infer or repeat "
    "tasks from earlier chats. If nothing needs attention, reply exactly HEARTBEAT_OK."
)


@dataclass
class ScheduledJob:
    id: str
    kind: str  # "cron" | "interval"
    spec: str  # crontab string, or minutes for interval
    name: str
    instruction: str | None
    skill: str | None = None
    inputs: dict[str, Any] = field(default_factory=dict)


def describe_job(job: JobConfig) -> dict[str, Any]:
    """One job as JSON-safe data, for `atlas jobs list`, doctor and the web."""
    return {
        "name": job.name,
        "cron": job.cron,
        "enabled": job.enabled,
        "skill": job.skill,
        "inputs": dict(job.inputs),
        "instruction": job.instruction,
    }


def _make_agent(settings: Settings, confirm_fn=None, confirm_detail_fn=None) -> Agent:
    from .tools import all_tools  # importing registers the built-in tools

    client = build_client(settings.provider, settings.model, temperature=settings.temperature, reasoning_effort=settings.model_options.reasoning_effort)
    store = SessionStore(settings.db_path)
    return Agent(
        client,
        settings,
        store,
        all_tools(),
        echo=lambda _line: None,
        confirm_fn=confirm_fn or (lambda _question: False),
        confirm_detail_fn=confirm_detail_fn,
        # Scheduled runs are unattended: skill_propose/skill_forget are denied
        # outright, so a job can never teach a skill (not even via the queue).
        interactive=False,
        surface="job",
    )


def _job_agent(
    settings: Settings, job_name: str | None = None, *, broker: object | None = None
) -> Agent:
    """The scheduler's agent for one job. The name is closed over here.

    With job_approvals on, a confirm-level tool queues a job approval and waits
    for it; otherwise it is declined. The name is the one the scheduler passed
    when it made this agent. This refuses to read a name out of a tool call.
    It must never take the name from the model's arguments or from its text.
    """
    if settings.job_approvals:
        bound = job_name
        return _make_agent(
            settings,
            confirm_detail_fn=lambda conf, name=bound: job_confirm(settings, conf, name, broker=broker),
        )
    return _make_agent(settings)


def heartbeat_prompt(settings: Settings) -> str:
    return settings.heartbeat.prompt or DEFAULT_HEARTBEAT_PROMPT


def should_surface(reply: str | None) -> bool:
    text = (reply or "").strip()
    return bool(text) and HEARTBEAT_OK not in text


def _log_line(path: Path, line: str, max_bytes: int) -> None:
    append_log(path, f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {line}", max_bytes)


def job_specs(settings: Settings) -> list[ScheduledJob]:
    specs: list[ScheduledJob] = []
    for job in settings.jobs:
        if job.enabled:
            specs.append(
                ScheduledJob(
                    f"job:{job.name}",
                    "cron",
                    job.cron,
                    job.name,
                    job.instruction,
                    job.skill,
                    dict(job.inputs),
                )
            )
    if settings.heartbeat.enabled:
        specs.append(
            ScheduledJob(
                "heartbeat",
                "interval",
                str(settings.heartbeat.every_minutes),
                "heartbeat",
                heartbeat_prompt(settings),
            )
        )
    return specs


def deliver(settings: Settings, text: str, client: httpx.Client | None = None) -> bool:
    """Send a job/heartbeat result to Telegram (no-op unless Telegram is configured)."""
    if not settings.telegram.enabled:
        return False
    token = get_secret(settings.telegram.token_env)
    if not token or not settings.telegram.allow_users:
        return False
    body = redact_secrets(text or "").strip()
    if not body:
        return False
    body = body[:4000]

    owns_client = client is None
    client = client or httpx.Client(timeout=15.0)
    ok = False
    try:
        for user_id in settings.telegram.allow_users:
            resp = client.post(
                f"https://api.telegram.org/bot{token}/sendMessage",
                json={
                    "chat_id": user_id,
                    "text": body,
                    "disable_web_page_preview": True,
                },
            )
            ok = resp.status_code == 200 or ok
    except httpx.HTTPError:
        pass
    finally:
        if owns_client:
            client.close()
    return ok


def _run_skill_job(
    runner: AgentRunner, settings: Settings, name: str, skill_name: str, inputs: dict
) -> str:
    """Run a skill job's skill with a fresh context (``runner.reset`` first).

    Availability is pre-checked without touching the model: a missing,
    disabled, malformed or platform-unavailable skill — or invalid inputs —
    returns an error the caller logs and delivers. The unattended rules are
    unchanged: a confirm step queues a job approval when job_approvals is on,
    else it is declined; skill_propose/skill_forget are denied outright.
    """
    store = SkillStore(settings)
    try:
        skill = store.load(skill_name)
    except SkillNotFound:
        return f"skill {skill_name} unavailable: no such skill: {skill_name!r}"
    except SkillError as exc:
        return f"skill {skill_name} unavailable: malformed SKILL.md: {exc}"
    if not store.is_enabled(skill_name):
        return f"skill {skill_name} unavailable: skill is disabled"
    if skill.platforms is not None and effective_platform() not in skill.platforms:
        return (
            f"skill {skill_name} unavailable: "
            f"not available on {effective_platform()}"
        )
    try:
        values = coerce_inputs(skill, inputs)
    except SkillError as exc:
        return f"skill {skill_name} unavailable: invalid inputs: {exc}"
    return runner.run_triggered(f"[job {name}]", skill_name, values)


def run_job(
    runner: AgentRunner,
    settings: Settings,
    name: str,
    instruction: str | None = None,
    skill: str | None = None,
    inputs: dict | None = None,
    *,
    employee_guard: Any = None,
) -> str:
    from .lifecycle.suspension import is_suspended, message, status
    began = status(settings).count
    if is_suspended(settings):
        return message(settings)  # skipped while suspended (L1): nothing runs, logs or sends
    if getattr(getattr(settings, "employee", None), "enabled", False):
        from .employees.runtime_guard import enforce_employee_pre_action

        gate = enforce_employee_pre_action(
            surface="scheduled_job",
            settings=settings,
            guard=employee_guard,
            scheduled_job_name=name,
        )
        if gate is not None and not gate.allowed:
            return f"DENIED by employee gate ({gate.code}): {gate.detail}"
    runner.reset()  # fresh context per scheduled run → bounded prompt, no cross-run drift
    if skill is not None:
        reply = _run_skill_job(runner, settings, name, skill, inputs or {})
    else:
        reply = runner.run(instruction or "")
    reply = redact_secrets(reply)
    if is_suspended(settings) or status(settings).count != began:
        return reply  # suspended while it ran, even if resumed since (L1): nothing is logged or sent
    _log_line(settings.state_dir / "jobs.log", f"[{name}] {reply}", settings.log_max_bytes)
    deliver(settings, f"[{name}] {reply}")
    return reply


def run_heartbeat(runner: AgentRunner, settings: Settings, *, employee_guard: Any = None) -> str:
    from .lifecycle.suspension import is_suspended, message, status
    began = status(settings).count
    if is_suspended(settings):
        return message(settings)  # skipped while suspended (L1)
    if getattr(getattr(settings, "employee", None), "enabled", False):
        from .employees.runtime_guard import enforce_employee_pre_action

        gate = enforce_employee_pre_action(
            surface="scheduled_job",
            settings=settings,
            guard=employee_guard,
            scheduled_job_name="heartbeat",
        )
        if gate is not None and not gate.allowed:
            return f"DENIED by employee gate ({gate.code}): {gate.detail}"
    runner.reset()
    reply = redact_secrets(runner.run(heartbeat_prompt(settings)))
    if is_suspended(settings) or status(settings).count != began:
        return reply  # suspended while it ran, even if resumed since (L1)
    if should_surface(reply):
        _log_line(settings.state_dir / "heartbeat.log", reply, settings.log_max_bytes)
        deliver(settings, reply)
    return reply


def job_confirm(
    settings: Settings,
    confirmation: Confirmation,
    job_name: str | None = None,
    *,
    broker: object | None = None,
) -> bool:
    """Queue an approval for the job named when its agent was made, then wait.

    ``job_name`` is that closed-over name. A missing name is left off the
    record. This refuses a name that arrived on the tool call. It must never
    read ``confirmation.args`` (or the model's text) to decide which job asked.
    """
    from .lifecycle.suspension import is_suspended, status
    # Before anything is queued or sent: while suspended no request goes out at all (L1), and a suspend and resume
    # between here and the answer still withdraws it.
    started_count = status(settings).count
    if is_suspended(settings):
        return False
    extra = {
        "job_name": job_name, "kind": confirmation.kind, "manifest": confirmation.manifest,
        "os_sandbox": confirmation.os_sandbox, "description": confirmation.description,
        "code": confirmation.code, "question": confirmation.question,
        "input_descriptions": confirmation.input_descriptions,
        "display_name": confirmation.display_name, "operation": confirmation.operation,
        "target": confirmation.target, "in_workspace": confirmation.in_workspace,
        "content": confirmation.content, "content_truncated": confirmation.content_truncated,
        "tainted": confirmation.tainted, "tainted_args": confirmation.tainted_args,
        "query_has_tainted_text": confirmation.query_has_tainted_text,
    }
    store = getattr(broker, "store", None) if broker is not None else None
    if store is not None and store.settings == settings:
        approval_id = store.create_pending(
            surface="scheduler",
            kind=str(confirmation.kind or "tool"),
            tool=confirmation.tool,
            args=confirmation.args,
            reason=confirmation.reason,
            timeout=settings.approval_timeout,
            preview=confirmation.preview,
            job_name=job_name,
            live=False,
            extra=extra,
            emit=True,
        )
    else:
        approval_id = queue_request(
            settings,
            confirmation.tool,
            confirmation.args,
            confirmation.reason,
            settings.approval_timeout,
            confirmation.preview,
            extra=extra,
        )
    _log_line(
        settings.state_dir / "approvals.log",
        f"[schedule] pending {approval_id}: {confirmation.tool} ({confirmation.reason})",
        settings.log_max_bytes,
    )
    deliver(
        settings,
        "Approval needed for a scheduled job:\n"
        f"{confirmation.tool} — {confirmation.reason}\n"
        f"Approve: atlas approvals allow {approval_id}\n"
        f"Deny:    atlas approvals deny {approval_id}",
    )
    # Withdrawn when Atlas is suspended, or was suspended and resumed again since the request (L1).
    if store is not None and store.settings == settings:
        return store.wait_for_resolution(
            approval_id,
            settings.approval_timeout,
            poll=0.25,
            cancelled=lambda: is_suspended(settings) or status(settings).count > started_count,
        ) == "allow"
    return queue_wait(settings, approval_id, settings.approval_timeout, poll=0.25,
                      cancelled=lambda: is_suspended(settings) or status(settings).count > started_count) == "allow"


def _runner_for(
    settings: Settings, agent: Agent | None, spec: ScheduledJob, *, broker: object | None = None
) -> AgentRunner:
    """One runner whose approvals carry this job's name, closed over at creation."""
    if agent is not None:
        return AgentRunner(agent)
    label = HEARTBEAT_CARD_NAME if spec.id == "heartbeat" else spec.name
    job_agent = _job_agent(settings, label, broker=broker)
    job_agent.new_session()
    return AgentRunner(job_agent)


def build_scheduler(
    settings: Settings,
    agent: Agent | None = None,
    *,
    background: bool = False,
    broker: object | None = None,
):
    from apscheduler.triggers.cron import CronTrigger
    from apscheduler.triggers.interval import IntervalTrigger

    if background:  # inside `atlas service run`: its own threads, same jobs
        from apscheduler.schedulers.background import BackgroundScheduler

        scheduler = BackgroundScheduler()
    else:
        from apscheduler.schedulers.blocking import BlockingScheduler

        scheduler = BlockingScheduler()

    for spec in job_specs(settings):
        if spec.kind == "cron":
            try:
                trigger = CronTrigger.from_crontab(spec.spec)
            except ValueError as exc:
                raise ValueError(
                    f"invalid cron for job '{spec.name}': {spec.spec!r} ({exc})"
                ) from exc
            scheduler.add_job(
                run_job,
                trigger,
                args=[_runner_for(settings, agent, spec, broker=broker), settings, spec.name, spec.instruction, spec.skill, spec.inputs],
                id=spec.id,
                max_instances=1,
                replace_existing=True,
            )
        else:
            trigger = IntervalTrigger(minutes=max(1, int(spec.spec)))
            scheduler.add_job(
                run_heartbeat,
                trigger,
                args=[_runner_for(settings, agent, spec, broker=broker), settings],
                id=spec.id,
                max_instances=1,
                replace_existing=True,
            )
    return scheduler


def run_scheduler(settings: Settings, *, broker: object | None = None) -> None:
    from .providers.errors import set_error_log

    set_error_log(settings.state_dir / "errors.log")
    from .secrets import register_known_secrets

    register_known_secrets(settings)
    scheduler = build_scheduler(settings, broker=broker)
    try:
        scheduler.start()
    except (KeyboardInterrupt, SystemExit):
        if scheduler.running:
            scheduler.shutdown(wait=False)
