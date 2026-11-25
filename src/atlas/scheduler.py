from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

import httpx

from .agent import Agent
from .agent.runner import AgentRunner
from .agent.session import SessionStore
from .approvals import Confirmation
from .config import Settings
from .job_approvals import request as queue_request
from .job_approvals import wait as queue_wait
from .logs import append_log
from .providers import build_client
from .secrets import get_secret

HEARTBEAT_OK = "HEARTBEAT_OK"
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
    instruction: str


def _make_agent(settings: Settings, confirm_fn=None, confirm_detail_fn=None) -> Agent:
    from .tools import all_tools  # importing registers the built-in tools

    client = build_client(settings.provider, settings.model, temperature=settings.temperature)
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
    )


def _job_agent(settings: Settings) -> Agent:
    """The scheduler's agent. With job_approvals on, a confirm-level tool queues a
    job approval and waits for it; otherwise it is declined (C5).

    job_confirm needs the whole Confirmation (tool, args, reason), so it must be
    the agent's confirm_detail_fn: confirm_fn only gets the question string.
    """
    if settings.job_approvals:
        return _make_agent(settings, confirm_detail_fn=lambda conf: job_confirm(settings, conf))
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
                ScheduledJob(f"job:{job.name}", "cron", job.cron, job.name, job.instruction)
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
    body = (text or "").strip()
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


def run_job(runner: AgentRunner, settings: Settings, name: str, instruction: str) -> str:
    runner.reset()  # fresh context per scheduled run → bounded prompt, no cross-run drift
    reply = runner.run(instruction)
    _log_line(settings.state_dir / "jobs.log", f"[{name}] {reply}", settings.log_max_bytes)
    deliver(settings, f"[{name}] {reply}")
    return reply


def run_heartbeat(runner: AgentRunner, settings: Settings) -> str:
    runner.reset()
    reply = runner.run(heartbeat_prompt(settings))
    if should_surface(reply):
        _log_line(settings.state_dir / "heartbeat.log", reply, settings.log_max_bytes)
        deliver(settings, reply)
    return reply


def job_confirm(settings: Settings, confirmation: Confirmation) -> bool:
    """Queue an approval, notify, and block the job until resolved or timed out."""
    approval_id = queue_request(
        settings,
        confirmation.tool,
        confirmation.args,
        confirmation.reason,
        settings.approval_timeout,
        confirmation.preview,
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
    return queue_wait(settings, approval_id, settings.approval_timeout) == "allow"


def build_scheduler(settings: Settings, agent: Agent | None = None):
    from apscheduler.schedulers.blocking import BlockingScheduler
    from apscheduler.triggers.cron import CronTrigger
    from apscheduler.triggers.interval import IntervalTrigger

    if agent is None:
        agent = _job_agent(settings)
        agent.new_session()
    runner = AgentRunner(agent)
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
                args=[runner, settings, spec.name, spec.instruction],
                id=spec.id,
                max_instances=1,
                replace_existing=True,
            )
        else:
            trigger = IntervalTrigger(minutes=max(1, int(spec.spec)))
            scheduler.add_job(
                run_heartbeat,
                trigger,
                args=[runner, settings],
                id=spec.id,
                max_instances=1,
                replace_existing=True,
            )
    return scheduler


def run_scheduler(settings: Settings) -> None:
    scheduler = build_scheduler(settings)
    try:
        scheduler.start()
    except (KeyboardInterrupt, SystemExit):
        if scheduler.running:
            scheduler.shutdown(wait=False)
