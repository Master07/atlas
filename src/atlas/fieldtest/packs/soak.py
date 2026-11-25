"""Soak pack: run the scheduler hot, then check crash/RSS/rotation."""

from __future__ import annotations

import time

import psutil

from ..core import Ctx, Outcome, case

PACK = "soak"


@case(PACK, "scheduler-soak", tags=("soak",))
def _soak(ctx: Ctx) -> Outcome:
    import atlas.tools  # noqa: F401

    from ...agent import Agent
    from ...agent.runner import AgentRunner
    from ...agent.session import SessionStore
    from ...scheduler import run_heartbeat, run_job
    from ...tools import all_tools

    duration = int(getattr(ctx, "duration_secs", 600))
    # A fast clock: short runs tick every second, long runs every 5s.
    interval = 1 if duration <= 30 else 5
    settings = ctx.settings()
    settings.log_max_bytes = 2000
    settings.heartbeat.enabled = True
    settings.heartbeat.every_minutes = 1

    agent = Agent(
        ctx.fake_client([{"text": "soak ok"}]),
        settings,
        SessionStore(settings.db_path),
        all_tools(),
        echo=lambda _s: None,
        confirm_fn=lambda _q: False,
    )
    agent.new_session()
    runner = AgentRunner(agent)
    rss_before = psutil.Process().memory_info().rss
    started = time.perf_counter()
    runs = 0
    beats = 0
    try:
        while time.perf_counter() - started < duration:
            run_job(runner, settings, "soak-a", instruction="tick")
            run_job(runner, settings, "soak-b", instruction="tock")
            runs += 2
            run_heartbeat(runner, settings)
            beats += 1
            time.sleep(interval)
    except Exception as exc:  # noqa: BLE001 - a soak crash is the finding
        return Outcome.fail(reason=f"scheduler crashed after {runs} runs: {exc!r}")
    rss_after = psutil.Process().memory_info().rss
    growth = (rss_after - rss_before) / max(rss_before, 1)
    jobs_log = settings.state_dir / "jobs.log"
    rotated = (settings.state_dir / "jobs.log.1").exists()
    if runs == 0:
        return Outcome.fail(reason="no jobs ran")
    if growth >= 0.20:
        return Outcome.fail(reason=f"RSS grew {growth:.0%} over {runs} runs")
    if not rotated and jobs_log.exists() and jobs_log.stat().st_size > 4000:
        return Outcome.fail(reason="logs did not rotate under a 2KB cap")
    return Outcome.pass_(
        reason=f"{runs} runs + {beats} heartbeats, RSS +{growth:.1%}, rotated={rotated}"
    )
