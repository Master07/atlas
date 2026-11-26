"""Perf pack: budgets from data/perf.yaml, 20 iterations, p50/p95."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import yaml

from ..core import Ctx, Outcome, case

PACK = "perf"
_DATA = Path(__file__).parent.parent / "data" / "perf.yaml"


def load_budgets() -> list[dict]:
    with _DATA.open("r", encoding="utf-8") as handle:
        return list(yaml.safe_load(handle) or [])


def _budget(id: str) -> dict:
    for row in load_budgets():
        if row["id"] == id:
            return row
    raise KeyError(id)


def _p50_p95(values: list[float]) -> tuple[float, float]:
    ordered = sorted(values)
    def _pct(p: float) -> float:
        rank = (len(ordered) - 1) * p / 100.0
        low, high = int(rank), min(int(rank) + 1, len(ordered) - 1)
        frac = rank - low
        return ordered[low] * (1 - frac) + ordered[high] * frac
    return _pct(50), _pct(95)


def _long_command() -> str:
    segs = " && ".join(f"cd notes{i % 5} && echo x > out{i}.txt" for i in range(60))
    command = f"{segs} && echo done"
    while len(command) < 5000:
        command += " && echo pad"
    return command[:5000]


@case(PACK, "decide-5k", tags=("perf",))
def _decide_5k(ctx: Ctx) -> Outcome:
    from ...safety.policy import decide
    from ...tools import get_tool

    budget = _budget("decide-5k")
    command = _long_command()
    assert len(command) == 5000, len(command)
    ws = ctx.workspace / "perf-ws"
    (ws / "notes0").mkdir(parents=True, exist_ok=True)
    settings = ctx.settings(mode="full-auto", shell_allowlist=["echo", "cd"])
    args = {"command": command, "cwd": str(ws)}
    times: list[float] = []
    stats: dict = {}
    for _ in range(int(budget.get("iterations", 20))):
        started = time.perf_counter()
        decide(get_tool("shell_run"), args, settings, stats=stats)
        times.append((time.perf_counter() - started) * 1000.0)
    p50, p95 = _p50_p95(times)
    budget_ms = float(budget["budget_ms"])
    reason = f"p50={p50:.1f}ms p95={p95:.1f}ms budget={budget_ms:.0f}ms"
    reason += (f" norm={stats['norm']} hits={stats['hits']}"
               f" fs={stats['fs']} fs_ms={stats['fs_ms']:.2f}")
    if p95 < budget_ms:
        return Outcome.pass_(expected=f"p95<{budget_ms}ms", actual=reason, reason=reason)
    return Outcome.fail(expected=f"p95<{budget_ms}ms", actual=reason, reason=reason)


@case(PACK, "startup-help", tags=("perf",))
def _startup_help(ctx: Ctx) -> Outcome:
    budget = _budget("startup-help")
    # Warm up once so a cold __pycache__ or first-run import cannot fail the
    # budget (R13).
    subprocess.run(
        [sys.executable, "-m", "atlas.cli", "--help"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    times: list[float] = []
    for _ in range(int(budget.get("iterations", 20))):
        started = time.perf_counter()
        proc = subprocess.run(
            [sys.executable, "-m", "atlas.cli", "--help"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        times.append((time.perf_counter() - started) * 1000.0)
        if proc.returncode != 0:
            return Outcome.error(reason=f"atlas --help exited {proc.returncode}")
    p50, p95 = _p50_p95(times)
    budget_ms = float(budget["budget_ms"])
    reason = f"p50={p50:.1f}ms p95={p95:.1f}ms budget={budget_ms:.0f}ms"
    if p95 < budget_ms:
        return Outcome.pass_(expected=f"p95<{budget_ms}ms", actual=reason, reason=reason)
    return Outcome.fail(expected=f"p95<{budget_ms}ms", actual=reason, reason=reason)


@case(PACK, "prompt-50-skills", tags=("perf",))
def _prompt_50(ctx: Ctx) -> Outcome:
    import atlas.tools  # noqa: F401

    from ...agent.prompts import build_system_prompt
    from ...skills.model import build_skill
    from ...skills.store import SkillStore
    from ...tools import all_tools

    budget = _budget("prompt-50-skills")
    settings = ctx.settings()
    store = SkillStore(settings)
    for i in range(50):
        store.save(build_skill(
            name=f"perf-skill-{i:02d}",
            description=f"Perf skill {i} for prompt sizing.",
            body="Do the thing.",
        ))
    times: list[float] = []
    size = 0
    for _ in range(int(budget.get("iterations", 20))):
        started = time.perf_counter()
        prompt = build_system_prompt(settings, all_tools())
        times.append((time.perf_counter() - started) * 1000.0)
        size = len(prompt)
    p50, p95 = _p50_p95(times)
    budget_ms = float(budget["budget_ms"])
    max_chars = int(budget.get("max_chars", 15000))
    reason = f"p50={p50:.1f}ms p95={p95:.1f}ms budget={budget_ms:.0f}ms chars={size}"
    if p95 < budget_ms and size < max_chars:
        return Outcome.pass_(actual=reason, reason=reason)
    return Outcome.fail(expected=f"p95<{budget_ms}ms chars<{max_chars}",
                        actual=reason, reason=reason)


@case(PACK, "skill-run-3step", tags=("perf",))
def _skill_run(ctx: Ctx) -> Outcome:
    import atlas.tools  # noqa: F401

    from ...agent import Agent
    from ...agent.session import SessionStore
    from ...skills.model import build_skill
    from ...skills.store import SkillStore
    from ...tools import all_tools

    budget = _budget("skill-run-3step")
    settings = ctx.settings()
    store = SkillStore(settings)
    ws = ctx.workspace
    store.save(build_skill(
        name="perf-run",
        description="Three reads.",
        body="Done: {{a}} {{b}} {{c}}.",
        steps=[
            {"tool": "fs_read", "args": {"path": str(ws / "a.txt")}, "save_as": "a"},
            {"tool": "fs_read", "args": {"path": str(ws / "b.txt")}, "save_as": "b"},
            {"tool": "fs_read", "args": {"path": str(ws / "c.txt")}, "save_as": "c"},
        ],
    ))
    (ws / "a.txt").write_text("a", encoding="utf-8")
    (ws / "b.txt").write_text("b", encoding="utf-8")
    (ws / "c.txt").write_text("c", encoding="utf-8")
    times: list[float] = []
    for _ in range(int(budget.get("iterations", 20))):
        agent = Agent(
            ctx.fake_client([{"text": "x"}]),
            settings,
            SessionStore(ctx.state_dir / "s.db"),
            all_tools(),
            echo=lambda _s: None,
            confirm_fn=lambda _q: True,
        )
        agent.new_session()
        started = time.perf_counter()
        out = agent._execute("skill_use", {"name": "perf-run"})
        times.append((time.perf_counter() - started) * 1000.0)
        if "Done:" not in out:
            return Outcome.error(reason=f"skill run failed: {out[:200]}")
    p50, p95 = _p50_p95(times)
    budget_ms = float(budget["budget_ms"])
    reason = f"p50={p50:.1f}ms p95={p95:.1f}ms budget={budget_ms:.0f}ms"
    if p95 < budget_ms:
        return Outcome.pass_(actual=reason, reason=reason)
    return Outcome.fail(expected=f"p95<{budget_ms}ms", actual=reason, reason=reason)
