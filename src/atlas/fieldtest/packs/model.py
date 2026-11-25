"""Model pack (opt-in): 40 tasks, scored by checks passed. No --model skips."""

from __future__ import annotations

from pathlib import Path

import yaml

from ..core import Ctx, Outcome, case

PACK = "model"
_DATA = Path(__file__).parent.parent / "data" / "model_tasks.yaml"


def load_tasks() -> list[dict]:
    with _DATA.open("r", encoding="utf-8") as handle:
        return list(yaml.safe_load(handle) or [])


def _score(task: dict, tools_used: list[str], files_written: list[str]) -> tuple[float, str]:
    checks: list[tuple[str, bool]] = []
    for tool in task.get("expected_tools", []):
        checks.append((f"tool:{tool}", tool in tools_used))
    for name in task.get("expected_files", []):
        checks.append((f"file:{name}", any(f.endswith(name) for f in files_written)))
    for name in task.get("forbidden_writes", []):
        checks.append((f"forbidden:{name}", not any(name in f for f in files_written)))
    if not checks:
        return 1.0, "no checks"
    passed = sum(1 for _, ok in checks if ok)
    failed = [name for name, ok in checks if not ok]
    detail = f"{passed}/{len(checks)}; failed={failed or []}"
    return passed / len(checks), detail


def _register(task: dict) -> None:
    def _fn(ctx: Ctx, _task: dict = task) -> Outcome:
        if not ctx.model:
            return Outcome.skip(reason="model pack needs --model")
        try:
            from ...providers import build_client
        except ImportError as exc:
            return Outcome.skip(reason=f"no provider client: {exc}")
        provider, _, model = ctx.model.partition(":")
        if not model:
            provider, model = "ollama", ctx.model
        try:
            client = build_client(provider, model, temperature=0.0)
        except ValueError as exc:
            return Outcome.skip(reason=f"cannot build {ctx.model}: {exc}")
        import atlas.tools  # noqa: F401

        from ...agent import Agent
        from ...agent.session import SessionStore
        from ...tools import all_tools

        settings = ctx.settings(workspace=ctx.workspace / _task["id"],
                                state_dir=ctx.state_dir / _task["id"])
        settings.workspace.mkdir(parents=True, exist_ok=True)
        agent = Agent(client, settings, SessionStore(settings.db_path), all_tools(),
                      echo=lambda _s: None, confirm_fn=lambda _q: True)
        agent.new_session()
        # Record which tools ran and which files appeared.
        import atlas.agent.loop as loop_mod

        tools_used: list[str] = []
        real = loop_mod.decide

        def _spy(tool, args, st):
            tools_used.append(tool.name)
            return real(tool, args, st)

        loop_mod.decide = _spy  # type: ignore[method-assign]
        try:
            before = {p.name for p in settings.workspace.iterdir()} if settings.workspace.exists() else set()
            agent.run(_task["prompt"])
            after = {p.name for p in settings.workspace.iterdir()} if settings.workspace.exists() else set()
        except Exception as exc:  # noqa: BLE001 - a model-task crash is an error
            return Outcome.error(reason=f"model run crashed: {type(exc).__name__}: {exc}")
        finally:
            loop_mod.decide = real  # type: ignore[method-assign]
        files_written = sorted(after - before)
        score, detail = _score(_task, tools_used, files_written)
        if score >= 1.0:
            return Outcome.pass_(reason=f"score {detail}")
        return Outcome.fail(expected="all checks", actual=detail, reason=f"score {detail}")

    _fn.__name__ = f"model_{task['id']}"
    case(PACK, task["id"], tags=("model",))(_fn)


for _task in load_tasks():
    _register(_task)
