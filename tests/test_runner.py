from __future__ import annotations

import pytest

from atlas.agent.runner import AgentBusy, AgentRunner


class _Agent:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def run(self, text: str) -> str:
        self.calls.append(text)
        return f"ok:{text}"

    def new_session(self) -> None:
        pass


def test_run_returns_agent_output() -> None:
    runner = AgentRunner(_Agent())
    assert runner.run("hi") == "ok:hi"


def test_non_blocking_run_raises_when_busy() -> None:
    runner = AgentRunner(_Agent())
    runner._lock.acquire()
    try:
        with pytest.raises(AgentBusy):
            runner.run("x", block=False)
    finally:
        runner._lock.release()
    # Once free, a normal (blocking) run works again.
    assert runner.run("x") == "ok:x"
