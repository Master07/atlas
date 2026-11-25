from __future__ import annotations

import threading

from .loop import Agent


class AgentBusy(RuntimeError):
    """Raised when a run is requested while another is already in progress."""


class AgentRunner:
    """Serializes agent access (the loop mutates shared state) and never raises."""

    def __init__(self, agent: Agent) -> None:
        self.agent = agent
        self._lock = threading.Lock()

    def run(
        self,
        text: str,
        confirm_fn=None,
        confirm_detail_fn=None,
        block: bool = True,
    ) -> str:
        if not self._lock.acquire(blocking=block):
            raise AgentBusy("another run is in progress")
        try:
            if confirm_detail_fn is not None:
                self.agent.confirm_detail_fn = confirm_detail_fn
            elif confirm_fn is not None:
                self.agent.confirm_fn = confirm_fn
                self.agent.confirm_detail_fn = None
            try:
                return self.agent.run(text)
            except Exception as exc:  # noqa: BLE001 - surfaced to the caller, not swallowed
                return f"ERROR {type(exc).__name__}: {exc}"
        finally:
            self._lock.release()

    def run_triggered(
        self,
        text: str,
        skill: str,
        inputs: dict | None = None,
        confirm_fn=None,
        confirm_detail_fn=None,
        block: bool = True,
    ) -> str:
        """Run a skill directly, with the same lock/confirm/busy handling as run()."""
        if not self._lock.acquire(blocking=block):
            raise AgentBusy("another run is in progress")
        try:
            if confirm_detail_fn is not None:
                self.agent.confirm_detail_fn = confirm_detail_fn
            elif confirm_fn is not None:
                self.agent.confirm_fn = confirm_fn
                self.agent.confirm_detail_fn = None
            try:
                return self.agent.run_triggered_skill(text, skill, inputs or {})
            except Exception as exc:  # noqa: BLE001 - surfaced to the caller, not swallowed
                return f"ERROR {type(exc).__name__}: {exc}"
        finally:
            self._lock.release()

    def reset(self) -> None:
        with self._lock:
            self.agent.new_session()
