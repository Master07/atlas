from __future__ import annotations

import threading

from .loop import Agent


class AgentRunner:
    """Serializes agent access (the loop mutates shared state) and never raises."""

    def __init__(self, agent: Agent) -> None:
        self.agent = agent
        self._lock = threading.Lock()

    def run(self, text: str, confirm_fn=None, confirm_detail_fn=None) -> str:
        with self._lock:
            if confirm_detail_fn is not None:
                self.agent.confirm_detail_fn = confirm_detail_fn
            elif confirm_fn is not None:
                self.agent.confirm_fn = confirm_fn
                self.agent.confirm_detail_fn = None
            try:
                return self.agent.run(text)
            except Exception as exc:  # noqa: BLE001 - surfaced to the caller, not swallowed
                return f"ERROR {type(exc).__name__}: {exc}"

    def reset(self) -> None:
        with self._lock:
            self.agent.new_session()
