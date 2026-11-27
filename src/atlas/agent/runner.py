from __future__ import annotations
from ..providers.errors import redact_secrets

import threading

from ..providers.errors import ModelError, report_unexpected, sanitize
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
                return redact_secrets(self.agent.run(text))
            except ModelError as exc:
                # Already sanitized by ModelError itself (K2); sanitize()
                # again here too — defense in depth, every place text leaves.
                return sanitize(exc.message)
            except Exception as exc:  # noqa: BLE001 - surfaced to the caller, not swallowed
                # K2: never the exception's own text (it might embed
                # request/response content): a plain message with an error id.
                return report_unexpected(exc, "agent run")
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
                return redact_secrets(self.agent.run_triggered_skill(text, skill, inputs or {}))
            except ModelError as exc:
                return sanitize(exc.message)
            except Exception as exc:  # noqa: BLE001 - surfaced to the caller, not swallowed
                return report_unexpected(exc, "skill run")
        finally:
            self._lock.release()

    def reset(self) -> None:
        with self._lock:
            self.agent.new_session()
