from __future__ import annotations

from pathlib import Path

from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings
from atlas.providers.base import LLMResponse


class _OnceClient:
    def chat(self, messages, tools) -> LLMResponse:
        return LLMResponse(text="hello back", tool_calls=[])


def _agent(tmp_path: Path, autolog: bool = True) -> Agent:
    settings = Settings(
        workspace=tmp_path, state_dir=tmp_path / "state", memory_autolog=autolog
    )
    store = SessionStore(tmp_path / "s.db")
    return Agent(
        _OnceClient(), settings, store, [], echo=lambda _s: None, confirm_fn=lambda _q: True
    )


def test_end_session_writes_daily_note(tmp_path: Path) -> None:
    agent = _agent(tmp_path)
    agent.new_session()
    agent.run("what is up")
    path = agent.end_session()
    assert path is not None and path.exists()
    text = path.read_text()
    assert "what is up" in text and "hello back" in text


def test_end_session_is_idempotent(tmp_path: Path) -> None:
    agent = _agent(tmp_path)
    agent.new_session()
    agent.run("hi")
    assert agent.end_session() is not None
    assert agent.end_session() is None


def test_end_session_disabled_by_config(tmp_path: Path) -> None:
    agent = _agent(tmp_path, autolog=False)
    agent.new_session()
    agent.run("hi")
    assert agent.end_session() is None


def test_end_session_without_messages(tmp_path: Path) -> None:
    agent = _agent(tmp_path)
    agent.new_session()
    assert agent.end_session() is None
